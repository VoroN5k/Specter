// Command specter is a defensive validation harness for the author's own
// applications running on a local, disposable stand. It only ever talks to
// loopback targets; see internal/scope.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/VoroN5k/specter/internal/actors"
	"github.com/VoroN5k/specter/internal/audit"
	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/profile"
	"github.com/VoroN5k/specter/internal/recon"
	"github.com/VoroN5k/specter/internal/scope"
	"github.com/VoroN5k/specter/internal/stand"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  specter version
  specter scope check <url>...           report whether URLs are in scope (no network access)
  specter config validate [-c file]      validate target.yaml
  specter stand check [-c file]          preflight the stand (no containers started)
  specter stand smoke [-c file]          start the stand, wait for health, destroy it
  specter stand down  [-c file]          destroy a leftover stand and its volumes
  specter recon [-c file]                start the stand, map the surface, create actors,
                                         write knowledge.json, destroy the stand
  specter report import <results.json> <catalog.yaml>
                                         classify local results and write JSON to stdout
  specter report confirm <first-results.json> <repeat-results.json> <catalog.yaml>
                                         confirm repeated findings and write JSON to stdout
  specter report markdown <report.json>  render a local JSON report as Markdown to stdout
  specter diff <old.json> <new.json>      compare local reports and write JSON to stdout
`

// newRunner builds the docker runner; tests replace it with a fake.
var newRunner = func(progress io.Writer) stand.Runner {
	return stand.ExecRunner{Progress: progress}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// say writes CLI output; a failed write to stdout/stderr is not actionable.
func say(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		say(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		say(stdout, "specter %s\n", version)
		return 0
	case "scope":
		return runScope(args[1:], stdout, stderr)
	case "config":
		if len(args) < 2 || args[1] != "validate" {
			say(stderr, usage)
			return 2
		}
		cfg, code := loadConfig(args[2:], stdout, stderr)
		if cfg == nil {
			return code
		}
		say(stdout, "%s: valid (stand project %q, %d compose file(s), %d health check(s))\n",
			cfg.Name, "specter-"+cfg.Name, len(cfg.Stand.ComposeFiles), len(cfg.Stand.Health))
		return 0
	case "stand":
		return runStand(ctx, args[1:], stdout, stderr)
	case "recon":
		return runRecon(ctx, args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	default:
		say(stderr, usage)
		return 2
	}
}

func runScope(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || args[0] != "check" {
		say(stderr, usage)
		return 2
	}
	code := 0
	for _, raw := range args[1:] {
		if _, err := scope.ParseURL(raw); err != nil {
			say(stdout, "%s: out of scope (%v)\n", raw, err)
			code = 1
			continue
		}
		say(stdout, "%s: in scope\n", raw)
	}
	return code
}

// loadConfig parses -c and loads the config. A nil config means the caller
// should return code.
func loadConfig(args []string, stdout, stderr io.Writer) (*config.Target, int) {
	fs := flag.NewFlagSet("specter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("c", "target.yaml", "path to target.yaml")
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	if fs.NArg() != 0 {
		say(stderr, usage)
		return nil, 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		say(stdout, "%v\n", err)
		return nil, 1
	}
	return cfg, 0
}

func runStand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		say(stderr, usage)
		return 2
	}
	verb := args[0]
	if verb != "check" && verb != "smoke" && verb != "down" {
		say(stderr, usage)
		return 2
	}
	cfg, code := loadConfig(args[1:], stdout, stderr)
	if cfg == nil {
		return code
	}
	st, err := stand.New(cfg, newRunner(stderr))
	if err != nil {
		say(stderr, "%v\n", err)
		return 1
	}
	st.SetDiagnostics(stderr)

	switch verb {
	case "check":
		if err := st.Preflight(ctx); err != nil {
			say(stdout, "%v\n", err)
			return 1
		}
		say(stdout, "%s: preflight passed\n", st.Project())
		return 0
	case "down":
		if err := st.Down(ctx); err != nil {
			say(stdout, "%v\n", err)
			return 1
		}
		say(stdout, "%s: destroyed\n", st.Project())
		return 0
	default: // smoke
		return smoke(ctx, cfg, st, stdout, stderr)
	}
}

func smoke(ctx context.Context, cfg *config.Target, st *stand.Stand, stdout, stderr io.Writer) int {
	code := withStand(ctx, cfg, st, stdout, stderr, func(context.Context, *scope.Client, string) error { return nil })
	if code == 0 {
		say(stdout, "%s: smoke passed; stand destroyed\n", st.Project())
	}
	return code
}

// withStand opens a run directory and audit log, starts the stand, runs fn
// while it is healthy and always destroys the stand afterwards.
func withStand(ctx context.Context, cfg *config.Target, st *stand.Stand, stdout, stderr io.Writer,
	fn func(ctx context.Context, client *scope.Client, runDir string) error) int {
	runDir := filepath.Join(cfg.ReportsDir, time.Now().UTC().Format("20060102-150405"))
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		say(stderr, "reports dir: %v\n", err)
		return 1
	}
	log, err := audit.Open(filepath.Join(runDir, "audit.jsonl"))
	if err != nil {
		say(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = log.Close() }()
	client, err := scope.New(cfg.Limits, log)
	if err != nil {
		say(stderr, "%v\n", err)
		return 1
	}
	defer client.CloseIdleConnections()

	say(stdout, "%s: starting stand (run dir: %s)\n", st.Project(), runDir)
	start := time.Now()
	err = st.Session(ctx, client, func(ctx context.Context) error {
		say(stdout, "%s: healthy after %v\n", st.Project(), time.Since(start).Round(time.Second))
		return fn(ctx, client, runDir)
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			say(stdout, "%s: interrupted; stand destroyed\n", st.Project())
			return 130
		}
		say(stdout, "%v\n", err)
		return 1
	}
	return 0
}

func runRecon(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, code := loadConfig(args, stdout, stderr)
	if cfg == nil {
		return code
	}
	var prof *profile.Profile
	if cfg.Profile != "" {
		p, err := profile.Load(cfg.Profile)
		if err != nil {
			say(stdout, "%v\n", err)
			return 1
		}
		prof = p
	}
	st, err := stand.New(cfg, newRunner(stderr))
	if err != nil {
		say(stderr, "%v\n", err)
		return 1
	}
	st.SetDiagnostics(stderr)

	code = withStand(ctx, cfg, st, stdout, stderr, func(ctx context.Context, client *scope.Client, runDir string) error {
		k := knowledge.New()
		defer writeKnowledge(k, filepath.Join(runDir, "knowledge.json"), stdout, stderr)
		if err := recon.Run(ctx, client, k, cfg.Targets, recon.DefaultOptions()); err != nil {
			return fmt.Errorf("recon: %w", err)
		}
		if prof == nil {
			k.Note("no profile configured; only the anonymous actor exists")
			return nil
		}
		sessions, err := actors.Create(ctx, client, k, prof, cfg.Targets, st, actors.Options{})
		if err != nil {
			return err
		}
		// Pages such as /chat are only linked for signed-in users: crawl
		// again as the first registered actor, with its cookies.
		if len(prof.Actors) > 0 {
			first := prof.Actors[0].Name
			opt := recon.DefaultOptions()
			opt.Actor = first
			if err := recon.Run(ctx, sessions[first].Client, k, cfg.Targets, opt); err != nil {
				return fmt.Errorf("recon as %s: %w", first, err)
			}
		}
		return nil
	})
	if code == 0 {
		say(stdout, "%s: recon finished; stand destroyed\n", st.Project())
	}
	return code
}

// writeKnowledge saves the masked snapshot and prints a short summary.
func writeKnowledge(k *knowledge.Store, path string, stdout, stderr io.Writer) {
	snap := k.Snapshot()
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		say(stderr, "knowledge: %v\n", err)
		return
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		say(stderr, "knowledge: %v\n", err)
		return
	}
	say(stdout, "knowledge: %d page(s), %d endpoint(s), %d socket event(s), %d actor(s) -> %s\n",
		len(snap.Surface.Pages), len(snap.Surface.Endpoints), len(snap.Surface.WSEvents), len(snap.Actors), path)
	for _, a := range snap.Actors {
		for _, g := range a.Grants {
			if g.IntentionalTestSetup {
				say(stdout, "  %s: role %s granted by Specter (intentional test setup, not a finding)\n", a.Name, g.Role)
			}
		}
	}
}
