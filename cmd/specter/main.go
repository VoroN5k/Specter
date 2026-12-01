// Command specter is a defensive validation harness for the author's own
// applications running on a local, disposable stand. It only ever talks to
// loopback targets; see internal/scope.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/VoroN5k/specter/internal/audit"
	"github.com/VoroN5k/specter/internal/config"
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

	say(stdout, "%s: starting stand (audit log: %s)\n", st.Project(), filepath.Join(runDir, "audit.jsonl"))
	start := time.Now()
	err = st.Session(ctx, client, func(context.Context) error {
		say(stdout, "%s: healthy after %v\n", st.Project(), time.Since(start).Round(time.Second))
		return nil
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			say(stdout, "%s: interrupted; stand destroyed\n", st.Project())
			return 130
		}
		say(stdout, "%v\n", err)
		return 1
	}
	say(stdout, "%s: smoke passed; stand destroyed\n", st.Project())
	return 0
}
