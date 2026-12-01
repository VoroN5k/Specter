// Package stand manages the disposable docker-compose stand: it refuses
// unsafe compose files, starts the stand under a fixed "specter-<name>"
// project, waits for health through internal/scope, and always destroys the
// stand with its volumes afterwards.
package stand

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/profile"
	"github.com/VoroN5k/specter/internal/scope"
)

var (
	// ErrUnsafeStand is returned when preflight finds an unsafe stand.
	ErrUnsafeStand = errors.New("stand: unsafe stand configuration")
	// ErrBuildFailed is returned when `docker compose build` fails: the
	// target application itself did not build.
	ErrBuildFailed = errors.New("stand: build failed (the target app did not build)")
	// ErrStandFailed is returned when the built containers fail to start.
	ErrStandFailed = errors.New("stand: containers failed to start")
	// ErrNotHealthy is returned when health checks do not pass in time. It
	// always comes with ErrHealthNoAnswer or ErrHealthBadStatus (or both).
	ErrNotHealthy = errors.New("stand: not healthy")
	// ErrHealthNoAnswer: a health URL never answered (the app did not start
	// listening).
	ErrHealthNoAnswer = errors.New("health check got no answer")
	// ErrHealthBadStatus: a health URL answered, but with the wrong status
	// (the app is up and reports a problem).
	ErrHealthBadStatus = errors.New("health check answered with a wrong status")
)

const (
	projectPrefix = "specter-"
	upTimeout     = 30 * time.Minute
	downTimeout   = 3 * time.Minute
	logsTimeout   = 30 * time.Second
)

// Runner executes `docker <args...>` in dir and returns stdout.
type Runner interface {
	Docker(ctx context.Context, dir string, args ...string) ([]byte, error)
	// DockerInput is Docker with stdin.
	DockerInput(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error)
}

// Stand is one target's disposable stand.
type Stand struct {
	project string
	dir     string
	files   []string
	health  []config.HealthCheck
	timeout time.Duration
	runner  Runner

	pollInterval time.Duration
	getenv       func(string) string
	diag         io.Writer
}

// New prepares a stand for cfg. Nothing is started.
func New(cfg *config.Target, r Runner) (*Stand, error) {
	if cfg == nil || r == nil {
		return nil, errors.New("stand: config and runner are required")
	}
	if cfg.Name == "" || len(cfg.Stand.ComposeFiles) == 0 {
		return nil, errors.New("stand: config has no name or compose files")
	}
	return &Stand{
		project:      projectPrefix + cfg.Name,
		dir:          cfg.Stand.ProjectDir,
		files:        append([]string(nil), cfg.Stand.ComposeFiles...),
		health:       append([]config.HealthCheck(nil), cfg.Stand.Health...),
		timeout:      cfg.Stand.StartupTimeout,
		runner:       r,
		pollInterval: 2 * time.Second,
		getenv:       os.Getenv,
		diag:         io.Discard,
	}, nil
}

// Project is the compose project name Specter forces for this stand.
func (s *Stand) Project() string { return s.project }

// SetDiagnostics sets where container logs go when the stand fails.
func (s *Stand) SetDiagnostics(w io.Writer) {
	if w == nil {
		w = io.Discard
	}
	s.diag = w
}

func (s *Stand) compose(args ...string) []string {
	out := []string{"compose", "--project-name", s.project, "--project-directory", s.dir}
	for _, f := range s.files {
		out = append(out, "-f", f)
	}
	return append(out, args...)
}

// Preflight refuses remote docker daemons and unsafe compose files. It runs
// `docker compose config`, which neither builds nor starts anything.
func (s *Stand) Preflight(ctx context.Context) error {
	if err := s.checkDaemon(ctx); err != nil {
		return err
	}
	for _, f := range s.files {
		if err := checkRawCompose(f); err != nil {
			return err
		}
	}
	out, err := s.runner.Docker(ctx, s.dir, s.compose("config", "--format", "json")...)
	if err != nil {
		return fmt.Errorf("%w: docker compose config: %v", ErrUnsafeStand, err)
	}
	return checkConfig(out, s.project)
}

func isLocalDaemon(endpoint string) bool {
	return strings.HasPrefix(endpoint, "npipe://") || strings.HasPrefix(endpoint, "unix://")
}

func (s *Stand) checkDaemon(ctx context.Context) error {
	if h := s.getenv("DOCKER_HOST"); h != "" && !isLocalDaemon(h) {
		return fmt.Errorf("%w: DOCKER_HOST=%q is not a local daemon", ErrUnsafeStand, h)
	}
	out, err := s.runner.Docker(ctx, s.dir, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return fmt.Errorf("%w: docker context inspect: %v", ErrUnsafeStand, err)
	}
	if ep := strings.TrimSpace(string(out)); !isLocalDaemon(ep) {
		return fmt.Errorf("%w: docker endpoint %q is not a local daemon", ErrUnsafeStand, ep)
	}
	return nil
}

// interpolation matches $VAR and ${VAR}; "$$" (a literal dollar) is removed
// before matching.
var interpolation = regexp.MustCompile(`\$(\{|[A-Za-z_])`)

// checkRawCompose inspects the file as written, before compose merges and
// interpolates it: env_file, extends, include and variables could pull in
// host secrets (e.g. a cloud .env) that the normalised config hides.
func checkRawCompose(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStand, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafeStand, path, err)
	}
	if s, found := findInterpolation(doc); found {
		return fmt.Errorf("%w: %s uses variable interpolation (%q); write values inline", ErrUnsafeStand, path, s)
	}
	for _, key := range []string{"include", "secrets", "configs"} {
		if _, ok := doc[key]; ok {
			return fmt.Errorf("%w: %s: top-level %q is not allowed", ErrUnsafeStand, path, key)
		}
	}
	services, _ := doc["services"].(map[string]any)
	for name, v := range services {
		svc, _ := v.(map[string]any)
		for _, key := range []string{"env_file", "extends"} {
			if _, ok := svc[key]; ok {
				return fmt.Errorf("%w: %s: service %q uses %q", ErrUnsafeStand, path, name, key)
			}
		}
	}
	return nil
}

// findInterpolation walks every key and string value of a decoded YAML
// document (comments are gone by then) and returns the first one compose
// would interpolate.
func findInterpolation(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		if interpolation.MatchString(strings.ReplaceAll(v, "$$", "")) {
			return v, true
		}
	case map[string]any:
		for k, val := range v {
			if s, ok := findInterpolation(k); ok {
				return s, true
			}
			if s, ok := findInterpolation(val); ok {
				return s, true
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := findInterpolation(item); ok {
				return s, true
			}
		}
	}
	return "", false
}

type composeConfig struct {
	Name     string                    `json:"name"`
	Services map[string]composeService `json:"services"`
	Volumes  map[string]struct {
		External bool `json:"external"`
	} `json:"volumes"`
	Networks map[string]struct {
		External bool `json:"external"`
	} `json:"networks"`
	Secrets map[string]json.RawMessage `json:"secrets"`
	Configs map[string]json.RawMessage `json:"configs"`
}

type composeService struct {
	Ports []struct {
		HostIP string `json:"host_ip"`
	} `json:"ports"`
	NetworkMode string            `json:"network_mode"`
	Privileged  bool              `json:"privileged"`
	Pid         string            `json:"pid"`
	Ipc         string            `json:"ipc"`
	Uts         string            `json:"uts"`
	UsernsMode  string            `json:"userns_mode"`
	CapAdd      []string          `json:"cap_add"`
	Devices     []json.RawMessage `json:"devices"`
	SecurityOpt []string          `json:"security_opt"`
	Volumes     []struct {
		Type   string `json:"type"`
		Source string `json:"source"`
	} `json:"volumes"`
}

// checkConfig applies the stand rules to `docker compose config` output.
func checkConfig(data []byte, project string) error {
	var c composeConfig
	if err := json.Unmarshal(data, &c); err != nil {
		return fmt.Errorf("%w: unreadable compose config: %v", ErrUnsafeStand, err)
	}
	unsafe := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrUnsafeStand, fmt.Sprintf(format, args...))
	}
	if c.Name != project {
		return unsafe("compose project is %q, want %q", c.Name, project)
	}
	if len(c.Secrets) > 0 || len(c.Configs) > 0 {
		return unsafe("secrets/configs read host files; not allowed")
	}
	for name, v := range c.Volumes {
		if v.External {
			return unsafe("volume %q is external; down -v would not remove it", name)
		}
	}
	for name, n := range c.Networks {
		if n.External {
			return unsafe("network %q is external", name)
		}
	}
	for name, svc := range c.Services {
		for _, p := range svc.Ports {
			ip, err := netip.ParseAddr(p.HostIP)
			if err != nil || ip.Zone() != "" || !ip.IsLoopback() {
				return unsafe("service %q publishes a port on %q; bind it to 127.0.0.1", name, p.HostIP)
			}
		}
		if svc.NetworkMode == "host" {
			return unsafe("service %q uses host networking", name)
		}
		if svc.Privileged {
			return unsafe("service %q is privileged", name)
		}
		for key, mode := range map[string]string{"pid": svc.Pid, "ipc": svc.Ipc, "uts": svc.Uts, "userns_mode": svc.UsernsMode} {
			if mode == "host" {
				return unsafe("service %q shares the host %s namespace", name, key)
			}
		}
		if len(svc.CapAdd) > 0 || len(svc.Devices) > 0 || len(svc.SecurityOpt) > 0 {
			return unsafe("service %q adds capabilities, devices or security options", name)
		}
		for _, v := range svc.Volumes {
			if v.Type != "volume" && v.Type != "tmpfs" {
				return unsafe("service %q mounts %q (%s); only named volumes and tmpfs are allowed", name, v.Source, v.Type)
			}
		}
	}
	return nil
}

// Up removes leftovers of an earlier run, then builds and starts the stand.
// Build and start are separate steps so a broken build of the target app is
// reported as ErrBuildFailed, not as a stand that failed to start.
func (s *Stand) Up(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, upTimeout)
	defer cancel()
	if err := s.Down(ctx); err != nil {
		return err
	}
	if _, err := s.runner.Docker(ctx, s.dir, s.compose("build")...); err != nil {
		return fmt.Errorf("%w: %v", ErrBuildFailed, err)
	}
	if _, err := s.runner.Docker(ctx, s.dir, s.compose("up", "--detach", "--no-build", "--remove-orphans")...); err != nil {
		return fmt.Errorf("%w: %v", ErrStandFailed, err)
	}
	return nil
}

// Down destroys the stand, its containers, networks and volumes.
func (s *Stand) Down(ctx context.Context) error {
	_, err := s.runner.Docker(ctx, s.dir, s.compose("down", "--volumes", "--remove-orphans", "--timeout", "10")...)
	if err != nil {
		return fmt.Errorf("stand: down: %w", err)
	}
	return nil
}

// Promote grants a role inside the running stand's database with the
// profile's single SQL statement. The actor's email is checked by
// CheckEmail as a second barrier; the first is runPsql, which never puts
// the value into SQL text.
func (s *Stand) Promote(ctx context.Context, p profile.Promotion, v profile.Values) error {
	if err := p.CheckEmail(v.Email); err != nil {
		return err
	}
	return s.runPsql(ctx, p, v.Email)
}

// runPsql feeds the profile SQL to psql on stdin and binds the email as the
// psql variable "email", which the SQL references as :'email' and psql
// quotes as a literal. The value only ever travels as one argv element (no
// shell) and is never part of the SQL text, so quotes, backslashes and
// semicolons in it stay data. (psql does not interpolate variables in -c,
// hence stdin.)
func (s *Stand) runPsql(ctx context.Context, p profile.Promotion, email string) error {
	out, err := s.runner.DockerInput(ctx, s.dir, []byte(p.SQL+"\n"), s.compose(
		"exec", "-T", p.Service, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-v", "email="+email,
		"-U", p.User, "-d", p.Database, "-f", "-")...)
	if err != nil {
		return fmt.Errorf("stand: promote: %w", err)
	}
	if got := strings.TrimSpace(string(out)); got != p.ExpectOutput {
		return fmt.Errorf("stand: promote: psql said %q, want %q", got, p.ExpectOutput)
	}
	return nil
}

func (s *Stand) dumpLogs(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logsTimeout)
	defer cancel()
	out, err := s.runner.Docker(ctx, s.dir, s.compose("logs", "--no-color", "--tail", "50")...)
	if err != nil {
		_, _ = fmt.Fprintf(s.diag, "stand: could not read logs: %v\n", err)
		return
	}
	_, _ = s.diag.Write(out)
}

// WaitHealthy polls every health check through c until all answer with the
// expected status or the startup timeout passes.
func (s *Stand) WaitHealthy(ctx context.Context, c *scope.Client) error {
	ctx = scope.WithActor(ctx, "stand")
	deadline := time.Now().Add(s.timeout)
	ok := make([]bool, len(s.health))
	last := make([]string, len(s.health))
	answered := make([]bool, len(s.health)) // last attempt got an HTTP response
	for {
		all := true
		for i, h := range s.health {
			if ok[i] {
				continue
			}
			status, err := probe(ctx, c, h.URL)
			switch {
			case isFatal(err):
				return err
			case err != nil:
				last[i], answered[i], all = err.Error(), false, false
			case status != h.ExpectStatus:
				last[i], answered[i], all = fmt.Sprintf("status %d, want %d", status, h.ExpectStatus), true, false
			default:
				ok[i] = true
			}
		}
		if all {
			return nil
		}
		if time.Now().After(deadline) {
			var noAnswer, badStatus []string
			for i, h := range s.health {
				switch {
				case ok[i]:
				case answered[i]:
					badStatus = append(badStatus, h.URL+": "+last[i])
				default:
					noAnswer = append(noAnswer, h.URL+": "+last[i])
				}
			}
			var errs []error
			if len(noAnswer) > 0 {
				errs = append(errs, fmt.Errorf("%w: %s", ErrHealthNoAnswer, strings.Join(noAnswer, "; ")))
			}
			if len(badStatus) > 0 {
				errs = append(errs, fmt.Errorf("%w: %s", ErrHealthBadStatus, strings.Join(badStatus, "; ")))
			}
			return fmt.Errorf("%w after %v: %w", ErrNotHealthy, s.timeout, errors.Join(errs...))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.pollInterval):
		}
	}
}

// isFatal reports errors that retrying cannot fix.
func isFatal(err error) bool {
	for _, target := range []error{scope.ErrOutOfScope, scope.ErrBudgetExceeded, scope.ErrDurationExceeded, scope.ErrAuditFailed, context.Canceled} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func probe(ctx context.Context, c *scope.Client, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}

// Session runs preflight, starts the stand, waits for health, runs fn (if
// any) and always tears the stand down, even after a failure or a
// cancelled context. A failed preflight starts nothing.
func (s *Stand) Session(ctx context.Context, c *scope.Client, fn func(context.Context) error) (err error) {
	if err := s.Preflight(ctx); err != nil {
		return err
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), downTimeout)
		defer cancel()
		if derr := s.Down(dctx); derr != nil {
			err = errors.Join(err, derr)
		}
	}()
	if err := s.Up(ctx); err != nil {
		s.dumpLogs(ctx)
		return err
	}
	if err := s.WaitHealthy(ctx, c); err != nil {
		s.dumpLogs(ctx)
		return err
	}
	if fn == nil {
		return nil
	}
	return fn(ctx)
}

// filteredEnv drops COMPOSE_* variables so the environment cannot swap the
// compose file, project name or profiles behind Specter's back.
func filteredEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		if strings.HasPrefix(strings.ToUpper(kv), "COMPOSE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}
