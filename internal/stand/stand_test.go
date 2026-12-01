package stand

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoroN5k/specter/internal/audit"
	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/profile"
	"github.com/VoroN5k/specter/internal/scope"
)

// fakeRunner records docker invocations and answers by subcommand.
type fakeRunner struct {
	calls   [][]string
	stdins  [][]byte // stdin of each call; nil for Docker
	outputs map[string][]byte
	errs    map[string]error
}

func (f *fakeRunner) DockerInput(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error) {
	out, err := f.Docker(ctx, dir, args...)
	f.stdins[len(f.stdins)-1] = append([]byte(nil), stdin...)
	return out, err
}

func (f *fakeRunner) Docker(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	f.stdins = append(f.stdins, nil)
	key := subcommand(args)
	return f.outputs[key], f.errs[key]
}

// subcommand returns "context" for `docker context ...` and the compose
// verb (config, up, down, logs) for `docker compose ...`.
func subcommand(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if args[0] != "compose" {
		return args[0]
	}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--project-name", "--project-directory", "-f":
			i++
		default:
			return args[i]
		}
	}
	return ""
}

func (f *fakeRunner) verbs() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, subcommand(c))
	}
	return out
}

const goodRawCompose = `services:
  db:
    image: postgres:17-alpine
    environment:
      POSTGRES_PASSWORD: vesper
      PRICE: "$$5"
    tmpfs: [/var/lib/postgresql/data]
  server:
    image: x
    ports: ['127.0.0.1:14000:4000']
`

func goodConfigJSON() map[string]any {
	return map[string]any{
		"name": "specter-vesper",
		"services": map[string]any{
			"db": map[string]any{
				"image":   "postgres:17-alpine",
				"volumes": []any{map[string]any{"type": "tmpfs", "target": "/var/lib/postgresql/data"}},
			},
			"server": map[string]any{
				"image": "x",
				"ports": []any{map[string]any{"mode": "ingress", "host_ip": "127.0.0.1", "target": 4000, "published": "14000", "protocol": "tcp"}},
			},
			"mailpit": map[string]any{
				"image":   "axllent/mailpit",
				"ports":   []any{map[string]any{"host_ip": "::1", "target": 8025, "published": "18025"}},
				"volumes": []any{map[string]any{"type": "volume", "source": "mail", "target": "/data"}},
			},
		},
		"volumes":  map[string]any{"mail": map[string]any{"name": "specter-vesper_mail"}},
		"networks": map[string]any{"default": map[string]any{"name": "specter-vesper_default"}},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fixture struct {
	stand  *Stand
	runner *fakeRunner
	dir    string
}

func newFixture(t *testing.T, rawCompose string, cfgJSON map[string]any) fixture {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "docker-compose.specter.yml")
	if err := os.WriteFile(file, []byte(rawCompose), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &fakeRunner{
		outputs: map[string][]byte{
			"context": []byte("npipe:////./pipe/dockerDesktopLinuxEngine\n"),
			"config":  mustJSON(t, cfgJSON),
		},
		errs: map[string]error{},
	}
	cfg := &config.Target{
		Name: "vesper",
		Stand: config.Stand{
			ProjectDir:     dir,
			ComposeFiles:   []string{file},
			StartupTimeout: time.Second,
		},
	}
	s, err := New(cfg, r)
	if err != nil {
		t.Fatal(err)
	}
	s.getenv = func(string) string { return "" }
	s.pollInterval = 10 * time.Millisecond
	return fixture{stand: s, runner: r, dir: dir}
}

func TestProjectNameIsForced(t *testing.T) {
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	if got := f.stand.Project(); got != "specter-vesper" {
		t.Fatalf("Project() = %q", got)
	}
}

func TestCommandsAreFixed(t *testing.T) {
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	file := filepath.Join(f.dir, "docker-compose.specter.yml")
	base := []string{"compose", "--project-name", "specter-vesper", "--project-directory", f.dir, "-f", file}
	ctx := context.Background()

	if err := f.stand.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.stand.Down(ctx); err != nil {
		t.Fatal(err)
	}
	down := append(append([]string(nil), base...), "down", "--volumes", "--remove-orphans", "--timeout", "10")
	build := append(append([]string(nil), base...), "build")
	up := append(append([]string(nil), base...), "up", "--detach", "--no-build", "--remove-orphans")
	want := [][]string{down, build, up, down} // Up clears leftovers of a crashed run first
	if !reflect.DeepEqual(f.runner.calls, want) {
		t.Fatalf("calls:\n got %q\nwant %q", f.runner.calls, want)
	}
}

func TestPreflightAcceptsGoodStand(t *testing.T) {
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	if err := f.stand.Preflight(context.Background()); err != nil {
		t.Fatalf("Preflight: %v", err)
	}
	if got := f.runner.verbs(); !reflect.DeepEqual(got, []string{"context", "config"}) {
		t.Fatalf("verbs = %q", got)
	}
}

func TestPreflightRejectsUnsafeConfig(t *testing.T) {
	svc := func(c map[string]any, name string) map[string]any {
		return c["services"].(map[string]any)[name].(map[string]any)
	}
	port := func(hostIP string) func(map[string]any) {
		return func(c map[string]any) {
			svc(c, "server")["ports"] = []any{map[string]any{"host_ip": hostIP, "target": 4000, "published": "14000"}}
		}
	}
	cases := map[string]func(map[string]any){
		"port on all interfaces": port(""),
		"port on 0.0.0.0":        port("0.0.0.0"),
		"port on ::":             port("::"),
		"port on LAN":            port("192.168.1.5"),
		"port with zone":         port("::1%eth0"),
		"host network":           func(c map[string]any) { svc(c, "server")["network_mode"] = "host" },
		"privileged":             func(c map[string]any) { svc(c, "server")["privileged"] = true },
		"host pid":               func(c map[string]any) { svc(c, "server")["pid"] = "host" },
		"host ipc":               func(c map[string]any) { svc(c, "server")["ipc"] = "host" },
		"host userns":            func(c map[string]any) { svc(c, "server")["userns_mode"] = "host" },
		"cap_add":                func(c map[string]any) { svc(c, "server")["cap_add"] = []any{"NET_ADMIN"} },
		"devices":                func(c map[string]any) { svc(c, "server")["devices"] = []any{map[string]any{"source": "/dev/kvm"}} },
		"security_opt":           func(c map[string]any) { svc(c, "server")["security_opt"] = []any{"seccomp=unconfined"} },
		"bind mount": func(c map[string]any) {
			svc(c, "server")["volumes"] = []any{map[string]any{"type": "bind", "source": "C:\\Users", "target": "/host"}}
		},
		"docker socket": func(c map[string]any) {
			svc(c, "server")["volumes"] = []any{map[string]any{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}}
		},
		"npipe mount": func(c map[string]any) {
			svc(c, "server")["volumes"] = []any{map[string]any{"type": "npipe", "source": "\\\\.\\pipe\\docker_engine", "target": "\\\\.\\pipe\\docker_engine"}}
		},
		"external volume":  func(c map[string]any) { c["volumes"] = map[string]any{"mail": map[string]any{"external": true}} },
		"external network": func(c map[string]any) { c["networks"] = map[string]any{"lan": map[string]any{"external": true}} },
		"secrets":          func(c map[string]any) { c["secrets"] = map[string]any{"k": map[string]any{"file": "./k"}} },
		"configs":          func(c map[string]any) { c["configs"] = map[string]any{"k": map[string]any{"file": "./k"}} },
		"wrong project":    func(c map[string]any) { c["name"] = "vesper" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := goodConfigJSON()
			mutate(c)
			f := newFixture(t, goodRawCompose, c)
			if err := f.stand.Preflight(context.Background()); !errors.Is(err, ErrUnsafeStand) {
				t.Fatalf("Preflight = %v, want ErrUnsafeStand", err)
			}
		})
	}
}

func TestPreflightRejectsUnsafeComposeFile(t *testing.T) {
	cases := map[string]string{
		"env_file":          "services:\n  s:\n    image: x\n    env_file: ./server/.env\n",
		"env_file list":     "services:\n  s:\n    image: x\n    env_file: [a.env]\n",
		"extends":           "services:\n  s:\n    extends: {file: other.yml, service: s}\n",
		"include":           "include: [other.yml]\nservices: {}\n",
		"braced variable":   "services:\n  s:\n    image: x\n    environment: {URL: \"${SUPABASE_URL}\"}\n",
		"bare variable":     "services:\n  s:\n    image: x\n    environment: {URL: \"$SUPABASE_URL\"}\n",
		"top-level secrets": "services: {}\nsecrets:\n  k: {file: ./k}\n",
		"not yaml":          "services: [\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, raw, goodConfigJSON())
			if err := f.stand.Preflight(context.Background()); !errors.Is(err, ErrUnsafeStand) {
				t.Fatalf("Preflight = %v, want ErrUnsafeStand", err)
			}
			for _, v := range f.runner.verbs() {
				if v == "config" {
					t.Fatal("compose config ran although the raw file is unsafe")
				}
			}
		})
	}
}

func TestPreflightIgnoresDollarInComments(t *testing.T) {
	raw := "# no ${VAR} interpolation here, see $HOME docs\n" + goodRawCompose
	f := newFixture(t, raw, goodConfigJSON())
	if err := f.stand.Preflight(context.Background()); err != nil {
		t.Fatalf("Preflight = %v; a comment is not interpolated", err)
	}
}

func TestPreflightRejectsInterpolationInKeysAndLists(t *testing.T) {
	for name, raw := range map[string]string{
		"list item": "services:\n  s:\n    image: x\n    command: [\"echo\", \"${SECRET}\"]\n",
		"map key":   "services:\n  s:\n    image: x\n    environment:\n      ${KEY}: v\n",
		"nested":    "services:\n  s:\n    image: x\n    healthcheck: {test: [\"CMD-SHELL\", \"curl $URL\"]}\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, raw, goodConfigJSON())
			if err := f.stand.Preflight(context.Background()); !errors.Is(err, ErrUnsafeStand) {
				t.Fatalf("Preflight = %v, want ErrUnsafeStand", err)
			}
		})
	}
}

func TestPreflightRequiresLocalDockerDaemon(t *testing.T) {
	for _, host := range []string{"tcp://10.0.0.5:2376", "ssh://user@build-box", "tcp://127.0.0.1:2375"} {
		f := newFixture(t, goodRawCompose, goodConfigJSON())
		f.stand.getenv = func(k string) string {
			if k == "DOCKER_HOST" {
				return host
			}
			return ""
		}
		if err := f.stand.Preflight(context.Background()); !errors.Is(err, ErrUnsafeStand) {
			t.Errorf("DOCKER_HOST=%s: Preflight = %v, want ErrUnsafeStand", host, err)
		}
	}
	for _, endpoint := range []string{"tcp://192.168.1.20:2376", "ssh://box", ""} {
		f := newFixture(t, goodRawCompose, goodConfigJSON())
		f.runner.outputs["context"] = []byte(endpoint + "\n")
		if err := f.stand.Preflight(context.Background()); !errors.Is(err, ErrUnsafeStand) {
			t.Errorf("context endpoint %q: Preflight = %v, want ErrUnsafeStand", endpoint, err)
		}
	}
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.runner.outputs["context"] = []byte("unix:///var/run/docker.sock\n")
	if err := f.stand.Preflight(context.Background()); err != nil {
		t.Errorf("unix socket endpoint rejected: %v", err)
	}
}

func newScopeClient(t *testing.T) *scope.Client {
	t.Helper()
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	l := scope.Limits{RatePerSecond: scope.MaxRatePerSecond, Burst: scope.MaxBurst, MaxRequests: 1000, MaxDuration: time.Minute}
	c, err := scope.New(l, log)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWaitHealthy(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.stand.health = []config.HealthCheck{{URL: srv.URL + "/api/health", ExpectStatus: 200}}
	if err := f.stand.WaitHealthy(context.Background(), newScopeClient(t)); err != nil {
		t.Fatalf("WaitHealthy: %v", err)
	}
	if hits.Load() < 3 {
		t.Fatalf("hits = %d", hits.Load())
	}
}

func TestWaitHealthyTimesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.stand.timeout = 100 * time.Millisecond
	f.stand.health = []config.HealthCheck{{URL: srv.URL + "/api/health", ExpectStatus: 200}}
	err := f.stand.WaitHealthy(context.Background(), newScopeClient(t))
	if !errors.Is(err, ErrNotHealthy) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err = %v, want ErrNotHealthy mentioning 503", err)
	}
	if !errors.Is(err, ErrHealthBadStatus) || errors.Is(err, ErrHealthNoAnswer) {
		t.Fatalf("err = %v, want ErrHealthBadStatus only", err)
	}
}

// A stand whose app never starts listening must not look like one that
// answers with an error: the two need different fixes.
func TestWaitHealthyNoAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	dead := srv.URL
	srv.Close()
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.stand.timeout = 100 * time.Millisecond
	f.stand.health = []config.HealthCheck{{URL: dead + "/api/health", ExpectStatus: 200}}
	err := f.stand.WaitHealthy(context.Background(), newScopeClient(t))
	if !errors.Is(err, ErrNotHealthy) || !errors.Is(err, ErrHealthNoAnswer) || errors.Is(err, ErrHealthBadStatus) {
		t.Fatalf("err = %v, want ErrHealthNoAnswer only", err)
	}
}

func TestSessionAlwaysTearsDown(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(healthy.Close)
	sick := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	t.Cleanup(sick.Close)
	gone := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	gone.Close()
	boom := errors.New("module failed")
	dockerErr := errors.New("exit status 1")

	cases := []struct {
		name      string
		healthURL string
		errs      map[string]error
		fn        func(context.Context) error
		wantErr   error
		wantVerbs []string
	}{
		{"success", healthy.URL, nil, func(context.Context) error { return nil }, nil,
			[]string{"context", "config", "down", "build", "up", "down"}},
		{"work fails", healthy.URL, nil, func(context.Context) error { return boom }, boom,
			[]string{"context", "config", "down", "build", "up", "down"}},
		{"health answers with error", sick.URL, nil, nil, ErrHealthBadStatus,
			[]string{"context", "config", "down", "build", "up", "logs", "down"}},
		{"health never answers", gone.URL, nil, nil, ErrHealthNoAnswer,
			[]string{"context", "config", "down", "build", "up", "logs", "down"}},
		{"build fails", healthy.URL, map[string]error{"build": dockerErr}, nil, ErrBuildFailed,
			[]string{"context", "config", "down", "build", "logs", "down"}},
		{"up fails", healthy.URL, map[string]error{"up": dockerErr}, nil, ErrStandFailed,
			[]string{"context", "config", "down", "build", "up", "logs", "down"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, goodRawCompose, goodConfigJSON())
			f.stand.timeout = 100 * time.Millisecond
			f.stand.health = []config.HealthCheck{{URL: tc.healthURL, ExpectStatus: 200}}
			for k, v := range tc.errs {
				f.runner.errs[k] = v
			}
			err := f.stand.Session(context.Background(), newScopeClient(t), tc.fn)
			if tc.wantErr == nil && err != nil || tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Session = %v, want %v", err, tc.wantErr)
			}
			// Each cause must be told apart from the others.
			for _, other := range []error{ErrBuildFailed, ErrStandFailed, ErrHealthNoAnswer, ErrHealthBadStatus} {
				if other != tc.wantErr && errors.Is(err, other) {
					t.Fatalf("Session = %v, also matches %v", err, other)
				}
			}
			if got := f.runner.verbs(); !reflect.DeepEqual(got, tc.wantVerbs) {
				t.Fatalf("verbs = %q, want %q", got, tc.wantVerbs)
			}
		})
	}
}

func TestSessionSkipsStandWhenPreflightFails(t *testing.T) {
	f := newFixture(t, "services:\n  s:\n    env_file: .env\n", goodConfigJSON())
	err := f.stand.Session(context.Background(), newScopeClient(t), nil)
	if !errors.Is(err, ErrUnsafeStand) {
		t.Fatalf("err = %v", err)
	}
	for _, v := range f.runner.verbs() {
		if v == "up" || v == "down" {
			t.Fatalf("stand touched after failed preflight: %q", f.runner.verbs())
		}
	}
}

func TestSessionTearsDownAfterCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.stand.health = []config.HealthCheck{{URL: srv.URL, ExpectStatus: 200}}
	ctx, cancel := context.WithCancel(context.Background())
	err := f.stand.Session(ctx, newScopeClient(t), func(context.Context) error {
		cancel() // e.g. Ctrl+C during the run
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	verbs := f.runner.verbs()
	if verbs[len(verbs)-1] != "down" {
		t.Fatalf("last verb = %q, want down", verbs[len(verbs)-1])
	}
}

var adminPromotion = profile.Promotion{
	Service: "db", User: "vesper", Database: "vesper_specter",
	SQL:          `UPDATE "User" SET role = 'ADMIN' WHERE email = :'email'`,
	ExpectOutput: "UPDATE 1",
}

func TestPromoteRunsFixedPsqlCommand(t *testing.T) {
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.runner.outputs["exec"] = []byte("UPDATE 1\n")
	email := "bystander-ab12cd34@specter.localhost"
	if err := f.stand.Promote(context.Background(), adminPromotion, profile.Values{Email: email}); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	file := filepath.Join(f.dir, "docker-compose.specter.yml")
	want := []string{"compose", "--project-name", "specter-vesper", "--project-directory", f.dir, "-f", file,
		"exec", "-T", "db", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-v", "email=" + email,
		"-U", "vesper", "-d", "vesper_specter", "-f", "-"}
	if len(f.runner.calls) != 1 || !reflect.DeepEqual(f.runner.calls[0], want) {
		t.Fatalf("calls:\n got %q\nwant %q", f.runner.calls, want)
	}
	if got := string(f.runner.stdins[0]); got != adminPromotion.SQL+"\n" {
		t.Fatalf("stdin = %q, want the profile SQL unchanged", got)
	}
}

// hostileValues break naive SQL concatenation in different ways: a quote
// ends the literal, a backslash escapes the closing quote, a semicolon
// starts a new statement, and psql syntax could be re-read as a command.
var hostileValues = []string{
	`x'; DROP TABLE promo_probe; --`,
	`a\'; DROP TABLE promo_probe; --`,
	`a\`,
	`a; DROP TABLE promo_probe`,
	`:'email' \! echo pwned`,
	`$$; DROP TABLE promo_probe; $$`,
	`"double" quotes`,
}

// The email reaches psql only as the value of -v email=…; the SQL text is
// the profile template byte for byte, whatever the value holds. psql quotes
// :'email' itself (proved against a real psql in TestPsqlQuotesHostileValues).
func TestPsqlGetsEmailOnlyAsVariable(t *testing.T) {
	for _, email := range hostileValues {
		f := newFixture(t, goodRawCompose, goodConfigJSON())
		f.runner.outputs["exec"] = []byte("UPDATE 1\n")
		if err := f.stand.runPsql(context.Background(), adminPromotion, email); err != nil {
			t.Fatalf("runPsql(%q): %v", email, err)
		}
		if got := string(f.runner.stdins[0]); got != adminPromotion.SQL+"\n" {
			t.Errorf("value %q changed the SQL: %q", email, got)
		}
		args := f.runner.calls[0]
		n := 0
		for i, a := range args {
			if strings.Contains(a, email) {
				n++
				if a != "email="+email || args[i-1] != "-v" {
					t.Errorf("value %q in argv as %q", email, a)
				}
			}
		}
		if n != 1 {
			t.Errorf("value %q appears %d times in argv", email, n)
		}
	}
}

func TestPromoteChecksOutput(t *testing.T) {
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	f.runner.outputs["exec"] = []byte("UPDATE 0\n")
	err := f.stand.Promote(context.Background(), adminPromotion, profile.Values{Email: "nobody@specter.localhost"})
	if err == nil || !strings.Contains(err.Error(), "UPDATE 0") {
		t.Fatalf("err = %v, want output mismatch", err)
	}
}

func TestPromoteRefusesUnsafeValues(t *testing.T) {
	f := newFixture(t, goodRawCompose, goodConfigJSON())
	err := f.stand.Promote(context.Background(), adminPromotion, profile.Values{Email: "x'; DROP TABLE \"User\"; --"})
	if err == nil {
		t.Fatal("Promote accepted an unsafe value")
	}
	if len(f.runner.calls) != 0 {
		t.Fatalf("docker ran despite unsafe value: %q", f.runner.calls)
	}
}

func TestFilteredEnvDropsComposeOverrides(t *testing.T) {
	in := []string{"PATH=/bin", "COMPOSE_FILE=evil.yml", "compose_profiles=x", "COMPOSE_PROJECT_NAME=vesper", "DOCKER_CONFIG=/c", "HOME=/h"}
	got := filteredEnv(in)
	want := []string{"PATH=/bin", "DOCKER_CONFIG=/c", "HOME=/h"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filteredEnv = %q, want %q", got, want)
	}
}
