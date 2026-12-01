package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoroN5k/specter/internal/scope"
)

const validYAML = `
name: vesper
stand:
  project_dir: app
  compose_files: [docker-compose.specter.yml]
  startup_timeout: 4m
  health:
    - url: http://localhost:14000/api/health
      expect_status: 200
    - url: http://localhost:13000/
targets:
  api: http://localhost:13000/api
  web: http://localhost:13000
  ws: http://localhost:14000
limits:
  rate_per_second: 3
  max_requests: 500
`

// fixture creates base/app/docker-compose.specter.yml and returns base.
func fixture(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	app := filepath.Join(base, "app")
	if err := os.Mkdir(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "docker-compose.specter.yml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return base
}

func TestParseValid(t *testing.T) {
	base := fixture(t)
	cfg, err := Parse([]byte(validYAML), base)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Name != "vesper" {
		t.Errorf("Name = %q", cfg.Name)
	}
	if want := filepath.Join(base, "app"); cfg.Stand.ProjectDir != want {
		t.Errorf("ProjectDir = %q, want %q", cfg.Stand.ProjectDir, want)
	}
	if want := filepath.Join(base, "app", "docker-compose.specter.yml"); len(cfg.Stand.ComposeFiles) != 1 || cfg.Stand.ComposeFiles[0] != want {
		t.Errorf("ComposeFiles = %q", cfg.Stand.ComposeFiles)
	}
	if cfg.Stand.StartupTimeout != 4*time.Minute {
		t.Errorf("StartupTimeout = %v", cfg.Stand.StartupTimeout)
	}
	if len(cfg.Stand.Health) != 2 || cfg.Stand.Health[1].ExpectStatus != 200 {
		t.Errorf("Health = %+v (expect_status should default to 200)", cfg.Stand.Health)
	}
	def := scope.DefaultLimits()
	want := scope.Limits{RatePerSecond: 3, Burst: def.Burst, MaxRequests: 500, MaxDuration: def.MaxDuration}
	if cfg.Limits != want {
		t.Errorf("Limits = %+v, want %+v", cfg.Limits, want)
	}
	if cfg.ReportsDir != filepath.Join(base, "reports") {
		t.Errorf("ReportsDir = %q", cfg.ReportsDir)
	}
}

func TestParseDefaults(t *testing.T) {
	base := fixture(t)
	src := `
name: v
stand:
  project_dir: app
  compose_files: [docker-compose.specter.yml]
  health: [{url: "http://localhost:1/"}]
targets: {api: "http://localhost:1/api", web: "http://localhost:1/"}
`
	cfg, err := Parse([]byte(src), base)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Stand.StartupTimeout != DefaultStartupTimeout {
		t.Errorf("StartupTimeout = %v", cfg.Stand.StartupTimeout)
	}
	if cfg.Limits != scope.DefaultLimits() {
		t.Errorf("Limits = %+v", cfg.Limits)
	}
}

func TestParseRejects(t *testing.T) {
	base := fixture(t)
	mutate := func(old, new string) string {
		if !strings.Contains(validYAML, old) {
			t.Fatalf("fixture does not contain %q", old)
		}
		return strings.Replace(validYAML, old, new, 1)
	}
	cases := map[string]string{
		"unknown top-level key":  validYAML + "force_remote: true\n",
		"unknown nested key":     mutate("startup_timeout: 4m", "startup_timeout: 4m\n  allow_remote: true"),
		"unknown limits key":     mutate("max_requests: 500", "max_requests: 500\n  unlimited: true"),
		"second document":        validYAML + "---\nname: other\n",
		"empty":                  "",
		"bad name":               mutate("name: vesper", "name: Vesper_Prod"),
		"name with slash":        mutate("name: vesper", "name: ../x"),
		"missing project dir":    mutate("project_dir: app", "project_dir: nope"),
		"missing compose file":   mutate("[docker-compose.specter.yml]", "[missing.yml]"),
		"no compose files":       mutate("[docker-compose.specter.yml]", "[]"),
		"timeout too long":       mutate("startup_timeout: 4m", "startup_timeout: 3h"),
		"negative timeout":       mutate("startup_timeout: 4m", "startup_timeout: -1m"),
		"no health checks":       mutate("  health:\n    - url: http://localhost:14000/api/health\n      expect_status: 200\n    - url: http://localhost:13000/\n", ""),
		"external health url":    mutate("http://localhost:14000/api/health", "http://example.com/health"),
		"metadata health url":    mutate("http://localhost:14000/api/health", "http://169.254.169.254/"),
		"ws health url":          mutate("http://localhost:14000/api/health", "ws://localhost:14000/"),
		"bad expect status":      mutate("expect_status: 200", "expect_status: 42"),
		"external api":           mutate("api: http://localhost:13000/api", "api: https://vesper.fly.dev/api"),
		"private web":            mutate("web: http://localhost:13000", "web: http://192.168.1.10:3000"),
		"userinfo web":           mutate("web: http://localhost:13000", "web: http://localhost@evil.com"),
		"missing api":            mutate("  api: http://localhost:13000/api\n", ""),
		"external ws":            mutate("ws: http://localhost:14000", "ws: wss://example.com/rt"),
		"rate above ceiling":     mutate("rate_per_second: 3", "rate_per_second: 1000"),
		"zero rate":              mutate("rate_per_second: 3", "rate_per_second: 0"),
		"budget above ceiling":   mutate("max_requests: 500", "max_requests: 99999999"),
		"duration above ceiling": mutate("max_requests: 500", "max_requests: 500\n  max_duration: 100h"),
		"wrong type":             mutate("max_requests: 500", "max_requests: lots"),
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(src), base); err == nil {
				t.Fatalf("Parse succeeded, want error")
			}
		})
	}
}

func TestParseProfilePath(t *testing.T) {
	base := fixture(t)
	if err := os.WriteFile(filepath.Join(base, "demo.yaml"), []byte("name: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]byte(validYAML+"profile: demo.yaml\n"), base)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Profile != filepath.Join(base, "demo.yaml") {
		t.Errorf("Profile = %q", cfg.Profile)
	}
	if _, err := Parse([]byte(validYAML+"profile: missing.yaml\n"), base); err == nil {
		t.Error("missing profile file accepted")
	}
	cfg, err = Parse([]byte(validYAML), base)
	if err != nil || cfg.Profile != "" {
		t.Errorf("profile should be optional: %q, %v", cfg.Profile, err)
	}
}

func TestLoadResolvesRelativeToFile(t *testing.T) {
	base := fixture(t)
	path := filepath.Join(base, "target.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Stand.ProjectDir != filepath.Join(base, "app") {
		t.Errorf("ProjectDir = %q", cfg.Stand.ProjectDir)
	}
}

func TestLoadRejectsHugeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target.yaml")
	if err := os.WriteFile(path, make([]byte, maxConfigSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
