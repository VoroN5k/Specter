// Package config loads and validates target.yaml. Every URL in it must pass
// scope checks at load time, unknown keys are errors, and limits can only be
// set within scope's hard ceilings. There is no key that changes scope.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/VoroN5k/specter/internal/scope"
)

const (
	maxConfigSize = 1 << 20

	// DefaultStartupTimeout bounds how long the stand may take to get healthy.
	DefaultStartupTimeout = 5 * time.Minute
	maxStartupTimeout     = 30 * time.Minute
)

// ErrTooLarge is returned for config files above 1 MiB.
var ErrTooLarge = errors.New("config: file too large")

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// Target is a validated target.yaml with paths resolved to absolute form.
type Target struct {
	Name       string
	Stand      Stand
	Targets    Endpoints
	Limits     scope.Limits
	ReportsDir string
	Profile    string // absolute path of the project profile, or empty
}

// Stand describes the disposable docker-compose stand.
type Stand struct {
	ProjectDir     string
	ComposeFiles   []string
	StartupTimeout time.Duration
	Health         []HealthCheck
}

// HealthCheck is one URL that must answer ExpectStatus before a run starts.
type HealthCheck struct {
	URL          string
	ExpectStatus int
}

// Endpoints are the entry points of the application under test.
type Endpoints struct {
	API string
	Web string
	WS  string // optional; Socket.io base URL
}

// raw mirrors the YAML layout; pointers mark optional values.
type raw struct {
	Name  string `yaml:"name"`
	Stand struct {
		ProjectDir     string         `yaml:"project_dir"`
		ComposeFiles   []string       `yaml:"compose_files"`
		StartupTimeout *time.Duration `yaml:"startup_timeout"`
		Health         []struct {
			URL          string `yaml:"url"`
			ExpectStatus *int   `yaml:"expect_status"`
		} `yaml:"health"`
	} `yaml:"stand"`
	Targets struct {
		API string `yaml:"api"`
		Web string `yaml:"web"`
		WS  string `yaml:"ws"`
	} `yaml:"targets"`
	Limits struct {
		RatePerSecond *float64       `yaml:"rate_per_second"`
		Burst         *int           `yaml:"burst"`
		MaxRequests   *int           `yaml:"max_requests"`
		MaxDuration   *time.Duration `yaml:"max_duration"`
	} `yaml:"limits"`
	ReportsDir string `yaml:"reports_dir"`
	Profile    string `yaml:"profile"`
}

// Load reads and validates the file at path. Relative paths inside it are
// resolved against the file's directory.
func Load(path string) (*Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if len(data) > maxConfigSize {
		return nil, ErrTooLarge
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg, err := Parse(data, filepath.Dir(abs))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse validates YAML data; baseDir anchors relative paths.
func Parse(data []byte, baseDir string) (*Target, error) {
	var r raw
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config: empty file")
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("config: exactly one YAML document is allowed")
	}

	if !nameRe.MatchString(r.Name) {
		return nil, fmt.Errorf("config: name %q must be 1-32 chars of a-z, 0-9 and '-'", r.Name)
	}
	t := &Target{Name: r.Name}

	var err error
	if t.Stand, err = parseStand(r, baseDir); err != nil {
		return nil, err
	}
	if t.Targets, err = parseEndpoints(r); err != nil {
		return nil, err
	}
	if t.Limits, err = parseLimits(r); err != nil {
		return nil, err
	}
	reports := r.ReportsDir
	if reports == "" {
		reports = "reports"
	}
	t.ReportsDir = resolve(baseDir, reports)
	if r.Profile != "" {
		t.Profile = resolve(baseDir, r.Profile)
		if fi, err := os.Stat(t.Profile); err != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("config: profile %q not found", t.Profile)
		}
	}
	return t, nil
}

func resolve(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

func parseStand(r raw, baseDir string) (Stand, error) {
	var s Stand
	if r.Stand.ProjectDir == "" {
		return s, errors.New("config: stand.project_dir is required")
	}
	s.ProjectDir = resolve(baseDir, r.Stand.ProjectDir)
	if fi, err := os.Stat(s.ProjectDir); err != nil || !fi.IsDir() {
		return s, fmt.Errorf("config: stand.project_dir %q is not a directory", s.ProjectDir)
	}
	if len(r.Stand.ComposeFiles) == 0 {
		return s, errors.New("config: stand.compose_files must list at least one file")
	}
	for _, f := range r.Stand.ComposeFiles {
		p := resolve(s.ProjectDir, f)
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
			return s, fmt.Errorf("config: compose file %q not found", p)
		}
		s.ComposeFiles = append(s.ComposeFiles, p)
	}

	s.StartupTimeout = DefaultStartupTimeout
	if d := r.Stand.StartupTimeout; d != nil {
		if *d <= 0 || *d > maxStartupTimeout {
			return s, fmt.Errorf("config: stand.startup_timeout %v must be in (0, %v]", *d, maxStartupTimeout)
		}
		s.StartupTimeout = *d
	}

	if len(r.Stand.Health) == 0 {
		return s, errors.New("config: stand.health must list at least one check")
	}
	for i, h := range r.Stand.Health {
		if err := checkURL(h.URL, "http", "https"); err != nil {
			return s, fmt.Errorf("config: stand.health[%d].url: %w", i, err)
		}
		status := 200
		if h.ExpectStatus != nil {
			status = *h.ExpectStatus
		}
		if status < 100 || status > 599 {
			return s, fmt.Errorf("config: stand.health[%d].expect_status %d is not an HTTP status", i, status)
		}
		s.Health = append(s.Health, HealthCheck{URL: h.URL, ExpectStatus: status})
	}
	return s, nil
}

func parseEndpoints(r raw) (Endpoints, error) {
	e := Endpoints{API: r.Targets.API, Web: r.Targets.Web, WS: r.Targets.WS}
	if err := checkURL(e.API, "http", "https"); err != nil {
		return e, fmt.Errorf("config: targets.api: %w", err)
	}
	if err := checkURL(e.Web, "http", "https"); err != nil {
		return e, fmt.Errorf("config: targets.web: %w", err)
	}
	if e.WS != "" {
		if err := checkURL(e.WS, "http", "https", "ws", "wss"); err != nil {
			return e, fmt.Errorf("config: targets.ws: %w", err)
		}
	}
	return e, nil
}

// checkURL requires an in-scope URL with one of the given schemes.
func checkURL(raw string, schemes ...string) error {
	if raw == "" {
		return errors.New("is required")
	}
	u, err := scope.ParseURL(raw)
	if err != nil {
		return err
	}
	for _, s := range schemes {
		if strings.EqualFold(u.Scheme, s) {
			return nil
		}
	}
	return fmt.Errorf("scheme %q not allowed here (want %s)", u.Scheme, strings.Join(schemes, ", "))
}

func parseLimits(r raw) (scope.Limits, error) {
	l := scope.DefaultLimits()
	if v := r.Limits.RatePerSecond; v != nil {
		l.RatePerSecond = *v
	}
	if v := r.Limits.Burst; v != nil {
		l.Burst = *v
	}
	if v := r.Limits.MaxRequests; v != nil {
		l.MaxRequests = *v
	}
	if v := r.Limits.MaxDuration; v != nil {
		l.MaxDuration = *v
	}
	if err := l.Validate(); err != nil {
		return l, fmt.Errorf("config: limits: %w", err)
	}
	return l, nil
}
