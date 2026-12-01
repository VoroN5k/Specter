package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/stand"
)

func TestRun(t *testing.T) {
	cases := []struct {
		args     []string
		code     int
		contains string
	}{
		{nil, 2, "usage"},
		{[]string{"bogus"}, 2, "usage"},
		{[]string{"version"}, 0, "specter"},
		{[]string{"scope", "check"}, 2, "usage"},
		{[]string{"scope", "check", "http://localhost:3000/api"}, 0, "in scope"},
		{[]string{"scope", "check", "http://example.com/"}, 1, "out of scope"},
		{[]string{"scope", "check", "http://localhost/", "http://8.8.8.8/"}, 1, "8.8.8.8"},
		{[]string{"stand"}, 2, "usage"},
		{[]string{"stand", "explode"}, 2, "usage"},
		{[]string{"config", "validate", "-c", "does-not-exist.yaml"}, 1, "does-not-exist.yaml"},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		code := run(context.Background(), tc.args, &out, &errOut)
		all := out.String() + errOut.String()
		if code != tc.code || !strings.Contains(all, tc.contains) {
			t.Errorf("run(%q) = %d, output %q; want %d containing %q", tc.args, code, all, tc.code, tc.contains)
		}
	}
}

// writeTarget creates a minimal valid target.yaml with its compose file.
func writeTarget(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "compose.yml"), []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := `name: demo
stand:
  project_dir: .
  compose_files: [compose.yml]
  health: [{url: "http://localhost:14000/api/health"}]
targets: {api: "http://localhost:13000/api", web: "http://localhost:13000"}
` + extra
	path := filepath.Join(dir, "target.yaml")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigValidate(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"config", "validate", "-c", writeTarget(t, "")}, &out, &errOut); code != 0 {
		t.Fatalf("valid config: code %d, %s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "specter-demo") {
		t.Errorf("output does not name the project: %q", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"config", "validate", "-c", writeTarget(t, "force_remote: true\n")}, &out, &errOut); code != 1 {
		t.Fatalf("unknown key accepted: code %d", code)
	}
}

type cliFakeRunner struct{ calls [][]string }

func (f *cliFakeRunner) Docker(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, args)
	switch {
	case args[0] == "context":
		return []byte("npipe:////./pipe/docker_engine\n"), nil
	case contains(args, "config"):
		return []byte(`{"name":"specter-demo","services":{}}`), nil
	}
	return nil, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestReconFailsFastOnBadProfile(t *testing.T) {
	fake := &cliFakeRunner{}
	orig := newRunner
	newRunner = func(io.Writer) stand.Runner { return fake }
	t.Cleanup(func() { newRunner = orig })

	path := writeTarget(t, "profile: bad-profile.yaml\n")
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "bad-profile.yaml"), []byte("name: demo\nremote: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"recon", "-c", path}, &out, &errOut); code != 1 {
		t.Fatalf("code %d: %s%s", code, out.String(), errOut.String())
	}
	if len(fake.calls) != 0 {
		t.Fatalf("docker ran although the profile is invalid: %q", fake.calls)
	}
}

func TestStandCheckRunsPreflightOnly(t *testing.T) {
	fake := &cliFakeRunner{}
	orig := newRunner
	newRunner = func(io.Writer) stand.Runner { return fake }
	t.Cleanup(func() { newRunner = orig })

	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"stand", "check", "-c", writeTarget(t, "")}, &out, &errOut); code != 0 {
		t.Fatalf("code %d: %s%s", code, out.String(), errOut.String())
	}
	for _, c := range fake.calls {
		if contains(c, "up") || contains(c, "down") {
			t.Fatalf("stand check started or stopped the stand: %q", c)
		}
	}
}
