package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/knowledge"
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

func (f *cliFakeRunner) DockerInput(ctx context.Context, dir string, _ []byte, args ...string) ([]byte, error) {
	return f.Docker(ctx, dir, args...)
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

// failingRunner is cliFakeRunner with one compose verb failing.
type failingRunner struct {
	cliFakeRunner
	verb string
}

func (f *failingRunner) Docker(ctx context.Context, dir string, args ...string) ([]byte, error) {
	out, _ := f.cliFakeRunner.Docker(ctx, dir, args...)
	if args[0] == "compose" && contains(args, f.verb) {
		return nil, errors.New("exit status 1")
	}
	return out, nil
}

// A stand that does not build must fail recon loudly and leave no
// knowledge.json that could pass for an empty surface.
func TestReconStopsWhenStandBuildFails(t *testing.T) {
	fake := &failingRunner{verb: "build"}
	orig := newRunner
	newRunner = func(io.Writer) stand.Runner { return fake }
	t.Cleanup(func() { newRunner = orig })

	path := writeTarget(t, "reports_dir: reports\n")
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"recon", "-c", path}, &out, &errOut); code != 1 {
		t.Fatalf("code %d: %s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "build failed") || strings.Contains(out.String(), "recon finished") {
		t.Fatalf("output does not name the build failure: %q", out.String())
	}
	_ = filepath.WalkDir(filepath.Dir(path), func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "knowledge.json" {
			t.Errorf("knowledge.json written after a failed build: %s", p)
		}
		return nil
	})
}

// The run summary must say plainly that a promoted actor is test setup, so
// a skimmed report never reads it as a privilege escalation.
func TestKnowledgeSummaryLabelsIntentionalGrants(t *testing.T) {
	k := knowledge.New()
	k.SetActor(knowledge.Actor{Name: "attacker"})
	k.SetActor(knowledge.Actor{Name: "bystander", Roles: []string{"global_admin"},
		Grants: []knowledge.Grant{knowledge.SetupGrant("global_admin")}})
	var out, errOut bytes.Buffer
	writeKnowledge(k, filepath.Join(t.TempDir(), "knowledge.json"), &out, &errOut)
	want := "bystander: role global_admin granted by Specter (intentional test setup, not a finding)"
	if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "attacker:") {
		t.Fatalf("summary = %q, want line %q", out.String(), want)
	}
}
