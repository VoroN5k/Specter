package stand

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/profile"
)

// TestPsqlQuotesHostileValues runs the real promotion path (docker compose
// exec, psql -v, SQL on stdin) against a throwaway Postgres and checks that
// every hostile value is stored literally and nothing else runs. It needs a
// local Docker daemon and the postgres:17-alpine image, so it only runs
// with SPECTER_DOCKER_TESTS=1.
func TestPsqlQuotesHostileValues(t *testing.T) {
	if os.Getenv("SPECTER_DOCKER_TESTS") != "1" {
		t.Skip("set SPECTER_DOCKER_TESTS=1 to run against a real psql")
	}
	dir := t.TempDir()
	compose := `services:
  db:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: probe
      POSTGRES_PASSWORD: probe
      POSTGRES_DB: probe
    tmpfs: [/var/lib/postgresql/data]
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yml"), []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Target{Name: "psqlprobe"}
	cfg.Stand.ProjectDir = dir
	cfg.Stand.ComposeFiles = []string{filepath.Join(dir, "compose.yml")}
	s, err := New(cfg, ExecRunner{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := s.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Down(context.Background()) })
	if err := s.Up(ctx); err != nil {
		t.Fatal(err)
	}
	psql := func(sql string) string {
		t.Helper()
		out, err := s.runner.Docker(ctx, s.dir, s.compose("exec", "-T", "db",
			"psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", "probe", "-d", "probe", "-c", sql)...)
		if err != nil {
			t.Fatalf("psql %q: %v", sql, err)
		}
		return strings.TrimSpace(string(out))
	}
	ready := false
	for i := 0; i < 60 && !ready; i++ {
		_, err := s.runner.Docker(ctx, s.dir, s.compose("exec", "-T", "db", "pg_isready", "-U", "probe", "-d", "probe")...)
		ready = err == nil
		if !ready {
			time.Sleep(time.Second)
		}
	}
	if !ready {
		t.Fatal("postgres did not become ready")
	}
	psql(`CREATE TABLE promo_probe (id serial PRIMARY KEY, email text NOT NULL)`)

	insert := profile.Promotion{Service: "db", User: "probe", Database: "probe",
		SQL: `INSERT INTO promo_probe (email) VALUES (:'email')`, ExpectOutput: "INSERT 0 1"}
	for _, v := range hostileValues {
		if err := s.runPsql(ctx, insert, v); err != nil {
			t.Fatalf("runPsql(%q): %v", v, err)
		}
	}
	// One row per value, stored byte for byte, and the table still exists.
	got := psql(`SELECT count(*) FROM promo_probe`)
	if got != "7" || len(hostileValues) != 7 {
		t.Fatalf("rows = %s, want %d", got, len(hostileValues))
	}
	for _, v := range hostileValues {
		lit := "'" + strings.ReplaceAll(v, "'", "''") + "'" // reference quoting, test side only
		if n := psql(`SELECT count(*) FROM promo_probe WHERE email = ` + lit); n != "1" {
			t.Errorf("value %q stored %s times, want exactly once", v, n)
		}
	}
}
