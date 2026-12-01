package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/report"
)

const (
	firstRun       = "00000000-0000-4000-8000-000000000001"
	firstFixture   = "00000000-0000-4000-8000-000000000002"
	repeatRun      = "00000000-0000-4000-8000-000000000003"
	repeatFixture  = "00000000-0000-4000-8000-000000000004"
	confirmCatalog = `schema_version: 1
project_id: sample
checks:
  - module: authz
    check_key: owner-only
    operation: GET
    resource: /notes/{param}
    severity: high
    impact: Private data is exposed.
    fix: Enforce ownership.
`
)

func TestReportConfirm(t *testing.T) {
	first := runArtifact(firstRun, firstFixture)
	repeat := runArtifact(repeatRun, repeatFixture)
	for _, tc := range []struct {
		name, baseline, current, status, diagnostic string
	}{
		{"independent complete repeats", first, repeat, "confirmed", ""},
		{"same artifact replay", first, first, "", "run ID"},
		{"same fixture", first, strings.Replace(repeat, repeatFixture, firstFixture, 1), "", "fixture ID"},
		{"different project", first, strings.Replace(repeat, `"sample"`, `"other"`, 1), "", "project"},
		{"legacy baseline", legacyArtifact(first), repeat, "suspected", ""},
		{"legacy repeat", first, legacyArtifact(repeat), "suspected", ""},
		{"legacy artifact with null provenance", first, strings.Replace(legacyArtifact(repeat), `"results":`, `"clean_start":null,"results":`, 1), "", "provenance"},
		{"missing v2 provenance", first, strings.Replace(repeat, fmt.Sprintf(`"run_id":%q,`, repeatRun), "", 1), "", "run ID"},
		{"fixture not clean", first, strings.Replace(repeat, `"clean_start":true`, `"clean_start":false`, 1), "suspected", ""},
		{"incomplete baseline", strings.Replace(first, `"complete"`, `"incomplete"`, 1), repeat, "suspected", ""},
		{"incomplete repeat", first, strings.Replace(repeat, `"complete"`, `"incomplete"`, 1), "suspected", ""},
		{"complete repeat passes", first, strings.Replace(repeat, `"violation"`, `"pass"`, 1), "", ""},
		{"baseline passes", strings.Replace(first, `"violation"`, `"pass"`, 1), repeat, "suspected", ""},
		{"duplicate clean start", first, strings.Replace(repeat, `"clean_start":true`, `"CLEAN_START":false,"clean_start":true`, 1), "", "duplicate"},
		{"duplicate outcome", first, strings.Replace(repeat, `"outcome":"violation"`, `"outcome":"pass","outcome":"violation"`, 1), "", "duplicate"},
		{"complete run with error", first, strings.Replace(repeat, `"violation"`, `"error"`, 1), "", "complete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := execReportConfirm(t, tc.baseline, tc.current)
			if tc.diagnostic != "" {
				if code != 1 || stdout != "" || !strings.Contains(stderr, tc.diagnostic) {
					t.Fatalf("exit %d, stdout %q, stderr %q; want rejection mentioning %q", code, stdout, stderr, tc.diagnostic)
				}
				return
			}
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			var got report.Report
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatal(err)
			}
			if tc.status == "" {
				if len(got.Findings) != 0 {
					t.Fatalf("repeat passed, got findings: %s", stdout)
				}
			} else if len(got.Findings) != 1 || got.Findings[0].Status != tc.status {
				t.Fatalf("want finding status %q; got %s", tc.status, stdout)
			}
			if tc.status == "confirmed" {
				if got.SchemaVersion != 2 || got.RunID != repeatRun || got.FixtureID != repeatFixture ||
					got.ConfirmedAgainst == nil || got.ConfirmedAgainst.RunID != firstRun || got.ConfirmedAgainst.FixtureID != firstFixture {
					t.Fatalf("missing confirmation provenance: %s", stdout)
				}
			} else if got.ConfirmedAgainst != nil {
				t.Fatalf("unexpected confirmation provenance: %s", stdout)
			}
			// A confirmation report belongs to the same diff workflow as v1.
			code, _, stderr = execDiff(t, diffJSON(t, emptyDiffReport()), stdout)
			if code != 0 {
				t.Fatalf("diff rejected confirmation report: %s", stderr)
			}
		})
	}
}

func TestReportImportV2(t *testing.T) {
	dir := t.TempDir()
	input, catalog := filepath.Join(dir, "results.json"), filepath.Join(dir, "catalog.yaml")
	for path, content := range map[string]string{input: runArtifact(firstRun, firstFixture), catalog: confirmCatalog} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"report", "import", input, catalog}, &stdout, &stderr); code != 0 {
		t.Fatalf("import exit %d: %s", code, &stderr)
	}
	var got report.Report
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != 2 || got.RunID != firstRun || got.FixtureID != firstFixture ||
		!got.IsClean() || got.ConfirmedAgainst != nil ||
		len(got.Findings) != 1 || got.Findings[0].Status != "suspected" {
		t.Fatalf("unexpected imported report: %s", &stdout)
	}
}

func TestDiffRejectsInvalidConfirmation(t *testing.T) {
	code, confirmed, stderr := execReportConfirm(t, runArtifact(firstRun, firstFixture), runArtifact(repeatRun, repeatFixture))
	if code != 0 {
		t.Fatalf("confirmation exit %d: %s", code, stderr)
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]json.RawMessage)
	}{
		{"confirmed without provenance", func(r map[string]json.RawMessage) { delete(r, "confirmed_against") }},
		{"confirmed with null provenance", func(r map[string]json.RawMessage) { r["confirmed_against"] = json.RawMessage("null") }},
		{"provenance without confirmed finding", func(r map[string]json.RawMessage) {
			r["findings"] = bytes.ReplaceAll(r["findings"], []byte(`"confirmed"`), []byte(`"suspected"`))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(confirmed), &fields); err != nil {
				t.Fatal(err)
			}
			tc.change(fields)
			data, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := execDiff(t, diffJSON(t, emptyDiffReport()), string(data))
			if code != 1 || stdout != "" || !strings.Contains(stderr, "confirmation provenance") {
				t.Fatalf("exit %d, stdout %q, stderr %q; want confirmation provenance error", code, stdout, stderr)
			}
		})
	}
}

func runArtifact(runID, fixtureID string) string {
	return fmt.Sprintf(`{
		"schema_version":2,"project_id":"sample","state":"complete",
		"run_id":%q,"fixture_id":%q,"clean_start":true,
		"results":[{"module":"authz","check_key":"owner-only","operation":"GET","resource":"/notes/{param}",
			"outcome":"violation","test":{"file":"tests/notes.ts","name":"owner's access"}}]
	}`, runID, fixtureID)
}

func legacyArtifact(input string) string {
	lines := strings.Split(input, "\n")
	return strings.Replace(strings.Join(append(lines[:2], lines[3:]...), "\n"), `"schema_version":2`, `"schema_version":1`, 1)
}

func execReportConfirm(t *testing.T, baseline, repeat string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	args := []string{"report", "confirm"}
	for _, input := range []struct{ name, data string }{
		{"first.json", baseline}, {"repeat.json", repeat}, {"catalog.yaml", confirmCatalog},
	} {
		path := filepath.Join(dir, input.name)
		if err := os.WriteFile(path, []byte(input.data), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, path)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
