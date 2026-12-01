package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/report"
	"github.com/VoroN5k/specter/internal/results"
)

func TestReportMarkdownEmptyV1(t *testing.T) {
	r := emptyDiffReport()
	addDiffCheck(&r, "passing", results.Pass)
	code, stdout, stderr := execReportMarkdown(t, diffJSON(t, r))
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	for _, want := range []string{"# Specter report", "sample", "complete", "Pass: 1", "No findings."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in %s", want, stdout)
		}
	}
}

func TestReportMarkdownConfirmedV2(t *testing.T) {
	r := emptyDiffReport()
	clean := true
	r.SchemaVersion = 2
	r.Provenance = results.Provenance{
		RunID: "10000000-0000-4000-8000-000000000001", FixtureID: "10000000-0000-4000-8000-000000000002",
		CleanStart: &clean,
	}
	r.ConfirmedAgainst = &results.Provenance{
		RunID: "10000000-0000-4000-8000-000000000003", FixtureID: "10000000-0000-4000-8000-000000000004",
		CleanStart: &clean,
	}
	addDiffCheck(&r, "first", results.Violation)
	addDiffCheck(&r, "second", results.Violation)
	r.Findings[0].Status = "confirmed"
	slices.SortFunc(r.Findings, func(a, b report.Finding) int { return strings.Compare(b.ID, a.ID) })
	code, stdout, stderr := execReportMarkdown(t, diffJSON(t, r))
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	first := strings.Index(stdout, r.Findings[1].ID)
	second := strings.Index(stdout, r.Findings[0].ID)
	if first < 0 || second <= first {
		t.Fatalf("findings are not in ID order: %s", stdout)
	}
	for _, want := range []string{"Status: confirmed", "Status: suspected", "Violation: 2", "/notes/{param}", "checks note ownership"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in %s", want, stdout)
		}
	}
	slices.Reverse(r.Findings)
	code, reordered, stderr := execReportMarkdown(t, diffJSON(t, r))
	if code != 0 || reordered != stdout {
		t.Fatalf("reordering input changed output: exit %d, stderr %q, stdout %q", code, stderr, reordered)
	}
}

func TestReportMarkdownEscapesImportedText(t *testing.T) {
	r := emptyDiffReport()
	r.State = results.Incomplete
	addDiffCheck(&r, "finding", results.Violation)
	addDiffCheck(&r, "setup-error", results.Error)
	addDiffCheck(&r, "skipped-check", results.Skipped)
	r.Findings[0].Impact = "Read [guide](https://example.invalid)\n# Fake heading"
	r.Findings[0].Fix = "<details>*Fix*</details>"
	r.Diagnostics[0].Test.Name = "<script>diagnostic</script>"
	code, stdout, stderr := execReportMarkdown(t, diffJSON(t, r))
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	for _, unwanted := range []string{"[guide]", "https://", "\n# Fake heading", "<details>", "*Fix*", "<script>"} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("active Markdown or HTML %q in %s", unwanted, stdout)
		}
	}
	for _, want := range []string{"Fake heading", "incomplete", "Skipped: 1", "Error: 1", "## Diagnostics", "diagnostic", "setup-error"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in %s", want, stdout)
		}
	}
}

func TestReportMarkdownRejectsContradictoryCoverage(t *testing.T) {
	r := emptyDiffReport()
	id := addDiffCheck(&r, "finding", results.Violation)
	r.Coverage[id] = results.Pass
	code, stdout, stderr := execReportMarkdown(t, diffJSON(t, r))
	if code != 1 || stdout != "" || !strings.Contains(stderr, "coverage") {
		t.Fatalf("exit %d, stdout %q, stderr %q; want coverage rejection", code, stdout, stderr)
	}
}

func execReportMarkdown(t *testing.T, data string) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"report", "markdown", path}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
