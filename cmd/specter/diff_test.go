package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/report"
	"github.com/VoroN5k/specter/internal/results"
)

type diffEntry struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func TestDiffTransitions(t *testing.T) {
	tests := []struct {
		key, status  string
		old, current results.Outcome
	}{
		{"new", "new", "", results.Violation},
		{"regressed", "regressed", results.Pass, results.Violation},
		{"still-open", "open", results.Violation, results.Violation},
		{"fixed", "fixed", results.Violation, results.Pass},
		{"missing", "unverified", results.Violation, ""},
		{"skipped", "unverified", results.Violation, results.Skipped},
		{"errored", "unverified", results.Violation, results.Error},
		{"baseline-error", "new", results.Error, results.Violation},
		{"passing", "", results.Pass, results.Pass},
	}
	old, current := emptyDiffReport(), emptyDiffReport()
	want := make([]diffEntry, 0)
	for _, tc := range tests {
		id := addDiffCheck(&old, tc.key, tc.old)
		addDiffCheck(&current, tc.key, tc.current)
		if tc.status != "" {
			want = append(want, diffEntry{id, tc.status})
		}
	}
	slices.SortFunc(want, func(a, b diffEntry) int { return strings.Compare(a.ID, b.ID) })
	checkDiffOutput(t, old, current, want)
}

func TestDiffIncompleteRuns(t *testing.T) {
	for _, tc := range []struct {
		name               string
		old, current       results.Outcome
		oldState, newState results.State
		status             string
	}{
		{"incomplete baseline pass", results.Pass, results.Violation, results.Incomplete, results.Complete, "new"},
		{"incomplete current pass", results.Violation, results.Pass, results.Complete, results.Incomplete, "unverified"},
		{"observed violation in incomplete current", results.Pass, results.Violation, results.Complete, results.Incomplete, "regressed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, current := emptyDiffReport(), emptyDiffReport()
			old.State, current.State = tc.oldState, tc.newState
			id := addDiffCheck(&old, "test-check", tc.old)
			addDiffCheck(&current, "test-check", tc.current)
			checkDiffOutput(t, old, current, []diffEntry{{id, tc.status}})
		})
	}
}

func TestDiffRejectsInvalidReports(t *testing.T) {
	for _, tc := range []struct {
		name, diagnostic string
		change           func(report.Report, string) string
	}{
		{"invalid JSON", "JSON", func(report.Report, string) string { return "{" }},
		{"trailing JSON", "JSON", func(r report.Report, _ string) string { return diffJSON(t, r) + " {}" }},
		{"unsupported version", "schema version", func(r report.Report, _ string) string {
			r.SchemaVersion = 3
			return diffJSON(t, r)
		}},
		{"legacy report with null provenance", "provenance", func(r report.Report, _ string) string {
			return strings.Replace(diffJSON(t, r), `"coverage":`, `"clean_start":null,"coverage":`, 1)
		}},
		{"different projects", "project", func(r report.Report, _ string) string {
			r.ProjectID = "elsewhere"
			return diffJSON(t, r)
		}},
		{"mismatched finding ID", "finding ID", func(r report.Report, _ string) string {
			r.Findings[0].ID = strings.Repeat("a", 64)
			return diffJSON(t, r)
		}},
		{"duplicate finding", "duplicate finding", func(r report.Report, _ string) string {
			r.Findings = append(r.Findings, r.Findings[0])
			return diffJSON(t, r)
		}},
		{"finding contradicts coverage", "coverage", func(r report.Report, id string) string {
			r.Coverage[id] = results.Pass
			return diffJSON(t, r)
		}},
		{"violation has no finding", "finding", func(r report.Report, _ string) string {
			r.Findings = r.Findings[:0]
			return diffJSON(t, r)
		}},
		{"invalid coverage outcome", "coverage", func(r report.Report, id string) string {
			r.Coverage[id] = "unknown"
			return diffJSON(t, r)
		}},
		{"invalid coverage ID", "coverage", func(r report.Report, _ string) string {
			r.Coverage["invalid"] = results.Pass
			return diffJSON(t, r)
		}},
		{"diagnostic contradicts a pass", "coverage", func(r report.Report, _ string) string {
			id := addDiffCheck(&r, "setup-error", results.Error)
			r.Coverage[id] = results.Pass
			return diffJSON(t, r)
		}},
		{"duplicate coverage key", "duplicate", func(r report.Report, id string) string {
			return strings.Replace(diffJSON(t, r), `"coverage":{`, `"coverage":{"`+id+`":"pass",`, 1)
		}},
		{"duplicate coverage field", "duplicate", func(r report.Report, _ string) string {
			return strings.Replace(diffJSON(t, r), `"coverage":`, `"Coverage":{},"coverage":`, 1)
		}},
		{"duplicate Unicode field alias", "duplicate", func(r report.Report, _ string) string {
			return strings.Replace(diffJSON(t, r), `"check_key":`, `"chec\u212a_key":"different","check_key":`, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, current := emptyDiffReport(), emptyDiffReport()
			addDiffCheck(&old, "owner-only", results.Violation)
			id := addDiffCheck(&current, "owner-only", results.Violation)
			code, stdout, stderr := execDiff(t, diffJSON(t, old), tc.change(current, id))
			if code != 1 || stdout != "" || !strings.Contains(stderr, tc.diagnostic) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want rejection mentioning %q", code, stdout, stderr, tc.diagnostic)
			}
		})
	}
}

func TestDiffEmpty(t *testing.T) {
	checkDiffOutput(t, emptyDiffReport(), emptyDiffReport(), []diffEntry{})
}

func TestDiffLargeV1Report(t *testing.T) {
	old := emptyDiffReport()
	// A catalog can reuse one description across many checks.
	impact := strings.Repeat("x", 960<<10)
	var want []diffEntry
	for i := range 35 {
		id := addDiffCheck(&old, "check-"+strconv.Itoa(i), results.Violation)
		old.Findings[i].Impact = impact
		want = append(want, diffEntry{id, "unverified"})
	}
	slices.SortFunc(want, func(a, b diffEntry) int { return strings.Compare(a.ID, b.ID) })
	checkDiffOutput(t, old, emptyDiffReport(), want)
}

func checkDiffOutput(t *testing.T, old, current report.Report, want []diffEntry) {
	t.Helper()
	code, stdout, stderr := execDiff(t, diffJSON(t, old), diffJSON(t, current))
	if code != 0 || stderr != "" {
		t.Fatalf("diff exit %d: %s", code, stderr)
	}
	var got struct {
		ProjectID string      `json:"project_id"`
		Changes   []diffEntry `json:"changes"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.ProjectID != "sample" || !reflect.DeepEqual(got.Changes, want) {
		t.Fatalf("wrong diff: %s, want changes %+v", stdout, want)
	}
}

func emptyDiffReport() report.Report {
	return report.Report{
		SchemaVersion: 1, ProjectID: "sample", State: results.Complete,
		Findings: []report.Finding{}, Coverage: map[string]results.Outcome{}, Diagnostics: []results.CheckResult{},
	}
}

func addDiffCheck(r *report.Report, check string, outcome results.Outcome) string {
	key := knowledge.FindingKey{Module: "authz", CheckKey: check, Operation: "GET", Resource: "/notes/{param}"}
	id := key.ID()
	test := results.TestRef{File: "tests/notes.ts", Name: "checks note ownership"}
	if outcome != "" {
		r.Coverage[id] = outcome
	}
	if outcome == results.Violation {
		r.Findings = append(r.Findings, report.Finding{
			ID: id, Severity: knowledge.SeverityHigh, Status: "suspected", Module: key.Module,
			Endpoint: report.Endpoint{Operation: key.Operation, Resource: key.Resource},
			Evidence: report.Evidence{CheckKey: check, Outcome: outcome}, Repro: test,
			Impact: "Private data is exposed.", Fix: "Enforce ownership.", Chain: []string{},
		})
	}
	if outcome == results.Error {
		r.Diagnostics = append(r.Diagnostics, results.CheckResult{
			Module: key.Module, CheckKey: check, Operation: key.Operation, Resource: key.Resource,
			Outcome: outcome, Test: test,
		})
	}
	return id
}

func diffJSON(t *testing.T, r report.Report) string {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func execDiff(t *testing.T, old, current string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	oldPath, currentPath := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	for path, content := range map[string]string{oldPath: old, currentPath: current} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"diff", oldPath, currentPath}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
