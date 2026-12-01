package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/report"
)

func TestReportImport(t *testing.T) {
	const artifact = `{
		"schema_version":1,"project_id":"sample","state":"complete",
		"results":[{"module":"authz","check_key":"owner-only","operation":"GET","resource":"/notes/{param}",
			"outcome":"violation","test":{"file":"tests/notes.ts","name":"owner's access"}}]
	}`
	const catalog = `schema_version: 1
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
	for _, tc := range []struct {
		name        string
		catalog     string
		code        int
		errorSubstr string
	}{
		{"valid report with a finding", catalog, 0, ""},
		{"wrong project", strings.Replace(catalog, "sample", "other", 1), 1, "project"},
		{"unknown YAML field", catalog + "typo: false\n", 1, "catalog"},
		{"unsupported schema", strings.Replace(catalog, ": 1", ": 2", 1), 1, "catalog"},
		{"invalid severity", strings.Replace(catalog, "high", "urgent", 1), 1, "policy"},
		{"invalid resource", strings.Replace(catalog, "/notes/{param}", "/notes?secret=value", 1), 1, "route"},
		{"duplicate check", catalog + strings.SplitN(catalog, "checks:\n", 2)[1], 1, "duplicate"},
		{"trailing document", catalog + "---\nchecks: []\n", 1, "catalog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			resultPath := filepath.Join(dir, "results.json")
			catalogPath := filepath.Join(dir, "catalog.yaml")
			for path, content := range map[string]string{resultPath: artifact, catalogPath: tc.catalog} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"report", "import", resultPath, catalogPath}, &stdout, &stderr)
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.code, &stderr)
			}
			if tc.code != 0 {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.errorSubstr) {
					t.Fatalf("unexpected import error: stdout = %q, stderr = %q", &stdout, &stderr)
				}
				return
			}
			var got report.Report
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if stderr.Len() != 0 || got.ProjectID != "sample" || len(got.Findings) != 1 ||
				got.Findings[0].Severity != "high" || got.Findings[0].Repro.Name != "owner's access" {
				t.Fatalf("unexpected report: %s; stderr: %s", &stdout, &stderr)
			}
		})
	}
}
