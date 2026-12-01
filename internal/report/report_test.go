package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/modules"
	"github.com/VoroN5k/specter/internal/results"
)

const sampleArtifact = `{
	"schema_version":1,"project_id":"sample-notes","state":"complete",
	"results":[
		{"module":"auth","check_key":"expiry","operation":"GET","resource":"/session","outcome":"pass","test":{"file":"tests/session.ts","name":"expired-session"}},
		{"module":"authz","check_key":"owner-only","operation":"GET","resource":"/notes/{param}","outcome":"violation","test":{"file":"tests/notes.ts","name":"owner-only"}},
		{"module":"ws","check_key":"room-member","operation":"client_to_server","resource":"room:join","outcome":"error","test":{"file":"tests/rooms.ts","name":"room-member"}}
	]
}`

func sampleRegistry(t *testing.T, project string, severity knowledge.Severity) *modules.Registry {
	t.Helper()
	policy := modules.Policy{Severity: severity, Impact: "Private data is exposed.", Fix: "Enforce the ownership rule."}
	registry, err := modules.NewRegistry(project,
		modules.NewCatalogModule("auth", map[knowledge.FindingKey]modules.Policy{
			{Module: "auth", CheckKey: "expiry", Operation: "GET", Resource: "/session"}: policy,
		}),
		modules.NewCatalogModule("authz", map[knowledge.FindingKey]modules.Policy{
			{Module: "authz", CheckKey: "owner-only", Operation: "GET", Resource: "/notes/{param}"}: policy,
		}),
		modules.NewCatalogModule("ws", map[knowledge.FindingKey]modules.Policy{
			{Module: "ws", CheckKey: "room-member", Operation: "client_to_server", Resource: "room:join"}: policy,
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func TestBuildImportsOnlyViolationsUsingProjectPolicy(t *testing.T) {
	for _, tc := range []struct {
		project  string
		severity knowledge.Severity
	}{
		{"sample-notes", knowledge.SeverityHigh},
		{"sample-docs", knowledge.SeverityMedium},
	} {
		t.Run(tc.project, func(t *testing.T) {
			artifact, err := results.Decode(strings.NewReader(strings.Replace(sampleArtifact, "sample-notes", tc.project, 1)))
			if err != nil {
				t.Fatal(err)
			}
			report, err := Build(artifact, sampleRegistry(t, tc.project, tc.severity))
			if err != nil {
				t.Fatal(err)
			}
			if report.ProjectID != tc.project || len(report.Findings) != 1 {
				t.Fatalf("unexpected report: %+v", report)
			}
			if report.State != results.Complete || len(report.Diagnostics) != 1 ||
				report.Diagnostics[0].CheckKey != "room-member" || report.Diagnostics[0].Outcome != results.Error {
				t.Fatalf("unexpected run diagnostics: %+v", report.Diagnostics)
			}
			passID := (knowledge.Finding{Key: knowledge.FindingKey{Module: "auth", CheckKey: "expiry", Operation: "GET", Resource: "/session"}}).ID()
			if len(report.Coverage) != 3 || report.Coverage[passID] != results.Pass ||
				report.Coverage[report.Findings[0].ID] != results.Violation {
				t.Fatalf("unexpected check coverage: %+v", report.Coverage)
			}
			data, err := json.Marshal(report.Findings[0])
			if err != nil {
				t.Fatal(err)
			}
			const want = `{"id":"FINDING_ID","severity":"SEVERITY","status":"suspected","module":"authz","endpoint":{"operation":"GET","resource":"/notes/{param}"},"evidence":{"check_key":"owner-only","outcome":"violation"},"repro":{"file":"tests/notes.ts","name":"owner-only"},"impact":"Private data is exposed.","fix":"Enforce the ownership rule.","chain":[]}`
			id := (knowledge.Finding{Key: knowledge.FindingKey{Module: "authz", CheckKey: "owner-only", Operation: "GET", Resource: "/notes/{param}"}}).ID()
			wantJSON := strings.NewReplacer("FINDING_ID", id, "SEVERITY", string(tc.severity)).Replace(want)
			if string(data) != wantJSON {
				t.Fatalf("finding JSON = %s; want %s", data, wantJSON)
			}
		})
	}
}

func TestBuildRejectsUnmappedResultsAndWrongProject(t *testing.T) {
	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{"wrong project", "sample-notes", "sample-docs"},
		{"unknown check despite pass", `"check_key":"expiry"`, `"check_key":"unknown"`},
		{"unknown module", `"module":"ws"`, `"module":"unknown"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			artifact, err := results.Decode(strings.NewReader(strings.Replace(sampleArtifact, tc.from, tc.to, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Build(artifact, sampleRegistry(t, "sample-notes", knowledge.SeverityHigh)); err == nil {
				t.Fatal("expected classification to fail")
			}
		})
	}
}

func TestRegistryRejectsDuplicateModuleNames(t *testing.T) {
	module := modules.NewCatalogModule("auth", nil)
	if _, err := modules.NewRegistry("sample-notes", module, module); err == nil {
		t.Fatal("expected duplicate module names to fail registration")
	}
}
