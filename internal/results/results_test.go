package results

import (
	"strings"
	"testing"
)

const artifactJSON = `{
	"schema_version": 1,
	"project_id": "sample-messenger",
	"state": "complete",
	"results": [
		{"module":"auth","check_key":"session-policy","operation":"GET","resource":"/session/{param}","outcome":"pass","test":{"file":"tests/session.spec.ts","name":"expired-session"}},
		{"module":"ws","check_key":"room-policy","operation":"client_to_server","resource":"room:join","outcome":"violation","test":{"file":"tests/socket.spec.ts","name":"room-membership"}},
		{"module":"authz","check_key":"owner-policy","operation":"GET","resource":"/document","outcome":"error","test":{"file":"tests/document.spec.ts","name":"owner-access"}},
		{"module":"authz","check_key":"sharing-policy","operation":"POST","resource":"/document","outcome":"skipped","test":{"file":"tests/document.spec.ts","name":"sharing"}}
	]
}`

func TestDecodeArtifact(t *testing.T) {
	for _, project := range []string{"sample-messenger", "sample-notes"} {
		t.Run(project, func(t *testing.T) {
			artifact, err := Decode(strings.NewReader(strings.Replace(artifactJSON, "sample-messenger", project, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if artifact.ProjectID != project || artifact.State != Complete || len(artifact.Results) != 4 {
				t.Fatalf("unexpected artifact: %+v", artifact)
			}
			if got := artifact.Results[1]; got.Outcome != Violation || got.Key().Resource != "room:join" || got.Test.File != "tests/socket.spec.ts" {
				t.Fatalf("unexpected result: %+v", got)
			}
		})
	}
}

func TestDecodePreservesPrintableTestNames(t *testing.T) {
	for _, name := range []string{"preserves the caller's session", "Перевіряє «мій сеанс»"} {
		t.Run(name, func(t *testing.T) {
			artifact, err := Decode(strings.NewReader(strings.Replace(artifactJSON, "expired-session", name, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if got := artifact.Results[0].Test.Name; got != name {
				t.Fatalf("test name = %q, want %q", got, name)
			}
		})
	}
}

func TestDecodeRejectsInvalidArtifact(t *testing.T) {
	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{"unknown version", `"schema_version": 1`, `"schema_version": 3`},
		{"v2 missing provenance", `"schema_version": 1`, `"schema_version": 2`},
		{"missing inventory", `"results": [`, `"unknown": [`},
		{"unknown outcome", `"outcome":"pass"`, `"outcome":"failed"`},
		{"duplicate check", `"check_key":"sharing-policy","operation":"POST"`, `"check_key":"owner-policy","operation":"GET"`},
		{"raw log", `"outcome":"pass"`, `"outcome":"pass","log":"private"`},
		{"absolute path", "tests/session.spec.ts", "C:/private/session.spec.ts"},
		{"path traversal", "tests/session.spec.ts", "tests/../../private/session.spec.ts"},
		{"empty test name", "expired-session", ""},
		{"multiline test name", "expired-session", `expired\nsession`},
		{"test name with control character", "expired-session", `expired\u202esession`},
		{"oversized test name", "expired-session", strings.Repeat("і", 257)},
		{"concrete query", "/session/{param}", "/session?secret=value"},
		{"trailing input", "\n}", "\n} {}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode(strings.NewReader(strings.Replace(artifactJSON, tc.from, tc.to, 1))); err == nil {
				t.Fatal("expected invalid artifact to be rejected")
			}
		})
	}
}
