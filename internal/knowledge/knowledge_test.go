package knowledge

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestEndpointsAreDeduplicatedAndSourcesMerged(t *testing.T) {
	k := New()
	k.AddEndpoint(Endpoint{Method: "GET", Path: "/conversations/{param}"}, "chunk-a.js")
	k.AddEndpoint(Endpoint{Method: "GET", Path: "/conversations/{param}"}, "chunk-b.js")
	k.AddEndpoint(Endpoint{Method: "GET", Path: "/conversations/{param}"}, "chunk-a.js")
	k.AddEndpoint(Endpoint{Path: "/auth/login"}, "chunk-a.js")
	s := k.Snapshot()
	if len(s.Surface.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v", s.Surface.Endpoints)
	}
	// Sorted by path, then method.
	if s.Surface.Endpoints[0].Path != "/auth/login" {
		t.Errorf("not sorted: %+v", s.Surface.Endpoints)
	}
	if got := s.Surface.Endpoints[1].Sources; len(got) != 2 {
		t.Errorf("sources = %q, want 2 unique", got)
	}
}

func TestPagesAndEvents(t *testing.T) {
	k := New()
	k.AddPage(Page{URL: "http://localhost:13000/", Status: 200})
	k.AddPage(Page{URL: "http://localhost:13000/", Status: 200})
	k.AddWSEvent(DirClientToServer, "sendMessage", "chunk.js")
	k.AddWSEvent(DirServerToClient, "newMessage", "chunk.js")
	k.AddWSEvent(DirClientToServer, "sendMessage", "other.js")
	s := k.Snapshot()
	if len(s.Surface.Pages) != 1 {
		t.Errorf("pages = %+v", s.Surface.Pages)
	}
	if len(s.Surface.WSEvents) != 2 {
		t.Errorf("events = %+v", s.Surface.WSEvents)
	}
}

func TestActorSecretsAreMaskedInJSON(t *testing.T) {
	k := New()
	k.SetActor(Actor{Name: "attacker", Email: "a@specter.localhost", Password: "hunter2-secret", AccessToken: "eyJhbGciOi.payload.sig", UserID: "7"})
	k.SetActor(Actor{Name: "anonymous"})
	if a, ok := k.Actor("attacker"); !ok || a.AccessToken == "" || a.Password == "" {
		t.Fatalf("in-memory actor lost secrets: %+v", a)
	}
	b, err := json.Marshal(k.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2-secret", "eyJhbGciOi.payload.sig"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("secret %q in JSON: %s", secret, b)
		}
	}
	if !strings.Contains(string(b), `"user_id":"7"`) {
		t.Errorf("non-secret field missing: %s", b)
	}
}

func TestNotes(t *testing.T) {
	k := New()
	k.Note("socket.io handshake answered without auth")
	if s := k.Snapshot(); len(s.Notes) != 1 {
		t.Fatalf("notes = %q", s.Notes)
	}
}

func TestConcurrentUse(t *testing.T) {
	k := New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k.AddEndpoint(Endpoint{Path: "/x"}, "s")
			k.AddPage(Page{URL: "http://localhost/", Status: 200})
			_ = k.Snapshot()
		}(i)
	}
	wg.Wait()
}

// Roles Specter grants itself must stay machine-distinguishable from
// anything a module finds, so reports and diffs can filter them out.
func TestGrantIsMarkedIntentional(t *testing.T) {
	k := New()
	grants := []Grant{SetupGrant("global_admin")}
	k.SetActor(Actor{Name: "bystander", Roles: []string{"global_admin"}, Grants: grants})
	grants[0].Role = "changed"

	a, _ := k.Actor("bystander")
	if len(a.Grants) != 1 || a.Grants[0].Role != "global_admin" || !a.Grants[0].IntentionalTestSetup {
		t.Fatalf("grants = %+v", a.Grants)
	}
	data, err := json.Marshal(k.Snapshot().Actors[0])
	if err != nil {
		t.Fatal(err)
	}
	want := `"grants":[{"role":"global_admin","method":"stand_db_psql","intentional_test_setup":true}]`
	if !strings.Contains(string(data), want) {
		t.Fatalf("json = %s, want %s", data, want)
	}
}
