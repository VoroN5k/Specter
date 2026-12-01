package knowledge

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFindingIdentity(t *testing.T) {
	key := FindingKey{Module: "authz", CheckKey: "owner-access", Operation: "GET", Resource: "/items/{param}"}
	finding := Finding{Key: key, TestName: "TestOwnerAccess"}
	id := finding.ID()
	if id == "" {
		t.Fatal("finding ID is empty")
	}
	finding.TestName = "TestItemOwnerAccess"
	if finding.ID() != id {
		t.Fatal("renaming the source test changed the finding ID")
	}

	for _, other := range []FindingKey{
		{Module: "auth", CheckKey: key.CheckKey, Operation: key.Operation, Resource: key.Resource},
		{Module: key.Module, CheckKey: "member-access", Operation: key.Operation, Resource: key.Resource},
		{Module: key.Module, CheckKey: key.CheckKey, Operation: "POST", Resource: key.Resource},
		{Module: key.Module, CheckKey: key.CheckKey, Operation: key.Operation, Resource: "/folders/{param}"},
	} {
		if (Finding{Key: other}).ID() == id {
			t.Errorf("distinct key shares finding ID: %+v", other)
		}
	}
}

func TestStoreFindings(t *testing.T) {
	k := New()
	first := Finding{Key: FindingKey{Module: "authz", CheckKey: "owner-access", Operation: "GET", Resource: "/items/{param}"}, TestName: "TestOwnerAccess"}
	second := Finding{Key: FindingKey{Module: "ws", CheckKey: "room-access", Operation: DirClientToServer, Resource: "joinRoom"}, TestName: "TestRoomAccess"}
	k.SetFinding(first)
	k.SetFinding(second)
	first.TestName = "TestItemOwnerAccess"
	k.SetFinding(first)

	snapshot := k.Snapshot()
	findings := snapshot.Findings
	if len(findings) != 2 || findings[0].ID() >= findings[1].ID() {
		t.Fatalf("expected two findings sorted by ID, got %+v", findings)
	}
	for _, finding := range findings {
		if finding.Key == first.Key && finding.TestName != first.TestName {
			t.Errorf("expected the updated test reference, got %+v", finding)
		}
	}
	findings[0].TestName = "changed"
	if k.Snapshot().Findings[0].TestName == "changed" {
		t.Fatal("modifying the snapshot changed the store")
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "findings") || strings.Contains(string(data), second.TestName) {
		t.Fatalf("recon JSON contains internal finding data: %s", data)
	}
}
