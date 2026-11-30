package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func readLines(t *testing.T, path string) []Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("invalid JSON line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

func TestLogAppendsJSONLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := l.Record(Entry{Time: ts, Seq: 1, Actor: "victim", Phase: PhaseRequest, Method: "GET", URL: "http://localhost/a"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening appends instead of truncating.
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Record(Entry{Time: ts, Seq: 1, Actor: "victim", Phase: PhaseResponse, Method: "GET", URL: "http://localhost/a", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	got := readLines(t, path)
	if len(got) != 2 {
		t.Fatalf("lines = %d, want 2", len(got))
	}
	if got[0].Phase != PhaseRequest || got[1].Status != 200 || got[1].Actor != "victim" {
		t.Errorf("unexpected entries: %+v", got)
	}
}

func TestRecordMasksSecretsInURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	raw := "http://localhost/cb?code=abc123&access_token=tok456&Api_Key=k789&page=2#frag-secret"
	if err := l.Record(Entry{Phase: PhaseRequest, URL: raw}); err != nil {
		t.Fatal(err)
	}
	line, _ := os.ReadFile(path)
	for _, secret := range []string{"abc123", "tok456", "k789", "frag-secret"} {
		if strings.Contains(string(line), secret) {
			t.Errorf("secret %q leaked: %s", secret, line)
		}
	}
	if !strings.Contains(string(line), "page=2") {
		t.Errorf("non-secret param lost: %s", line)
	}
}

func TestMaskURLUnparseableIsRedacted(t *testing.T) {
	if got := MaskURL("http://[::1%zz/?token=x"); strings.Contains(got, "token=x") {
		t.Errorf("MaskURL leaked unparseable URL: %q", got)
	}
}

func TestConcurrentRecordsDoNotInterleave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = l.Record(Entry{Seq: uint64(i), Phase: PhaseRequest, URL: "http://localhost/" + strings.Repeat("x", 500)})
		}(i)
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if n := len(readLines(t, path)); n != 50 {
		t.Fatalf("lines = %d, want 50", n)
	}
}

func TestRecordAfterCloseFails(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Record(Entry{Phase: PhaseRequest}); err == nil {
		t.Fatal("Record after Close succeeded")
	}
}
