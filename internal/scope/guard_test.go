package scope

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoroN5k/specter/internal/audit"
)

// memAuditor keeps audit entries in memory for assertions.
type memAuditor struct {
	mu      sync.Mutex
	entries []audit.Entry
	failOn  string // phase on which Record fails; empty means never
}

func (m *memAuditor) Record(e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failOn != "" && e.Phase == m.failOn {
		return errors.New("disk full")
	}
	m.entries = append(m.entries, e)
	return nil
}

func (m *memAuditor) all() []audit.Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]audit.Entry(nil), m.entries...)
}

func testLimits() Limits {
	return Limits{RatePerSecond: MaxRatePerSecond, Burst: MaxBurst, MaxRequests: 100, MaxDuration: time.Minute}
}

func newTestClient(t *testing.T) (*Client, *memAuditor) {
	t.Helper()
	a := &memAuditor{}
	c, err := New(testLimits(), a)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, a
}

func get(t *testing.T, c *Client, rawURL string) (*http.Response, error) {
	t.Helper()
	ctx := WithActor(context.Background(), "attacker")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(%q): %v", rawURL, err)
	}
	resp, err := c.Do(req)
	if err == nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	return resp, err
}

func okServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClientRejectsOutOfScopeTargets(t *testing.T) {
	c, a := newTestClient(t)
	for _, u := range []string{
		"http://8.8.8.8/",
		"http://example.com/",
		"http://169.254.169.254/latest/meta-data/",
		"http://dns.google/",
		"http://localhost@evil.com/",
	} {
		if _, err := get(t, c, u); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("GET %s: err = %v, want ErrOutOfScope", u, err)
		}
	}
	// Blocked attempts are audited too.
	blocked := 0
	for _, e := range a.all() {
		if e.Phase == audit.PhaseBlocked {
			blocked++
		}
	}
	if blocked != 5 {
		t.Errorf("blocked audit entries = %d, want 5", blocked)
	}
}

func TestClientAllowsLoopbackAndAudits(t *testing.T) {
	srv := okServer(t)
	c, a := newTestClient(t)
	resp, err := get(t, c, srv.URL+"/hello?token=secret123")
	if err != nil {
		t.Fatalf("GET loopback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	entries := a.all()
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2 (request + response): %+v", len(entries), entries)
	}
	req, res := entries[0], entries[1]
	if req.Phase != audit.PhaseRequest || res.Phase != audit.PhaseResponse {
		t.Errorf("phases = %q, %q", req.Phase, res.Phase)
	}
	if req.Actor != "attacker" || req.Method != http.MethodGet || res.Status != http.StatusOK {
		t.Errorf("unexpected entries: %+v / %+v", req, res)
	}
	if req.Seq == 0 || req.Seq != res.Seq {
		t.Errorf("seq mismatch: %d vs %d", req.Seq, res.Seq)
	}
	if strings.Contains(req.URL, "secret123") {
		t.Errorf("token leaked into audit URL: %s", req.URL)
	}
}

func TestControlRejectsNonLoopbackAndNonTCP(t *testing.T) {
	reject := []struct{ network, address string }{
		{"tcp", "8.8.8.8:443"},
		{"tcp4", "169.254.169.254:80"},
		{"tcp", "10.0.0.1:80"},
		{"tcp6", "[fe80::1%eth0]:80"},
		{"tcp6", "[::ffff:8.8.8.8]:80"},
		{"tcp", "[::1%eth0]:80"},
		{"tcp", "0.0.0.0:80"},
		{"udp", "127.0.0.1:53"},
		{"udp6", "[::1]:53"},
		{"ip4", "127.0.0.1"},
		{"unix", "/tmp/sock"},
		{"tcp", "localhost:80"}, // control must only ever see IP literals
		{"tcp", "garbage"},
	}
	for _, tc := range reject {
		if err := control(tc.network, tc.address, nil); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("control(%q, %q) = %v, want ErrOutOfScope", tc.network, tc.address, err)
		}
	}
	allow := []struct{ network, address string }{
		{"tcp", "127.0.0.1:80"},
		{"tcp4", "127.0.0.9:3000"},
		{"tcp6", "[::1]:80"},
		{"tcp", "[::ffff:127.0.0.1]:80"},
	}
	for _, tc := range allow {
		if err := control(tc.network, tc.address, nil); err != nil {
			t.Errorf("control(%q, %q) = %v, want nil", tc.network, tc.address, err)
		}
	}
}

// A name that passes the host check but maps to a public IP at connect time
// (DNS rebinding, a tampered hosts file) must be stopped by the dialer's
// Control hook before any packet leaves the machine.
func TestDialerRejectsNameResolvingToPublicIP(t *testing.T) {
	c, _ := newTestClient(t)
	c.dialer.localhostAddrs = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	_, err := get(t, c, "http://localhost:80/")
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err = %v, want ErrOutOfScope", err)
	}
	if !strings.Contains(err.Error(), "connect time") {
		t.Fatalf("expected rejection at connect time, got: %v", err)
	}
}

func TestRedirectToExternalSiteIsRejected(t *testing.T) {
	for _, target := range []string{
		"http://example.com/",
		"http://8.8.8.8/",
		"http://localhost@evil.com/",
		"https://x.fly.dev/",
	} {
		srv := httptest.NewServer(http.RedirectHandler(target, http.StatusFound))
		c, _ := newTestClient(t)
		_, err := get(t, c, srv.URL)
		srv.Close()
		if !errors.Is(err, ErrOutOfScope) {
			t.Errorf("redirect to %s: err = %v, want ErrOutOfScope", target, err)
		}
	}
}

func TestRedirectWithinLoopbackIsFollowed(t *testing.T) {
	ok := okServer(t)
	redir := httptest.NewServer(http.RedirectHandler(ok.URL+"/landing", http.StatusFound))
	t.Cleanup(redir.Close)
	c, a := newTestClient(t)
	resp, err := get(t, c, redir.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// Each hop is audited: 2 hops x (request + response).
	if n := len(a.all()); n != 4 {
		t.Errorf("audit entries = %d, want 4", n)
	}
}

func TestProxyEnvironmentIsIgnored(t *testing.T) {
	// A proxy that would fail every request if it were used.
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "http://127.0.0.1:1")
	}
	t.Setenv("NO_PROXY", "")
	srv := okServer(t)
	c, _ := newTestClient(t)
	if _, err := get(t, c, srv.URL); err != nil {
		t.Fatalf("proxy env was honoured: %v", err)
	}
}

func TestBudgetIsEnforced(t *testing.T) {
	srv := okServer(t)
	l := testLimits()
	l.MaxRequests = 2
	a := &memAuditor{}
	c, err := New(l, a)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, err := get(t, c, srv.URL); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("3rd request err = %v, want ErrBudgetExceeded", err)
	}
}

func TestDurationIsEnforced(t *testing.T) {
	srv := okServer(t)
	c, _ := newTestClient(t)
	start := c.start
	c.now = func() time.Time { return start.Add(testLimits().MaxDuration + time.Second) }
	if _, err := get(t, c, srv.URL); !errors.Is(err, ErrDurationExceeded) {
		t.Fatalf("err = %v, want ErrDurationExceeded", err)
	}
}

func TestAuditFailureBlocksRequest(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hit = true }))
	t.Cleanup(srv.Close)
	a := &memAuditor{failOn: audit.PhaseRequest}
	c, err := New(testLimits(), a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, c, srv.URL); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("err = %v, want ErrAuditFailed", err)
	}
	if hit {
		t.Fatal("request reached the server although audit failed")
	}
}

func TestNewValidatesLimitsAndAuditor(t *testing.T) {
	if _, err := New(DefaultLimits(), nil); err == nil {
		t.Error("New with nil auditor succeeded")
	}
	if _, err := New(DefaultLimits(), &memAuditor{}); err != nil {
		t.Errorf("New with defaults: %v", err)
	}
	bad := []Limits{
		{},
		{RatePerSecond: 0, Burst: 1, MaxRequests: 1, MaxDuration: time.Second},
		{RatePerSecond: MaxRatePerSecond + 1, Burst: 1, MaxRequests: 1, MaxDuration: time.Second},
		{RatePerSecond: 1, Burst: 0, MaxRequests: 1, MaxDuration: time.Second},
		{RatePerSecond: 1, Burst: MaxBurst + 1, MaxRequests: 1, MaxDuration: time.Second},
		{RatePerSecond: 1, Burst: 1, MaxRequests: 0, MaxDuration: time.Second},
		{RatePerSecond: 1, Burst: 1, MaxRequests: MaxRequestsCeiling + 1, MaxDuration: time.Second},
		{RatePerSecond: 1, Burst: 1, MaxRequests: 1, MaxDuration: 0},
		{RatePerSecond: 1, Burst: 1, MaxRequests: 1, MaxDuration: MaxDurationCeiling + time.Second},
	}
	for i, l := range bad {
		if _, err := New(l, &memAuditor{}); err == nil {
			t.Errorf("case %d: New(%+v) succeeded, want error", i, l)
		}
	}
}

func cookieServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "refreshToken", Value: "rt-" + r.URL.Query().Get("v"), Path: "/"})
			return
		}
		if c, err := r.Cookie("refreshToken"); err == nil {
			_, _ = io.WriteString(w, c.Value)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWithJarIsolatesCookies(t *testing.T) {
	srv := cookieServer(t)
	base, _ := newTestClient(t)
	jarA, _ := cookiejar.New(nil)
	jarB, _ := cookiejar.New(nil)
	a, b := base.WithJar(jarA), base.WithJar(jarB)

	if _, err := get(t, a, srv.URL+"/set?v=alice"); err != nil {
		t.Fatal(err)
	}
	body := func(c *Client) string {
		resp, err := get(t, c, srv.URL+"/echo")
		if err != nil {
			t.Fatal(err)
		}
		s, _ := io.ReadAll(resp.Body)
		return string(s)
	}
	if got := body(a); got != "rt-alice" {
		t.Errorf("actor A cookie = %q", got)
	}
	if got := body(b); got != "" {
		t.Errorf("actor B sees A's cookie: %q", got)
	}
	if got := body(base); got != "" {
		t.Errorf("base client sees A's cookie: %q", got)
	}
}

func TestWithJarSharesBudgetAndAudit(t *testing.T) {
	srv := okServer(t)
	l := testLimits()
	l.MaxRequests = 2
	aud := &memAuditor{}
	base, err := New(l, aud)
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	a := base.WithJar(jar)
	b := base.WithJar(nil)
	if _, err := get(t, a, srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, b, srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, base, srv.URL); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("3rd request across clients: err = %v, want ErrBudgetExceeded", err)
	}
	seen := map[uint64]bool{}
	for _, e := range aud.all() {
		if e.Phase == audit.PhaseRequest {
			if seen[e.Seq] {
				t.Fatalf("duplicate audit seq %d across clients", e.Seq)
			}
			seen[e.Seq] = true
		}
	}
}

func TestWithJarKeepsRedirectCheck(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("http://example.com/", http.StatusFound))
	t.Cleanup(srv.Close)
	base, _ := newTestClient(t)
	jar, _ := cookiejar.New(nil)
	if _, err := get(t, base.WithJar(jar), srv.URL); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err = %v, want ErrOutOfScope", err)
	}
}

func TestBucketPacesRequests(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	b := newBucket(10, 2, t0) // 10 req/s, burst 2
	want := []time.Duration{0, 0, 100 * time.Millisecond, 200 * time.Millisecond}
	for i, w := range want {
		if got := b.reserve(t0); got != w {
			t.Errorf("reserve #%d = %v, want %v", i, got, w)
		}
	}
	// After a second of idle time the bucket is full again (capped at burst).
	t1 := t0.Add(2 * time.Second)
	for i, w := range []time.Duration{0, 0, 100 * time.Millisecond} {
		if got := b.reserve(t1); got != w {
			t.Errorf("after idle, reserve #%d = %v, want %v", i, got, w)
		}
	}
}
