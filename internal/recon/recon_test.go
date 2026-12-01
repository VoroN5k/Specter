package recon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoroN5k/specter/internal/audit"
	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/scope"
)

const rootHTML = `<!DOCTYPE html><html><head>
<link rel="stylesheet" href="/_next/static/css/app.css">
<script src="/_next/static/chunks/main.js" async></script>
<script src="https://cdn.example.com/evil.js"></script>
</head><body>
<a href="/auth/login">Login</a>
<a href="/auth/login#top">Login again</a>
<a href='/search?q=1&amp;page=2'>Search</a>
<a href="https://example.com/out">External</a>
<a href="//example.com/proto-relative">External 2</a>
<a href="javascript:void(0)">JS</a>
<a href="mailto:me@example.com">Mail</a>
<a href="/deep/1">Deep</a>
<!-- <a href="/commented-out">hidden</a> -->
<script>self.__next_f.push([1,"0:[\"$\",\"static/chunks/app/page-1.js\"]"])</script>
</body></html>`

const mainJS = `(()=>{a.get("/reports");a.post("/auth/login",d);a.post("/api/auth/refresh");n.p+"static/chunks/lazy.js"})();`
const lazyJS = `(()=>{s.emit("sendMessage",m);s.on("newMessage",f);a.patch(` + "`/conversations/${c}`" + `,b)})();`
const pageJS = `(()=>{Link({href:"/hidden-route"})})();`

type fakeApp struct {
	mu   sync.Mutex
	hits map[string]int
}

func (f *fakeApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.hits[r.URL.Path]++
	f.mu.Unlock()
	html := func(body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, body)
	}
	js := func(body string) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = io.WriteString(w, body)
	}
	switch p := r.URL.Path; {
	case p == "/":
		if c, err := r.Cookie("refreshToken"); err == nil && c.Value != "" {
			http.Redirect(w, r, "/chat", http.StatusFound)
			return
		}
		html(rootHTML)
	case p == "/chat":
		html("<html><body>chat</body></html>")
	case p == "/auth/login", p == "/search", p == "/hidden-route":
		html("<html><body><a href=\"/\">home</a></body></html>")
	case strings.HasPrefix(p, "/deep/"):
		var n int
		_, _ = fmt.Sscanf(p, "/deep/%d", &n)
		html(fmt.Sprintf(`<a href="/deep/%d">next</a>`, n+1))
	case p == "/_next/static/chunks/main.js":
		js(mainJS)
	case p == "/_next/static/chunks/lazy.js":
		js(lazyJS)
	case p == "/_next/static/chunks/app/page-1.js":
		js(pageJS)
	case p == "/rt/":
		if r.URL.Query().Get("EIO") == "4" && r.URL.Query().Get("transport") == "polling" {
			_, _ = io.WriteString(w, `0{"sid":"abc123","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":20000}`)
			return
		}
		http.Error(w, "bad", http.StatusBadRequest)
	default:
		http.NotFound(w, r)
	}
}

func newClient(t *testing.T) *scope.Client {
	t.Helper()
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	c, err := scope.New(scope.Limits{RatePerSecond: scope.MaxRatePerSecond, Burst: scope.MaxBurst, MaxRequests: 500, MaxDuration: time.Minute}, log)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func runFake(t *testing.T, opt Options) (*knowledge.Store, *fakeApp) {
	t.Helper()
	app := &fakeApp{hits: map[string]int{}}
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	k := knowledge.New()
	targets := config.Endpoints{API: srv.URL + "/api", Web: srv.URL, WS: srv.URL + "/rt"}
	if err := Run(context.Background(), newClient(t), k, targets, opt); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return k, app
}

func pagePaths(s knowledge.Snapshot) map[string]bool {
	out := map[string]bool{}
	for _, p := range s.Surface.Pages {
		i := strings.Index(p.URL[len("http://"):], "/")
		out[p.URL[len("http://")+i:]] = true
	}
	return out
}

func TestCrawlFindsPagesBundlesAndEvents(t *testing.T) {
	k, app := runFake(t, Options{MaxPages: 50, MaxDepth: 2, MaxScripts: 20})
	s := k.Snapshot()
	pages := pagePaths(s)
	for _, want := range []string{"/", "/auth/login", "/search?q=1&page=2", "/hidden-route", "/deep/1", "/deep/2"} {
		if !pages[want] {
			t.Errorf("page %q not found; pages = %v", want, pages)
		}
	}
	for p := range pages {
		if strings.Contains(p, "example.com") || strings.Contains(p, "commented-out") || strings.Contains(p, "#") {
			t.Errorf("unexpected page %q", p)
		}
	}
	if pages["/deep/3"] {
		t.Error("crawled beyond MaxDepth")
	}

	eps := map[string]bool{}
	for _, e := range s.Surface.Endpoints {
		eps[e.Method+" "+e.Path] = true
	}
	for _, want := range []string{"GET /reports", "POST /auth/login", "PATCH /conversations/{param}"} {
		if !eps[want] {
			t.Errorf("endpoint %q not found; got %v", want, eps)
		}
	}
	events := map[string]bool{}
	for _, e := range s.Surface.WSEvents {
		events[e.Direction+" "+e.Name] = true
	}
	if !events[knowledge.DirClientToServer+" sendMessage"] || !events[knowledge.DirServerToClient+" newMessage"] {
		t.Errorf("events = %v", events)
	}

	// Each resource is fetched once; nothing external is attempted.
	app.mu.Lock()
	defer app.mu.Unlock()
	for path, n := range app.hits {
		if n > 1 {
			t.Errorf("%s fetched %d times", path, n)
		}
	}
	if app.hits["/_next/static/css/app.css"] != 0 {
		t.Error("stylesheet fetched; only pages and scripts should be")
	}
}

func TestAPIBasePrefixIsStripped(t *testing.T) {
	k, _ := runFake(t, Options{MaxPages: 5, MaxDepth: 1, MaxScripts: 10})
	for _, e := range k.Snapshot().Surface.Endpoints {
		if strings.HasPrefix(e.Path, "/api/") {
			t.Errorf("endpoint %q keeps the API base prefix", e.Path)
		}
	}
	found := false
	for _, e := range k.Snapshot().Surface.Endpoints {
		if e.Path == "/auth/refresh" {
			found = true
		}
	}
	if !found {
		t.Error("/api/auth/refresh was not recorded as /auth/refresh")
	}
}

func TestRunAsActorUsesItsCookies(t *testing.T) {
	app := &fakeApp{hits: map[string]int{}}
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	base := newClient(t)
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "refreshToken", Value: "x", Path: "/"}})
	k := knowledge.New()
	targets := config.Endpoints{API: srv.URL + "/api", Web: srv.URL, WS: srv.URL + "/rt"}
	opt := Options{MaxPages: 10, MaxDepth: 2, MaxScripts: 10, Actor: "attacker"}
	if err := Run(context.Background(), base.WithJar(jar), k, targets, opt); err != nil {
		t.Fatal(err)
	}
	if !pagePaths(k.Snapshot())["/chat"] {
		t.Fatalf("signed-in crawl did not reach /chat: %v", pagePaths(k.Snapshot()))
	}
	if notes := strings.Join(k.Snapshot().Notes, "\n"); strings.Contains(notes, "Socket.IO") {
		t.Errorf("actor pass repeated the anonymous Socket.IO probe: %q", notes)
	}
}

func TestSocketIOProbeIsNoted(t *testing.T) {
	k, _ := runFake(t, Options{MaxPages: 5, MaxDepth: 1, MaxScripts: 5})
	notes := strings.Join(k.Snapshot().Notes, "\n")
	if !strings.Contains(notes, "Socket.IO") || !strings.Contains(notes, "/rt") {
		t.Fatalf("notes = %q", notes)
	}
	if strings.Contains(notes, "abc123") {
		t.Fatalf("session id leaked into notes: %q", notes)
	}
}

func TestMaxPagesIsHonoured(t *testing.T) {
	_, app := runFake(t, Options{MaxPages: 3, MaxDepth: 10, MaxScripts: 0})
	app.mu.Lock()
	defer app.mu.Unlock()
	pages := 0
	for p := range app.hits {
		if !strings.HasPrefix(p, "/_next/") && p != "/rt/" {
			pages++
		}
	}
	if pages > 3 {
		t.Fatalf("fetched %d pages, want <= 3: %v", pages, app.hits)
	}
}

// A client that serves an error page (e.g. a broken build behind a healthy
// proxy) must stop recon instead of producing an empty surface.
func TestRunFailsWhenStartPageIsBroken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	gone := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	gone.Close()
	for _, web := range []string{srv.URL, gone.URL} {
		k := knowledge.New()
		targets := config.Endpoints{API: web + "/api", Web: web}
		err := Run(context.Background(), newClient(t), k, targets, DefaultOptions())
		if !errors.Is(err, ErrStartPage) {
			t.Errorf("Run(%s) = %v, want ErrStartPage", web, err)
		}
	}
}
