package actors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoroN5k/specter/internal/audit"
	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/profile"
	"github.com/VoroN5k/specter/internal/scope"
)

const profileYAML = `
name: demo
email_domain: specter.localhost
actors:
  - name: attacker
  - name: victim
  - name: bystander
    promote: global_admin
auth:
  register:
    method: POST
    path: /auth/register
    json: {email: "{email}", password: "{password}", confirmPassword: "{password}", nickname: "{nickname}", tosAccepted: true}
    expect_status: [201]
  verify_email:
    mailbox: MAILBOX
    link_contains: /api/auth/verify-email?token=
    success_url_contains: verified=true
  login:
    method: POST
    path: /auth/login
    json: {email: "{email}", password: "{password}"}
    expect_status: [200, 201]
    token_field: accessToken
    user_id: jwt_sub
promotions:
  global_admin:
    service: db
    user: vesper
    database: vesper_specter
    sql: UPDATE "User" SET role = 'ADMIN' WHERE email = :'email'
    expect_output: UPDATE 1
`

type user struct {
	id       int
	password string
	token    string
	verified bool
}

type mail struct{ id, to, html string }

// fakeVesper imitates register / verify-email / login and a Mailpit API.
type fakeVesper struct {
	mu         sync.Mutex
	users      map[string]*user
	mails      []mail
	app, inbox *httptest.Server
	linkHost   string // override the host in verification links
	registerSC int    // forced register status
	tokenField string
}

func newFakeVesper(t *testing.T) *fakeVesper {
	t.Helper()
	f := &fakeVesper{users: map[string]*user{}, tokenField: "accessToken"}
	f.app = httptest.NewServer(http.HandlerFunc(f.serveApp))
	f.inbox = httptest.NewServer(http.HandlerFunc(f.serveInbox))
	t.Cleanup(f.app.Close)
	t.Cleanup(f.inbox.Close)
	return f
}

func jwtWithSub(sub int) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
		enc.EncodeToString([]byte(fmt.Sprintf(`{"sub":%d,"sid":9}`, sub))) + ".sig"
}

func (f *fakeVesper) serveApp(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/api/auth/register":
		if f.registerSC != 0 {
			w.WriteHeader(f.registerSC)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		email, _ := body["email"].(string)
		pw, _ := body["password"].(string)
		if body["confirmPassword"] != pw || body["tosAccepted"] != true || len(body["nickname"].(string)) < 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		u := &user{id: len(f.users) + 1, password: pw, token: fmt.Sprintf("tok%d", len(f.users)+1)}
		f.users[email] = u
		host := f.app.URL
		if f.linkHost != "" {
			host = f.linkHost
		}
		f.mails = append(f.mails, mail{id: fmt.Sprintf("M%d", len(f.mails)+1), to: email,
			html: fmt.Sprintf(`<p>Click</p><a href="%s/api/auth/verify-email?token=%s">Verify</a>`, host, u.token)})
		w.WriteHeader(http.StatusCreated)
	case "/api/auth/verify-email":
		for _, u := range f.users {
			if u.token == r.URL.Query().Get("token") {
				u.verified = true
				http.Redirect(w, r, "/auth/login?verified=true", http.StatusFound)
				return
			}
		}
		http.Redirect(w, r, "/auth/verify-pending?error=invalid-token", http.StatusFound)
	case "/auth/login", "/auth/verify-pending":
		_, _ = io.WriteString(w, "<html></html>")
	case "/api/auth/login":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		u := f.users[body["email"]]
		if u == nil || !u.verified || u.password != body["password"] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "refreshToken", Value: fmt.Sprintf("rt-%d", u.id), Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]string{f.tokenField: jwtWithSub(u.id)})
	case "/api/echo-cookie":
		if c, err := r.Cookie("refreshToken"); err == nil {
			_, _ = io.WriteString(w, c.Value)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeVesper) serveInbox(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/api/v1/search":
		q := r.URL.Query().Get("query") // to:"addr"
		var msgs []map[string]string
		for _, m := range f.mails {
			if q == `to:"`+m.to+`"` {
				msgs = append(msgs, map[string]string{"ID": m.id})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": msgs})
	case strings.HasPrefix(r.URL.Path, "/api/v1/message/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/message/")
		for _, m := range f.mails {
			if m.id == id {
				_ = json.NewEncoder(w).Encode(map[string]string{"HTML": m.html})
				return
			}
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

type fakePromoter struct {
	calls []string
	err   error
}

func (p *fakePromoter) Promote(_ context.Context, pr profile.Promotion, v profile.Values) error {
	p.calls = append(p.calls, v.Email)
	return p.err
}

func setup(t *testing.T, f *fakeVesper) (*scope.Client, *profile.Profile, config.Endpoints) {
	t.Helper()
	p, err := profile.Parse([]byte(strings.Replace(profileYAML, "MAILBOX", f.inbox.URL, 1)))
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	c, err := scope.New(scope.Limits{RatePerSecond: scope.MaxRatePerSecond, Burst: scope.MaxBurst, MaxRequests: 500, MaxDuration: time.Minute}, log)
	if err != nil {
		t.Fatal(err)
	}
	return c, p, config.Endpoints{API: f.app.URL + "/api", Web: f.app.URL}
}

var fastOpts = Options{RunID: "ab12cd34", MailTimeout: 2 * time.Second, MailPoll: 10 * time.Millisecond}

func TestCreateActors(t *testing.T) {
	f := newFakeVesper(t)
	c, p, targets := setup(t, f)
	k := knowledge.New()
	prom := &fakePromoter{}
	sessions, err := Create(context.Background(), c, k, p, targets, prom, fastOpts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, name := range []string{"attacker", "victim", "bystander", "anonymous"} {
		if sessions[name] == nil {
			t.Fatalf("session %q missing", name)
		}
	}
	a, ok := k.Actor("attacker")
	if !ok || a.Email != "attacker-ab12cd34@specter.localhost" || a.AccessToken == "" || a.UserID != "1" || a.Password == "" {
		t.Errorf("attacker = %+v", a)
	}
	if b, _ := k.Actor("bystander"); len(b.Roles) != 1 || b.Roles[0] != "global_admin" {
		t.Errorf("bystander roles = %v", b.Roles)
	}
	// The promotion is test setup, recorded as such, never as a finding.
	if b, _ := k.Actor("bystander"); len(b.Grants) != 1 || b.Grants[0] != knowledge.SetupGrant("global_admin") {
		t.Errorf("bystander grants = %+v", b.Grants)
	}
	if a, _ := k.Actor("attacker"); len(a.Grants) != 0 {
		t.Errorf("attacker grants = %+v", a.Grants)
	}
	if len(prom.calls) != 1 || prom.calls[0] != "bystander-ab12cd34@specter.localhost" {
		t.Errorf("promoter calls = %q", prom.calls)
	}
	if anon, ok := k.Actor("anonymous"); !ok || anon.AccessToken != "" {
		t.Errorf("anonymous = %+v", anon)
	}

	// Each actor has its own cookie jar.
	echo := func(name string) string {
		s := sessions[name]
		req, _ := http.NewRequestWithContext(scope.WithActor(context.Background(), name), http.MethodGet, f.app.URL+"/api/echo-cookie", nil)
		resp, err := s.Client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := echo("attacker"); got != "rt-1" {
		t.Errorf("attacker cookie = %q", got)
	}
	if got := echo("victim"); got != "rt-2" {
		t.Errorf("victim cookie = %q", got)
	}
	if got := echo("anonymous"); got != "" {
		t.Errorf("anonymous has a cookie: %q", got)
	}
}

func TestCreateRefusesForeignVerificationLink(t *testing.T) {
	f := newFakeVesper(t)
	f.linkHost = "http://evil.example.com"
	c, p, targets := setup(t, f)
	_, err := Create(context.Background(), c, knowledge.New(), p, targets, &fakePromoter{}, fastOpts)
	if err == nil || !strings.Contains(err.Error(), "verification link") {
		t.Fatalf("err = %v, want verification link refusal", err)
	}
}

func TestCreateReportsThrottledRegistration(t *testing.T) {
	f := newFakeVesper(t)
	f.registerSC = http.StatusTooManyRequests
	c, p, targets := setup(t, f)
	_, err := Create(context.Background(), c, knowledge.New(), p, targets, &fakePromoter{}, fastOpts)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("err = %v, want 429", err)
	}
}

func TestCreateFailsWithoutToken(t *testing.T) {
	f := newFakeVesper(t)
	f.tokenField = "token"
	c, p, targets := setup(t, f)
	_, err := Create(context.Background(), c, knowledge.New(), p, targets, &fakePromoter{}, fastOpts)
	if err == nil || !strings.Contains(err.Error(), "accessToken") {
		t.Fatalf("err = %v, want missing accessToken", err)
	}
}

func TestCreateFailsWhenPromotionFails(t *testing.T) {
	f := newFakeVesper(t)
	c, p, targets := setup(t, f)
	boom := errors.New("psql down")
	_, err := Create(context.Background(), c, knowledge.New(), p, targets, &fakePromoter{err: boom}, fastOpts)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
}

func TestCreateRejectsBadRunID(t *testing.T) {
	f := newFakeVesper(t)
	c, p, targets := setup(t, f)
	opt := fastOpts
	opt.RunID = "x'; drop"
	if _, err := Create(context.Background(), c, knowledge.New(), p, targets, &fakePromoter{}, opt); err == nil {
		t.Fatal("bad run id accepted")
	}
}
