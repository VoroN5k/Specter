// Package actors creates the test identities of a run (attacker, victim,
// ... plus anonymous) by following the profile's register, verify-email
// and login templates through internal/scope. Each actor gets its own
// cookie jar; all actors share one budget and audit log.
package actors

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/profile"
	"github.com/VoroN5k/specter/internal/scope"
)

// Anonymous is the actor without an account.
const Anonymous = "anonymous"

const maxBody = 1 << 20

var (
	runIDRe     = regexp.MustCompile(`^[a-z0-9]{4,16}$`)
	mailIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	passwordSet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
)

// Session is an actor ready to send requests.
type Session struct {
	Name        string
	Client      *scope.Client // own cookie jar, shared limits and audit
	AccessToken string
	UserID      string
}

// Promoter grants roles inside the stand (stand.Stand implements it).
type Promoter interface {
	Promote(ctx context.Context, p profile.Promotion, v profile.Values) error
}

// Options tune actor creation.
type Options struct {
	RunID       string        // makes emails unique per run; random if empty
	MailTimeout time.Duration // how long to wait for the verification mail
	MailPoll    time.Duration // mailbox polling interval
}

// NewRunID returns a random run id for emails.
func NewRunID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Create registers, verifies, logs in and (if declared) promotes every
// profile actor, records them in k, and adds the anonymous actor.
func Create(ctx context.Context, c *scope.Client, k *knowledge.Store, p *profile.Profile,
	targets config.Endpoints, prom Promoter, opt Options) (map[string]*Session, error) {
	if opt.RunID == "" {
		opt.RunID = NewRunID()
	}
	if !runIDRe.MatchString(opt.RunID) {
		return nil, fmt.Errorf("actors: invalid run id %q", opt.RunID)
	}
	if opt.MailTimeout <= 0 {
		opt.MailTimeout = 30 * time.Second
	}
	if opt.MailPoll <= 0 {
		opt.MailPoll = time.Second
	}
	b := &builder{c: c, p: p, targets: targets, opt: opt}
	if err := b.init(); err != nil {
		return nil, err
	}

	sessions := map[string]*Session{Anonymous: {Name: Anonymous, Client: c.WithJar(nil)}}
	k.SetActor(knowledge.Actor{Name: Anonymous})
	for _, spec := range p.Actors {
		s, actor, err := b.create(ctx, spec, prom)
		if err != nil {
			return nil, fmt.Errorf("actors: %s: %w", spec.Name, err)
		}
		sessions[spec.Name] = s
		k.SetActor(actor)
	}
	return sessions, nil
}

type builder struct {
	c       *scope.Client
	p       *profile.Profile
	targets config.Endpoints
	opt     Options
	api     string
	origins map[string]bool
}

func (b *builder) init() error {
	api, err := scope.ParseURL(b.targets.API)
	if err != nil {
		return err
	}
	b.api = strings.TrimSuffix(api.String(), "/")
	b.origins = map[string]bool{origin(api): true}
	if web, err := scope.ParseURL(b.targets.Web); err == nil {
		b.origins[origin(web)] = true
	}
	return nil
}

func origin(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func randomPassword() (string, error) {
	out := make([]byte, 24)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(passwordSet))))
		if err != nil {
			return "", err
		}
		out[i] = passwordSet[n.Int64()]
	}
	return string(out), nil
}

func (b *builder) create(ctx context.Context, spec profile.ActorSpec, prom Promoter) (*Session, knowledge.Actor, error) {
	ctx = scope.WithActor(ctx, spec.Name)
	pw, err := randomPassword()
	if err != nil {
		return nil, knowledge.Actor{}, err
	}
	v := profile.Values{
		Email:    fmt.Sprintf("%s-%s@%s", spec.Name, b.opt.RunID, b.p.EmailDomain),
		Password: pw,
		Nickname: spec.Name + "_" + b.opt.RunID[:6],
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, knowledge.Actor{}, err
	}
	c := b.c.WithJar(jar)

	if err := b.send(ctx, c, b.p.Auth.Register, v, nil); err != nil {
		return nil, knowledge.Actor{}, fmt.Errorf("register: %w", err)
	}
	if err := b.verify(ctx, c, v.Email); err != nil {
		return nil, knowledge.Actor{}, fmt.Errorf("verify email: %w", err)
	}
	var loginResp map[string]any
	if err := b.send(ctx, c, b.p.Auth.Login.Request, v, &loginResp); err != nil {
		return nil, knowledge.Actor{}, fmt.Errorf("login: %w", err)
	}
	token, _ := loginResp[b.p.Auth.Login.TokenField].(string)
	if token == "" {
		return nil, knowledge.Actor{}, fmt.Errorf("login: response has no %q string", b.p.Auth.Login.TokenField)
	}
	actor := knowledge.Actor{Name: spec.Name, Email: v.Email, Password: v.Password, AccessToken: token}
	if b.p.Auth.Login.UserID == "jwt_sub" {
		if actor.UserID, err = jwtSub(token); err != nil {
			return nil, knowledge.Actor{}, fmt.Errorf("login: %w", err)
		}
	}
	if spec.Promote != "" {
		if prom == nil {
			return nil, knowledge.Actor{}, errors.New("promotion requested but no stand is available")
		}
		if err := prom.Promote(ctx, b.p.Promotions[spec.Promote], v); err != nil {
			return nil, knowledge.Actor{}, fmt.Errorf("promote %s: %w", spec.Promote, err)
		}
		actor.Roles = append(actor.Roles, spec.Promote)
		actor.Grants = append(actor.Grants, knowledge.SetupGrant(spec.Promote))
	}
	return &Session{Name: spec.Name, Client: c, AccessToken: token, UserID: actor.UserID}, actor, nil
}

// send renders a request template, sends it to targets.api and checks the
// status. If out is non-nil the JSON response is decoded into it.
func (b *builder) send(ctx context.Context, c *scope.Client, r profile.Request, v profile.Values, out any) error {
	body, err := r.RenderJSON(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, b.api+r.Path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if !r.ExpectsStatus(resp.StatusCode) {
		return fmt.Errorf("%s %s returned %d", r.Method, r.Path, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: response is not JSON: %w", r.Method, r.Path, err)
		}
	}
	return nil
}

func (b *builder) get(ctx context.Context, c *scope.Client, rawURL string, out any) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if out != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			return resp, fmt.Errorf("GET %s: not JSON: %w", rawURL, err)
		}
	}
	return resp, nil
}

// verify waits for the verification mail in Mailpit, checks the link and
// follows it with the actor's client.
func (b *builder) verify(ctx context.Context, c *scope.Client, email string) error {
	ve := b.p.Auth.VerifyEmail
	mailbox := strings.TrimSuffix(ve.Mailbox, "/")
	search := mailbox + "/api/v1/search?query=" + url.QueryEscape(`to:"`+email+`"`)

	var id string
	deadline := time.Now().Add(b.opt.MailTimeout)
	for id == "" {
		var res struct {
			Messages []struct {
				ID string `json:"ID"`
			} `json:"messages"`
		}
		if _, err := b.get(ctx, c, search, &res); err != nil {
			return err
		}
		if len(res.Messages) > 0 {
			id = res.Messages[0].ID
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no mail for %s within %v", email, b.opt.MailTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.opt.MailPoll):
		}
	}
	if !mailIDRe.MatchString(id) {
		return fmt.Errorf("unexpected mailbox message id %q", id)
	}
	var msg struct {
		HTML string `json:"HTML"`
	}
	if _, err := b.get(ctx, c, mailbox+"/api/v1/message/"+id, &msg); err != nil {
		return err
	}
	link := findLink(msg.HTML, ve.LinkContains)
	if link == "" {
		return fmt.Errorf("verification link containing %q not found in mail", ve.LinkContains)
	}
	u, err := scope.ParseURL(link)
	if err != nil || !b.origins[origin(u)] {
		return fmt.Errorf("verification link points outside the target origins: %v", err)
	}
	resp, err := b.get(ctx, c, u.String(), nil)
	if err != nil {
		return err
	}
	if final := resp.Request.URL.String(); !strings.Contains(final, ve.SuccessURLContains) {
		return fmt.Errorf("verification did not succeed (landed on %s)", resp.Request.URL.Path)
	}
	return nil
}

// findLink returns the first <a href> in mail HTML that contains want.
func findLink(body, want string) string {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return ""
	}
	var found string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if found != "" {
			return
		}
		if n.Type == html.ElementNode && n.DataAtom == atom.A {
			for _, a := range n.Attr {
				if a.Key == "href" && strings.Contains(a.Val, want) {
					found = strings.TrimSpace(a.Val)
					return
				}
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(doc)
	return found
}

// jwtSub reads the "sub" claim without verifying the signature: Specter only
// needs the actor's own id, the token is trusted by the server, not by us.
func jwtSub(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("access token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("JWT payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return "", fmt.Errorf("JWT payload: %w", err)
	}
	switch sub := claims["sub"].(type) {
	case json.Number:
		return sub.String(), nil
	case string:
		return sub, nil
	}
	return "", errors.New("JWT has no sub claim")
}
