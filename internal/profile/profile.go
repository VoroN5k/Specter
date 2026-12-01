// Package profile loads per-project hints (profiles/*.yaml): which test
// actors to create and how to register, verify and log them in, declared as
// request templates. Templates may only use the placeholders {email},
// {password} and {nickname}; every URL must be in scope.
package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/VoroN5k/specter/internal/scope"
)

const maxProfileSize = 1 << 20

var (
	actorNameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}$`)
	identRe       = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)
	placeholderRe = regexp.MustCompile(`\{[A-Za-z_]+\}`)
	// safeEmailRe is the shape of generated actor addresses (see
	// Promotion.CheckEmail): no quotes, spaces or upper case.
	safeEmailRe = regexp.MustCompile(`^[a-z0-9._+-]{1,64}@[a-z0-9.-]{1,190}$`)
)

var placeholders = map[string]bool{"{email}": true, "{password}": true, "{nickname}": true}

// Profile is a validated project profile.
type Profile struct {
	Name        string               `yaml:"name"`
	EmailDomain string               `yaml:"email_domain"`
	Actors      []ActorSpec          `yaml:"actors"`
	Auth        Auth                 `yaml:"auth"`
	Promotions  map[string]Promotion `yaml:"promotions"`
}

// ActorSpec declares one registered test actor.
type ActorSpec struct {
	Name    string `yaml:"name"`
	Promote string `yaml:"promote"` // key in Promotions, optional
}

// Auth declares the account lifecycle.
type Auth struct {
	Register    Request     `yaml:"register"`
	VerifyEmail VerifyEmail `yaml:"verify_email"`
	Login       Login       `yaml:"login"`
}

// Request is a JSON request template against targets.api.
type Request struct {
	Method       string         `yaml:"method"`
	Path         string         `yaml:"path"`
	JSON         map[string]any `yaml:"json"`
	ExpectStatus []int          `yaml:"expect_status"`
}

// Login is the login request plus how to read its result.
type Login struct {
	Request    `yaml:",inline"`
	TokenField string `yaml:"token_field"` // top-level JSON field with the access token
	UserID     string `yaml:"user_id"`     // "jwt_sub" or empty
}

// VerifyEmail reads the verification mail from a Mailpit API.
type VerifyEmail struct {
	Mailbox            string `yaml:"mailbox"`
	LinkContains       string `yaml:"link_contains"`
	SuccessURLContains string `yaml:"success_url_contains"`
}

// Promotion grants a role directly in the stand database with psql.
type Promotion struct {
	Service      string `yaml:"service"`
	User         string `yaml:"user"`
	Database     string `yaml:"database"`
	SQL          string `yaml:"sql"`
	ExpectOutput string `yaml:"expect_output"`
}

// Values fill the placeholders of a template.
type Values struct {
	Email    string
	Password string
	Nickname string
}

func (v Values) replacer() *strings.Replacer {
	return strings.NewReplacer("{email}", v.Email, "{password}", v.Password, "{nickname}", v.Nickname)
}

// Load reads and validates a profile file.
func Load(path string) (*Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxProfileSize+1))
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if len(data) > maxProfileSize {
		return nil, errors.New("profile: file too large")
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse validates profile YAML.
func Parse(data []byte) (*Profile, error) {
	var p Profile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("profile: exactly one YAML document is allowed")
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	return &p, nil
}

func (p *Profile) validate() error {
	if !identRe.MatchString(p.Name) {
		return fmt.Errorf("name %q is invalid", p.Name)
	}
	if _, err := netip.ParseAddr(p.EmailDomain); err == nil || scope.CheckHost(p.EmailDomain) != nil {
		return fmt.Errorf("email_domain %q must be localhost or *.localhost", p.EmailDomain)
	}
	seen := map[string]bool{}
	for _, a := range p.Actors {
		if !actorNameRe.MatchString(a.Name) || a.Name == "anonymous" {
			return fmt.Errorf("actor name %q is invalid or reserved", a.Name)
		}
		if seen[a.Name] {
			return fmt.Errorf("actor %q is declared twice", a.Name)
		}
		seen[a.Name] = true
		if a.Promote != "" {
			if _, ok := p.Promotions[a.Promote]; !ok {
				return fmt.Errorf("actor %q: unknown promotion %q", a.Name, a.Promote)
			}
		}
	}
	if err := p.Auth.Register.validate("auth.register"); err != nil {
		return err
	}
	if err := p.Auth.Login.validate("auth.login"); err != nil {
		return err
	}
	if p.Auth.Login.TokenField == "" {
		return errors.New("auth.login.token_field is required")
	}
	if p.Auth.Login.UserID != "" && p.Auth.Login.UserID != "jwt_sub" {
		return fmt.Errorf("auth.login.user_id %q must be jwt_sub or empty", p.Auth.Login.UserID)
	}
	v := p.Auth.VerifyEmail
	if _, err := scope.ParseURL(v.Mailbox); err != nil {
		return fmt.Errorf("auth.verify_email.mailbox: %w", err)
	}
	if v.LinkContains == "" || v.SuccessURLContains == "" {
		return errors.New("auth.verify_email needs link_contains and success_url_contains")
	}
	for name, pr := range p.Promotions {
		if err := pr.validate(); err != nil {
			return fmt.Errorf("promotions.%s: %w", name, err)
		}
	}
	return nil
}

func (r *Request) validate(where string) error {
	switch r.Method {
	case "POST", "PUT", "PATCH":
	default:
		return fmt.Errorf("%s.method %q must be POST, PUT or PATCH", where, r.Method)
	}
	if !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") || strings.Contains(r.Path, "..") {
		return fmt.Errorf("%s.path %q must be a path relative to targets.api", where, r.Path)
	}
	if len(r.ExpectStatus) == 0 {
		r.ExpectStatus = []int{200}
	}
	return checkPlaceholders(r.JSON, where)
}

func checkPlaceholders(v any, where string) error {
	switch v := v.(type) {
	case string:
		for _, ph := range placeholderRe.FindAllString(v, -1) {
			if !placeholders[ph] {
				return fmt.Errorf("%s: unknown placeholder %s", where, ph)
			}
		}
	case map[string]any:
		for _, x := range v {
			if err := checkPlaceholders(x, where); err != nil {
				return err
			}
		}
	case []any:
		for _, x := range v {
			if err := checkPlaceholders(x, where); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExpectsStatus reports whether status is one of the expected ones.
func (r Request) ExpectsStatus(status int) bool {
	for _, s := range r.ExpectStatus {
		if s == status {
			return true
		}
	}
	return false
}

// RenderJSON fills the template and encodes it as JSON.
func (r Request) RenderJSON(v Values) ([]byte, error) {
	return json.Marshal(render(r.JSON, v.replacer()))
}

func render(v any, rep *strings.Replacer) any {
	switch v := v.(type) {
	case string:
		return rep.Replace(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[k] = render(x, rep)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = render(x, rep)
		}
		return out
	default:
		return v
	}
}

func (pr Promotion) validate() error {
	for name, v := range map[string]string{"service": pr.Service, "user": pr.User, "database": pr.Database} {
		if !identRe.MatchString(v) {
			return fmt.Errorf("%s %q is invalid", name, v)
		}
	}
	if strings.Contains(pr.SQL, ";") || len(pr.SQL) > 1000 {
		return errors.New("sql must be a single statement without ';'")
	}
	// The SQL is fed to psql as a script, with the email bound as the psql
	// variable :'email' (psql quotes it). Text placeholders would splice the
	// value into SQL, and a backslash would start a psql meta-command such
	// as \! (a shell in the database container).
	if !strings.Contains(pr.SQL, ":'email'") {
		return errors.New("sql must reference the actor as :'email' (a psql variable)")
	}
	if placeholderRe.MatchString(pr.SQL) {
		return errors.New("sql must not use {placeholders}; use :'email'")
	}
	if strings.Contains(pr.SQL, `\`) {
		return errors.New(`sql must not contain '\' (psql meta-commands)`)
	}
	if pr.ExpectOutput == "" {
		return errors.New("expect_output is required")
	}
	return nil
}

// CheckEmail is a second barrier before a promotion runs: generated actor
// addresses never contain quotes, spaces or upper case. The SQL is safe
// without it, because psql quotes :'email' itself.
func (pr Promotion) CheckEmail(email string) error {
	if !safeEmailRe.MatchString(email) {
		return fmt.Errorf("profile: unexpected actor email %q", email)
	}
	return nil
}
