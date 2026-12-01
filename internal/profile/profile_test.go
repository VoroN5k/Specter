package profile

import (
	"strings"
	"testing"
)

const validProfile = `
name: vesper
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
    json:
      email: "{email}"
      password: "{password}"
      confirmPassword: "{password}"
      nickname: "{nickname}"
      tosAccepted: true
    expect_status: [200, 201]
  verify_email:
    mailbox: http://localhost:18025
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

func TestParseValid(t *testing.T) {
	p, err := Parse([]byte(validProfile))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p.Actors) != 3 || p.Actors[2].Promote != "global_admin" {
		t.Errorf("actors = %+v", p.Actors)
	}
	if p.Auth.Login.TokenField != "accessToken" || p.Auth.VerifyEmail.Mailbox != "http://localhost:18025" {
		t.Errorf("auth = %+v", p.Auth)
	}
	if p.Promotions["global_admin"].Service != "db" {
		t.Errorf("promotions = %+v", p.Promotions)
	}
}

func TestRenderJSON(t *testing.T) {
	p, err := Parse([]byte(validProfile))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Auth.Register.RenderJSON(Values{Email: "a@specter.localhost", Password: `p"w\d`, Nickname: "attacker_1"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"email":"a@specter.localhost"`, `"confirmPassword":"p\"w\\d"`, `"tosAccepted":true`, `"nickname":"attacker_1"`} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered %s, missing %s", s, want)
		}
	}
}

// CheckEmail is a second barrier only: psql quotes the value itself (see
// stand.Promote), so the SQL is safe even without it.
func TestCheckEmailRejectsUnusualValues(t *testing.T) {
	p, err := Parse([]byte(validProfile))
	if err != nil {
		t.Fatal(err)
	}
	pr := p.Promotions["global_admin"]
	if err := pr.CheckEmail("bystander-ab12cd34@specter.localhost"); err != nil {
		t.Fatalf("CheckEmail rejected a generated address: %v", err)
	}
	for _, bad := range []string{
		"x'; DROP TABLE \"User\"; --@specter.localhost",
		"a@b.c' OR '1'='1",
		"A@SPECTER.LOCALHOST",
		"a b@specter.localhost",
		"",
	} {
		if err := pr.CheckEmail(bad); err == nil {
			t.Errorf("CheckEmail accepted %q", bad)
		}
	}
}

func TestParseRejects(t *testing.T) {
	mutate := func(old, new string) string {
		if !strings.Contains(validProfile, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		return strings.Replace(validProfile, old, new, 1)
	}
	cases := map[string]string{
		"unknown key":            validProfile + "remote: true\n",
		"bad actor name":         mutate("- name: attacker", "- name: Attacker!"),
		"reserved anonymous":     mutate("- name: attacker", "- name: anonymous"),
		"duplicate actor":        mutate("- name: victim", "- name: attacker"),
		"unknown promotion":      mutate("promote: global_admin", "promote: root"),
		"external mailbox":       mutate("http://localhost:18025", "https://mailpit.example.com"),
		"absolute register path": mutate("path: /auth/register", "path: http://example.com/register"),
		"relative login path":    mutate("path: /auth/login", "path: auth/login"),
		"missing token field":    mutate("token_field: accessToken", "token_field: \"\""),
		"bad user_id mode":       mutate("user_id: jwt_sub", "user_id: guess"),
		"bad method":             mutate("method: POST\n    path: /auth/login", "method: TRACE\n    path: /auth/login"),
		"multi statement sql":    mutate("WHERE email = :'email'", "WHERE email = :'email'; DELETE FROM \"User\""),
		"sql without email":      mutate("WHERE email = :'email'", "WHERE id = 1"),
		"sql spliced email":      mutate("WHERE email = :'email'", "WHERE email = '{email}'"),
		"sql meta-command":       mutate("WHERE email = :'email'", `WHERE email = :'email' \! id`),
		"bad service":            mutate("service: db", "service: \"db; rm -rf /\""),
		"bad email domain":       mutate("email_domain: specter.localhost", "email_domain: gmail.com"),
		"unknown placeholder":    mutate(`nickname: "{nickname}"`, `nickname: "{secret}"`),
		"empty link_contains":    mutate("link_contains: /api/auth/verify-email?token=", "link_contains: \"\""),
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(src)); err == nil {
				t.Fatal("Parse succeeded, want error")
			}
		})
	}
}
