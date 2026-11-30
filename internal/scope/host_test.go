package scope

import (
	"errors"
	"testing"
)

func TestCheckHostRejects(t *testing.T) {
	cases := []string{
		// Mandatory cases from CLAUDE.md.
		"8.8.8.8",
		"example.com",
		"169.254.169.254",
		// Public domains, including ones that really resolve to loopback.
		"dns.google",
		"localtest.me",
		"127.0.0.1.nip.io",
		"x.fly.dev",
		"app.vercel.app",
		// Look-alikes of localhost.
		"localhost.evil.com",
		"evil.localhost.com",
		"localhostevil",
		"evillocalhost",
		"localhost.",
		"LOCALHOST.",
		"api.localhost.",
		"lоcalhost", // Cyrillic "о"
		"a..localhost",
		".localhost",
		"-a.localhost",
		"a-.localhost",
		"a_b.localhost",
		"evil.com\x00.localhost",
		"evil.com/.localhost",
		"localhost:80",
		"[::1]",
		"",
		// Private, link-local, unspecified, boundary addresses.
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"0.0.0.0",
		"126.255.255.255",
		"128.0.0.0",
		"::",
		"fd00::1",
		"fe80::1",
		"fe80::1%eth0",
		// Non-canonical IPv4 forms that some stacks interpret as loopback.
		"2130706433",
		"0x7f000001",
		"0x7f.0.0.1",
		"0177.0.0.1",
		"127.1",
		"127.0.1",
		"127.000.000.001",
		// IPv6 zones and IPv4-mapped forms.
		"::1%eth0",
		"::1%25eth0",
		"::1%1",
		"::ffff:127.0.0.1",
		"::ffff:8.8.8.8",
		"::ffff:7f00:1",
	}
	for _, host := range cases {
		if err := CheckHost(host); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("CheckHost(%q) = %v, want ErrOutOfScope", host, err)
		}
	}
}

func TestCheckHostAllows(t *testing.T) {
	cases := []string{
		"localhost",
		"LocalHost",
		"api.localhost",
		"a.b-c.localhost",
		"vesper.LOCALHOST",
		"127.0.0.1",
		"127.0.0.5",
		"127.255.255.254",
		"::1",
		"0:0:0:0:0:0:0:1",
	}
	for _, host := range cases {
		if err := CheckHost(host); err != nil {
			t.Errorf("CheckHost(%q) = %v, want nil", host, err)
		}
	}
}

func TestParseURLRejects(t *testing.T) {
	cases := []string{
		"http://8.8.8.8/",
		"http://example.com/",
		"http://169.254.169.254/latest/meta-data/",
		"http://localhost@evil.com/",
		"http://evil.com@localhost/",
		"http://user:pass@localhost/",
		"http://localhost\\@evil.com/",
		"http://localhost.evil.com/",
		"http://evil.localhost.com/",
		"http://localhost./",
		"http://0x7f000001/",
		"http://2130706433/",
		"http://127.1/",
		"http://[::1%25eth0]/",
		"http://[::ffff:127.0.0.1]/",
		"http://localhost:99999/",
		"http://localhost:0/",
		"http://localhost:abc/",
		"http:///path",
		"http:localhost/",
		"//localhost/",
		"localhost:80",
		"ftp://localhost/",
		"file:///etc/passwd",
		"gopher://localhost/",
		"javascript:alert(1)",
		"",
	}
	for _, raw := range cases {
		if _, err := ParseURL(raw); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("ParseURL(%q) = %v, want ErrOutOfScope", raw, err)
		}
	}
}

func TestParseURLAllows(t *testing.T) {
	cases := []string{
		"http://localhost:3000/api/users?x=1",
		"https://127.0.0.1/",
		"ws://api.localhost/rt",
		"wss://localhost:8443/rt",
		"http://[::1]:8080/",
		"HTTP://LOCALHOST/",
	}
	for _, raw := range cases {
		if _, err := ParseURL(raw); err != nil {
			t.Errorf("ParseURL(%q) = %v, want nil", raw, err)
		}
	}
}
