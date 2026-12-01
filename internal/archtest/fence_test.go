package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckFileFlagsViolations(t *testing.T) {
	cases := []struct {
		name, path, src, want string
	}{
		{"net.Dial", "internal/modules/x/x.go",
			`package x; import "net"; func f() { net.Dial("tcp", "a:1") }`, "net.Dial"},
		{"net.Dialer literal", "internal/modules/x/x.go",
			`package x; import "net"; var d = &net.Dialer{}`, "net.Dialer"},
		{"aliased net", "internal/modules/x/x.go",
			`package x; import n "net"; func f() { n.DialTimeout("tcp", "a:1", 0) }`, "net.DialTimeout"},
		{"net lookup", "internal/recon/r.go",
			`package r; import "net"; func f() { net.LookupHost("x") }`, "net.LookupHost"},
		{"resolver", "internal/recon/r.go",
			`package r; import "net"; var r = net.DefaultResolver`, "net.DefaultResolver"},
		{"tls.Dial", "internal/modules/x/x.go",
			`package x; import "crypto/tls"; func f() { tls.Dial("tcp", "a:1", nil) }`, "tls.Dial"},
		{"http.DefaultClient", "internal/modules/x/x.go",
			`package x; import "net/http"; var c = http.DefaultClient`, "http.DefaultClient"},
		{"http.Get", "internal/modules/x/x.go",
			`package x; import "net/http"; func f() { http.Get("http://x") }`, "http.Get"},
		{"http.Client literal", "internal/modules/x/x.go",
			`package x; import "net/http"; var c = &http.Client{}`, "http.Client"},
		{"http.Transport literal", "internal/modules/x/x.go",
			`package x; import "net/http"; var tr = &http.Transport{}`, "http.Transport"},
		{"httptest client", "internal/modules/x/x_test.go",
			`package x; import "net/http/httptest"; func f(s *httptest.Server) { s.Client() }`, "httptest"},
		{"dot import", "internal/modules/x/x.go",
			`package x; import . "net"; var _ = Dial`, "dot import"},
		{"syscall", "internal/modules/x/x.go",
			`package x; import "syscall"; var _ = syscall.Getpid`, "syscall"},
		{"x/sys", "internal/modules/x/x.go",
			`package x; import "golang.org/x/sys/windows"; var _ = windows.Getpid`, "golang.org/x/sys/windows"},
		{"os/exec outside stand", "internal/recon/r.go",
			`package r; import "os/exec"; var _ = exec.Command`, "os/exec"},
		{"os/exec in stand test", "internal/stand/s_test.go",
			`package stand; import "os/exec"; var _ = exec.Command`, "os/exec"},
		{"third-party dialer", "internal/modules/ws/ws.go",
			`package ws; import "github.com/gorilla/websocket"; var _ = websocket.DefaultDialer`, "github.com/gorilla/websocket"},
		{"x/net/proxy", "internal/modules/x/x.go",
			`package x; import "golang.org/x/net/proxy"; var _ = proxy.Direct`, "golang.org/x/net/proxy"},
		{"x/net/http2", "internal/recon/r.go",
			`package r; import "golang.org/x/net/http2"; var _ = http2.Transport{}`, "golang.org/x/net/http2"},
		{"x/net/websocket", "internal/recon/r.go",
			`package r; import "golang.org/x/net/websocket"; var _ = websocket.Dial`, "golang.org/x/net/websocket"},
		{"x/net html sibling", "internal/recon/r.go",
			`package r; import "golang.org/x/net/html/charset"; var _ = charset.NewReader`, "golang.org/x/net/html/charset"},
		{"net/smtp", "internal/modules/x/x.go",
			`package x; import "net/smtp"; var _ = smtp.Dial`, "net/smtp"},
		{"unsafe", "internal/modules/x/x.go",
			`package x; import "unsafe"; var _ = unsafe.Sizeof(0)`, "unsafe"},
		{"cgo", "internal/modules/x/x.go",
			"package x\n// int f() { return 0; }\nimport \"C\"\n", `"C"`},
		{"linkname", "internal/modules/x/x.go",
			"package x\nimport _ \"unsafe\"\n//go:linkname f net.dial\nfunc f()\n", "go:linkname"},
		{"syscall in scope test", "internal/scope/x_test.go",
			`package scope; import "syscall"; var _ = syscall.Getpid`, "syscall"},
		{"net.Dial in scope test", "internal/scope/x_test.go",
			`package scope; import "net"; func f() { net.Dial("tcp", "a:1") }`, "net.Dial"},
		{"third-party in scope", "internal/scope/x.go",
			`package scope; import "github.com/miekg/dns"; var _ = dns.Client{}`, "github.com/miekg/dns"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := CheckFile(tc.path, []byte(tc.src))
			if err != nil {
				t.Fatalf("CheckFile: %v", err)
			}
			if len(v) == 0 {
				t.Fatalf("no violation reported, want one mentioning %q", tc.want)
			}
			if !strings.Contains(strings.Join(v, "\n"), tc.want) {
				t.Fatalf("violations %q do not mention %q", v, tc.want)
			}
		})
	}
}

func TestCheckFileAllows(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"scope may dial", "internal/scope/guard.go",
			`package scope; import ("net"; "net/http"; "syscall"); var d = net.Dialer{}; var t = &http.Transport{}; var c = &http.Client{}; var _ syscall.RawConn`},
		{"stand may exec", "internal/stand/stand.go",
			`package stand; import "os/exec"; var _ = exec.CommandContext`},
		{"httptest server and http types", "internal/modules/x/x_test.go",
			`package x; import ("net/http"; "net/http/httptest"); var s = httptest.NewServer(http.NotFoundHandler()); var _ = s.URL; var _ *http.Request`},
		{"net types and listen", "internal/recon/r.go",
			`package r; import ("net"; "net/netip"); var _ = net.SplitHostPort; var _ = netip.MustParseAddr`},
		{"x/net/html parser", "internal/recon/r.go",
			`package r; import ("golang.org/x/net/html"; "golang.org/x/net/html/atom"); var _ = html.Parse; var _ = atom.A`},
		{"own module", "cmd/specter/main.go",
			`package main; import "github.com/VoroN5k/specter/internal/scope"; var _ = scope.ParseURL`},
		{"method named Client on own type", "internal/recon/r.go",
			`package r; type T struct{}; func (T) Client() {}; func f(t T) { t.Client() }`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := CheckFile(tc.path, []byte(tc.src))
			if err != nil {
				t.Fatalf("CheckFile: %v", err)
			}
			if len(v) != 0 {
				t.Fatalf("unexpected violations: %q", v)
			}
		})
	}
}

// TestRepositoryRespectsFence scans every Go file in the module.
func TestRepositoryRespectsFence(t *testing.T) {
	root := moduleRoot(t)
	scanned, sawScope := 0, false
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		v, err := CheckFile(rel, src)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			return nil
		}
		for _, msg := range v {
			t.Errorf("%s: %s", rel, msg)
		}
		scanned++
		if strings.HasPrefix(rel, "internal/scope/") {
			sawScope = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 5 || !sawScope {
		t.Fatalf("fence scanned %d files (scope seen: %v); the walk is broken", scanned, sawScope)
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
