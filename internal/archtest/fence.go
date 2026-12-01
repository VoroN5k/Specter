package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

const modulePath = "github.com/VoroN5k/specter"

// thirdPartyAllowlist lists the only non-standard-library import paths
// allowed anywhere in the module. Anything that can open sockets on its own
// (websocket clients, proxy dialers, DNS libraries, x/sys) stays out; when
// a networking library is needed it must be wrapped inside internal/scope
// and added here deliberately.
var thirdPartyAllowlist = map[string]bool{
	"gopkg.in/yaml.v3": true, // config parsing; no network code
	// HTML tokenizer/parser only. Exact paths: the rest of x/net (proxy,
	// websocket, http2, html/charset, ...) stays forbidden.
	"golang.org/x/net/html":      true,
	"golang.org/x/net/html/atom": true,
}

// importRule describes where a sensitive standard-library import is allowed.
type importRule struct {
	allowedIn string // package dir (non-test files only), or "" for nowhere
	why       string
}

var restrictedImports = map[string]importRule{
	"syscall":         {"internal/scope", "raw syscalls can open sockets"},
	"os/exec":         {"internal/stand", "only the stand runs fixed docker compose commands"},
	"unsafe":          {"", "unsafe can reach unexported dialers"},
	"plugin":          {"", "plugins load arbitrary code"},
	"C":               {"", "cgo can open sockets"},
	"net/smtp":        {"", "dials on its own"},
	"net/rpc":         {"", "dials on its own"},
	"net/rpc/jsonrpc": {"", "dials on its own"},
	"log/syslog":      {"", "dials on its own"},
}

// bannedSelectors are identifiers that open connections, resolve names or
// carry a transport that bypasses scope. Only internal/scope (non-test
// files) may use them.
var bannedSelectors = map[string][]string{
	"net": {
		"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer",
		"Resolver", "DefaultResolver",
		"LookupHost", "LookupIP", "LookupAddr", "LookupCNAME", "LookupMX",
		"LookupNS", "LookupTXT", "LookupSRV", "LookupPort",
	},
	"crypto/tls": {"Dial", "DialWithDialer", "Dialer"},
	"net/http": {
		"DefaultClient", "DefaultTransport", "Transport", "Client",
		"Get", "Post", "Head", "PostForm", "ProxyFromEnvironment", "ProxyURL",
	},
}

// CheckFile parses one Go source file and returns fence violations.
// relPath is the slash-separated path relative to the module root.
func CheckFile(relPath string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	dir := path.Dir(relPath)
	isTest := strings.HasSuffix(relPath, "_test.go")
	inScope := dir == "internal/scope" && !isTest

	var out []string
	report := func(pos token.Pos, format string, args ...any) {
		out = append(out, fmt.Sprintf("line %d: %s", fset.Position(pos).Line, fmt.Sprintf(format, args...)))
	}

	local := map[string]string{} // local package name -> import path
	importsHTTPTest := false
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		if imp.Name != nil && imp.Name.Name == "." {
			report(imp.Pos(), "dot import of %q hides banned identifiers", p)
		}
		if rule, ok := restrictedImports[p]; ok {
			if rule.allowedIn == "" || dir != rule.allowedIn || isTest {
				report(imp.Pos(), "import %q is not allowed here: %s", p, rule.why)
			}
		}
		if isThirdParty(p) && !thirdPartyAllowlist[p] {
			report(imp.Pos(), "third-party import %q is not in the allowlist", p)
		}
		if p == "net/http/httptest" {
			importsHTTPTest = true
		}
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		local[name] = p
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			id, ok := n.X.(*ast.Ident)
			if !ok || inScope {
				return true
			}
			p, ok := local[id.Name]
			if !ok {
				return true
			}
			for _, banned := range bannedSelectors[p] {
				if n.Sel.Name == banned {
					report(n.Pos(), "%s.%s bypasses internal/scope", path.Base(p), banned)
				}
			}
		case *ast.CallExpr:
			// httptest.Server.Client() returns a client with its own transport.
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && importsHTTPTest && !inScope &&
				sel.Sel.Name == "Client" && len(n.Args) == 0 {
				report(n.Pos(), "httptest Server.Client() bypasses internal/scope; use scope.Client")
			}
		}
		return true
	})

	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:linkname") {
				report(c.Pos(), "go:linkname can reach unexported dialers")
			}
		}
	}
	return out, nil
}

// isThirdParty reports whether p is outside the standard library and this
// module. Standard-library paths have no dot in their first element.
func isThirdParty(p string) bool {
	if p == modulePath || strings.HasPrefix(p, modulePath+"/") {
		return false
	}
	first, _, _ := strings.Cut(p, "/")
	return strings.Contains(first, ".")
}
