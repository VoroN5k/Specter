package recon

import (
	"path"
	"regexp"
	"strings"
)

// JavaScript bundles are minified code, not markup: regular expressions over
// string and template literals are the pragmatic tool here. HTML is parsed
// with golang.org/x/net/html instead (see crawl.go).

// literal matches a "…", '…' or `…` literal without escapes or newlines.
const literal = `(?:"([^"\\\n]*)"|'([^'\\\n]*)'|` + "`([^`\\\\]*)`" + `)`

var (
	callRe  = regexp.MustCompile(`\.(get|post|put|patch|delete)\(\s*` + literal)
	fetchRe = regexp.MustCompile("fetch\\(\\s*`\\$\\{[^}`]*\\}(/[^`\\\\]*)`")
	emitRe  = regexp.MustCompile(`\.emit\(\s*(?:"([A-Za-z][\w:.-]{0,63})"|'([A-Za-z][\w:.-]{0,63})')`)
	onRe    = regexp.MustCompile(`\.(?:on|once)\(\s*(?:"([A-Za-z][\w:.-]{0,63})"|'([A-Za-z][\w:.-]{0,63})')`)
	chunkRe = regexp.MustCompile(`static/chunks/[A-Za-z0-9_\-./\[\]()@%~]+?\.js`)
	routeRe = regexp.MustCompile(`(?:href:\s*|\.push\(\s*|\.replace\(\s*|redirect\)?\(\s*|location\.href\s*=\s*)"(/[^"\\\n]*)"`)

	// concatenation after a literal: + ident  or  + "literal"
	concatIdentRe = regexp.MustCompile(`^\s*\+\s*[\w$.]+`)
	concatLitRe   = regexp.MustCompile(`^\s*\+\s*(?:"([^"\\\n]*)"|'([^'\\\n]*)')`)
)

// reservedEvents are Socket.IO lifecycle names and common emitter events of
// other libraries; they say nothing about the application's protocol.
//
// The filter would hide an application event that reuses one of these names,
// so it is checked per target. Vesper, 2026-12-01: every emit/on/once and
// @SubscribeMessage name in client/src and server/src was compared with this
// list; the only overlaps are real Socket.IO lifecycle events (connect,
// disconnect, connect_error, client side) and Redis client events (ready,
// error, server side). Repeat the check when a profile for another project
// is added or this list grows.
var reservedEvents = map[string]bool{
	"connect": true, "disconnect": true, "connect_error": true, "disconnecting": true,
	"reconnect": true, "reconnect_attempt": true, "reconnect_error": true,
	"reconnect_failed": true, "ping": true, "pong": true, "error": true,
	"data": true, "end": true, "close": true, "open": true, "message": true,
	"change": true, "finish": true, "drain": true, "readable": true,
	"timeout": true, "abort": true, "load": true, "progress": true, "ready": true,
	"upgrade": true, "upgrading": true, "upgradeError": true, "pollComplete": true,
	"packet": true, "packetCreate": true, "flush": true, "heartbeat": true, "handshake": true,
	"success": true, "online": true, "offline": true, "beforeunload": true,
	"unhandledRejection": true, "uncaughtException": true, "rejectionHandled": true, "warning": true, "exit": true,
}

var staticExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp3": true,
	".mp4": true, ".webm": true, ".wasm": true, ".txt": true, ".json": true, ".xml": true,
}

type foundEndpoint struct {
	Method string
	Path   string
}

func firstGroup(m []string) string {
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

// normalisePath turns a literal into a clean API or route path: template
// expressions become {param}, query and fragment are dropped. It returns ""
// for anything that is not a plausible same-origin path.
func normalisePath(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\ \t\"'<>") {
		return ""
	}
	var b strings.Builder
	for {
		i := strings.Index(p, "${")
		if i < 0 {
			b.WriteString(p)
			break
		}
		j := strings.Index(p[i:], "}")
		if j < 0 {
			return ""
		}
		b.WriteString(p[:i])
		b.WriteString("{param}")
		p = p[i+j+1:]
	}
	out := b.String()
	if i := strings.IndexAny(out, "?#"); i >= 0 {
		out = out[:i]
	}
	for strings.Contains(out, "{param}{param}") {
		out = strings.ReplaceAll(out, "{param}{param}", "{param}")
	}
	if out == "" || strings.HasPrefix(out, "/_next/") || strings.Contains(out, "..") {
		return ""
	}
	if staticExt[strings.ToLower(path.Ext(out))] {
		return ""
	}
	for _, r := range out {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/_.-~{}:@,=+", r)
		if !ok {
			return ""
		}
	}
	return out
}

// extractEndpoints finds API calls such as api.get("/x"), api.patch(`/x/${id}`),
// api.get("/x/"+id+"/y") and fetch(`${base}/x`).
func extractEndpoints(js string) []foundEndpoint {
	var out []foundEndpoint
	seen := map[foundEndpoint]bool{}
	add := func(method, raw string) {
		p := normalisePath(raw)
		if p == "" {
			return
		}
		e := foundEndpoint{Method: method, Path: p}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	for _, m := range callRe.FindAllStringSubmatchIndex(js, -1) {
		groups := make([]string, 0, 3)
		for g := 2; g <= 4; g++ {
			if m[2*g] >= 0 {
				groups = append(groups, js[m[2*g]:m[2*g+1]])
			}
		}
		if len(groups) == 0 {
			continue
		}
		p := groups[0]
		rest := js[m[1]:]
		for i := 0; i < 8; i++ { // follow "+ expr" / "+ 'literal'" chains
			if lm := concatLitRe.FindStringSubmatch(rest); lm != nil {
				p += firstGroup(lm)
				rest = rest[len(lm[0]):]
				continue
			}
			if im := concatIdentRe.FindString(rest); im != "" {
				p += "${x}"
				rest = rest[len(im):]
				continue
			}
			break
		}
		add(strings.ToUpper(js[m[2]:m[3]]), p)
	}
	for _, m := range fetchRe.FindAllStringSubmatch(js, -1) {
		add("", m[1])
	}
	return out
}

// extractEvents returns Socket.IO event names the client emits and listens to.
func extractEvents(js string) (emits, listens []string) {
	collect := func(re *regexp.Regexp) []string {
		var out []string
		seen := map[string]bool{}
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			name := firstGroup(m)
			if name == "" || reservedEvents[name] || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
		return out
	}
	return collect(emitRe), collect(onRe)
}

// extractChunkPaths finds Next.js chunk references ("static/chunks/…js")
// and returns them as absolute paths under /_next/.
func extractChunkPaths(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range chunkRe.FindAllString(text, -1) {
		if strings.Contains(m, "..") {
			continue
		}
		p := "/_next/" + m
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// extractRoutes finds client-side routes such as href:"/x" and router.push("/x").
func extractRoutes(js string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range routeRe.FindAllStringSubmatch(js, -1) {
		p := normalisePath(m[1])
		if p == "" || strings.HasPrefix(p, "/api/") || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}
