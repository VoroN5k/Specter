// Package recon maps the attack surface of the application under test from
// the outside: it crawls same-origin pages, reads the JavaScript bundles for
// API calls, routes and Socket.IO events, and probes the Socket.IO handshake.
// It only sends GET requests, and only through internal/scope.
package recon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/VoroN5k/specter/internal/config"
	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/scope"
)

// Options bound the crawl.
type Options struct {
	MaxPages     int    // HTML pages fetched
	MaxDepth     int    // link hops from the start page
	MaxScripts   int    // JavaScript files fetched
	MaxBodyBytes int64  // per response
	Actor        string // audit-log actor name; "recon" when empty
}

// DefaultOptions suit a single-page app on a local stand.
func DefaultOptions() Options {
	return Options{MaxPages: 150, MaxDepth: 3, MaxScripts: 200, MaxBodyBytes: 5 << 20}
}

// Actor is the audit-log name of recon traffic.
const Actor = "recon"

// ErrStartPage is returned when targets.web does not answer with a 2xx page.
// Crawling on would only record an error page and report an empty surface
// as if the app had none (e.g. a broken client build behind a live proxy).
var ErrStartPage = errors.New("recon: start page is broken")

type item struct {
	url    *url.URL
	depth  int
	script bool
}

type crawler struct {
	c       *scope.Client
	k       *knowledge.Store
	opt     Options
	origin  string
	apiBase string // path of targets.api, stripped from found endpoints
	queue   []item
	seen    map[string]bool
	pages   int
	scripts int
}

// Run crawls targets.Web, extracts endpoints and events from its scripts and
// probes the Socket.IO handshake at targets.WS. Only scope, budget, duration
// and audit failures stop it; other request errors are recorded and skipped.
func Run(ctx context.Context, c *scope.Client, k *knowledge.Store, targets config.Endpoints, opt Options) error {
	if opt.MaxBodyBytes <= 0 {
		opt.MaxBodyBytes = DefaultOptions().MaxBodyBytes
	}
	actor := opt.Actor
	if actor == "" {
		actor = Actor
	}
	ctx = scope.WithActor(ctx, actor)
	start, err := scope.ParseURL(targets.Web)
	if err != nil {
		return err
	}
	cr := &crawler{c: c, k: k, opt: opt, origin: originOf(start), seen: map[string]bool{}}
	if api, err := scope.ParseURL(targets.API); err == nil {
		cr.apiBase = strings.TrimSuffix(api.Path, "/")
	}
	cr.enqueue(start, 0, false)
	if err := cr.checkStart(ctx); err != nil {
		return err
	}
	for len(cr.queue) > 0 {
		it := cr.queue[0]
		cr.queue = cr.queue[1:]
		if err := cr.visit(ctx, it); err != nil {
			return err
		}
	}
	k.Note(fmt.Sprintf("recon as %s: %d page(s) and %d script(s) fetched from %s; endpoint paths are relative to %s",
		actor, cr.pages, cr.scripts, cr.origin, targets.API))
	// The handshake probe is unauthenticated by design: run it in the
	// anonymous pass only.
	if targets.WS != "" && opt.Actor == "" {
		return probeSocketIO(ctx, c, k, targets.WS)
	}
	return nil
}

func originOf(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// enqueue adds a same-origin URL once, within the page/script/depth limits.
func (cr *crawler) enqueue(u *url.URL, depth int, script bool) {
	if u == nil || originOf(u) != cr.origin {
		return
	}
	u = &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}
	if u.Path == "" {
		u.Path, u.RawPath = "/", "" // "http://host" and "http://host/" are one page
	}
	key := u.String()
	if cr.seen[key] {
		return
	}
	if script {
		if cr.scripts+cr.countQueued(true) >= cr.opt.MaxScripts {
			return
		}
	} else if depth > cr.opt.MaxDepth || cr.pages+cr.countQueued(false) >= cr.opt.MaxPages {
		return
	}
	cr.seen[key] = true
	cr.queue = append(cr.queue, item{url: u, depth: depth, script: script})
}

func (cr *crawler) countQueued(script bool) int {
	n := 0
	for _, it := range cr.queue {
		if it.script == script {
			n++
		}
	}
	return n
}

func isFatal(err error) bool {
	for _, e := range []error{scope.ErrOutOfScope, scope.ErrBudgetExceeded, scope.ErrDurationExceeded, scope.ErrAuditFailed, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func (cr *crawler) fetch(ctx context.Context, u *url.URL) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := cr.c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, cr.opt.MaxBodyBytes))
	return resp, body, err
}

// checkStart visits the start page first and stops recon unless it answers
// 2xx (after redirects).
func (cr *crawler) checkStart(ctx context.Context) error {
	it := cr.queue[0]
	cr.queue = cr.queue[1:]
	status, err := cr.visitPage(ctx, it)
	switch {
	case isFatal(err):
		return err
	case err != nil:
		return fmt.Errorf("%w: %s: %v", ErrStartPage, it.url, err)
	case status < 200 || status > 299:
		return fmt.Errorf("%w: %s answered %d", ErrStartPage, it.url, status)
	}
	return nil
}

func (cr *crawler) visit(ctx context.Context, it item) error {
	_, err := cr.visitPage(ctx, it)
	if err != nil && !isFatal(err) {
		return nil // recorded and skipped
	}
	return err
}

// visitPage fetches one item and records what it found. It returns the
// final status of a page and any request error.
func (cr *crawler) visitPage(ctx context.Context, it item) (int, error) {
	resp, body, err := cr.fetch(ctx, it.url)
	if it.script {
		cr.scripts++
	} else {
		cr.pages++
	}
	if err != nil {
		if !isFatal(err) && !it.script {
			cr.k.AddPage(knowledge.Page{URL: it.url.String()})
		}
		return 0, err
	}
	ctype := resp.Header.Get("Content-Type")
	if it.script {
		if resp.StatusCode == http.StatusOK {
			cr.readScript(it, string(body))
		}
		return resp.StatusCode, nil
	}
	cr.k.AddPage(knowledge.Page{URL: it.url.String(), Status: resp.StatusCode, ContentType: ctype})
	// A redirect (e.g. "/" -> "/chat" for a signed-in actor) lands on a page
	// of its own: record it and never fetch it again.
	if final := resp.Request.URL; final.String() != it.url.String() && originOf(final) == cr.origin {
		cr.k.AddPage(knowledge.Page{URL: final.String(), Status: resp.StatusCode, ContentType: ctype})
		cr.seen[final.String()] = true
	}
	if strings.Contains(strings.ToLower(ctype), "text/html") {
		cr.readHTML(resp.Request.URL, it.depth, body)
	}
	return resp.StatusCode, nil
}

// readScript records endpoints, events, more chunks and client routes.
func (cr *crawler) readScript(it item, js string) {
	src := it.url.Path
	for _, e := range extractEndpoints(js) {
		p := e.Path
		if cr.apiBase != "" && strings.HasPrefix(p, cr.apiBase+"/") {
			p = strings.TrimPrefix(p, cr.apiBase)
		}
		cr.k.AddEndpoint(knowledge.Endpoint{Method: e.Method, Path: p}, src)
	}
	emits, listens := extractEvents(js)
	for _, n := range emits {
		cr.k.AddWSEvent(knowledge.DirClientToServer, n, src)
	}
	for _, n := range listens {
		cr.k.AddWSEvent(knowledge.DirServerToClient, n, src)
	}
	cr.followText(it.url, it.depth, js)
}

// followText enqueues chunk paths and client routes found in script text.
func (cr *crawler) followText(base *url.URL, depth int, text string) {
	for _, p := range extractChunkPaths(text) {
		cr.enqueue(base.ResolveReference(&url.URL{Path: p}), depth, true)
	}
	for _, p := range extractRoutes(text) {
		cr.enqueue(base.ResolveReference(&url.URL{Path: p}), depth+1, false)
	}
}

// readHTML walks the parsed document for links, scripts and inline script
// text. Comments are dropped by the parser and never followed.
func (cr *crawler) readHTML(base *url.URL, depth int, body []byte) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return
	}
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.DataAtom {
			case atom.A, atom.Area, atom.Iframe, atom.Form:
				key := "href"
				switch n.DataAtom {
				case atom.Iframe:
					key = "src"
				case atom.Form:
					key = "action"
				}
				if u := cr.resolve(base, attr(n, key)); u != nil && !isAsset(u.Path) {
					cr.enqueue(u, depth+1, false)
				}
			case atom.Script:
				if src := attr(n, "src"); src != "" {
					if u := cr.resolve(base, src); u != nil {
						cr.enqueue(u, depth, true)
					}
				} else if n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
					cr.followText(base, depth, n.FirstChild.Data)
					cr.readScript(item{url: base, depth: depth}, n.FirstChild.Data)
				}
			case atom.Link:
				href := attr(n, "href")
				if strings.HasSuffix(strings.ToLower(strings.SplitN(href, "?", 2)[0]), ".js") {
					if u := cr.resolve(base, href); u != nil {
						cr.enqueue(u, depth, true)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

// resolve returns an absolute same-origin http(s) URL without fragment, or nil.
func (cr *crawler) resolve(base *url.URL, ref string) *url.URL {
	if ref == "" {
		return nil
	}
	r, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	u := base.ResolveReference(r)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}
	u.Fragment, u.RawFragment = "", ""
	if originOf(u) != cr.origin {
		return nil
	}
	return u
}

func isAsset(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext != "" && staticExt[ext]
}
