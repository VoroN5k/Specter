package scope

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VoroN5k/specter/internal/audit"
)

// Hard ceilings. Limits above these are rejected, whatever their source.
const (
	MaxRatePerSecond   = 20.0
	MaxBurst           = 20
	MaxRequestsCeiling = 10_000
	MaxDurationCeiling = 2 * time.Hour
)

const (
	dialTimeout    = 5 * time.Second
	requestTimeout = 30 * time.Second
	maxRedirects   = 10
)

var (
	// ErrBudgetExceeded is returned once the request budget is spent.
	ErrBudgetExceeded = errors.New("scope: request budget exceeded")
	// ErrDurationExceeded is returned once the run duration is over.
	ErrDurationExceeded = errors.New("scope: run duration exceeded")
	// ErrAuditFailed is returned when a request cannot be audited; such a
	// request is not sent.
	ErrAuditFailed = errors.New("scope: audit log write failed")
)

// Limits bound how much traffic a Client may generate.
type Limits struct {
	RatePerSecond float64       // sustained requests per second
	Burst         int           // requests allowed at once before pacing
	MaxRequests   int           // total request budget for the run
	MaxDuration   time.Duration // wall-clock limit from Client creation
}

// DefaultLimits returns conservative limits for a local stand.
func DefaultLimits() Limits {
	return Limits{RatePerSecond: 5, Burst: 5, MaxRequests: 2000, MaxDuration: 30 * time.Minute}
}

// Validate checks l against the hard ceilings.
func (l Limits) Validate() error {
	switch {
	case !(l.RatePerSecond > 0) || l.RatePerSecond > MaxRatePerSecond:
		return fmt.Errorf("scope: rate %v must be in (0, %v]", l.RatePerSecond, MaxRatePerSecond)
	case l.Burst < 1 || l.Burst > MaxBurst:
		return fmt.Errorf("scope: burst %d must be in [1, %d]", l.Burst, MaxBurst)
	case l.MaxRequests < 1 || l.MaxRequests > MaxRequestsCeiling:
		return fmt.Errorf("scope: max requests %d must be in [1, %d]", l.MaxRequests, MaxRequestsCeiling)
	case l.MaxDuration <= 0 || l.MaxDuration > MaxDurationCeiling:
		return fmt.Errorf("scope: max duration %v must be in (0, %v]", l.MaxDuration, MaxDurationCeiling)
	}
	return nil
}

// Auditor receives one entry per request phase. audit.Log implements it.
type Auditor interface {
	Record(audit.Entry) error
}

type actorKey struct{}

// WithActor tags requests made with ctx with an actor name for the audit log.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) string {
	if a, ok := ctx.Value(actorKey{}).(string); ok && a != "" {
		return a
	}
	return "unspecified"
}

// control runs after the socket is created and before it connects. It is
// the last line of defence: whatever name was dialled, the actual address
// must be a loopback IP over TCP.
func control(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return outOfScope("network %q rejected at connect time", network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return outOfScope("unparseable address %q at connect time", address)
	}
	if err := checkAddr(ap.Addr()); err != nil {
		return fmt.Errorf("rejected at connect time: %w", err)
	}
	return nil
}

// dialer resolves names itself (localhost names map to a fixed list, never
// to DNS) and dials IP literals only, with control checking each connect.
type dialer struct {
	nd             net.Dialer
	localhostAddrs []netip.Addr
}

func newDialer() *dialer {
	return &dialer{
		nd: net.Dialer{Timeout: dialTimeout, Control: control},
		localhostAddrs: []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("::1"),
		},
	}
}

func (d *dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, outOfScope("network %q is not allowed", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, outOfScope("bad dial address %q", address)
	}
	if err := CheckHost(host); err != nil {
		return nil, err
	}
	candidates := d.localhostAddrs
	if ip, err := netip.ParseAddr(host); err == nil {
		candidates = []netip.Addr{ip}
	}
	var lastErr error
	for _, ip := range candidates {
		conn, err := d.nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, ErrOutOfScope) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// bucket is a token-bucket rate limiter with an explicit clock.
type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate float64, burst int, now time.Time) *bucket {
	return &bucket{rate: rate, burst: float64(burst), tokens: float64(burst), last: now}
}

// reserve takes one token and returns how long the caller must wait.
func (b *bucket) reserve(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.After(b.last) {
		b.tokens = math.Min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
		b.last = now
	}
	b.tokens--
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(math.Round(-b.tokens / b.rate * float64(time.Second)))
}

// guard is the state shared by a Client and every client derived from it
// with WithJar: one dialer, one rate limiter, one budget, one audit stream.
type guard struct {
	dialer    *dialer
	auditor   Auditor
	limits    Limits
	bucket    *bucket
	start     time.Time
	now       func() time.Time
	transport http.RoundTripper

	mu   sync.Mutex
	used int
	seq  atomic.Uint64
}

// Client is the only HTTP client in Specter. Every request (including each
// redirect hop) is scope-checked, rate-limited, counted against the budget
// and audited before it is sent.
type Client struct {
	*guard
	hc *http.Client
}

// New returns a Client with the given limits. The auditor is mandatory.
func New(l Limits, a Auditor) (*Client, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("scope: auditor is required")
	}
	now := time.Now()
	g := &guard{
		dialer:  newDialer(),
		auditor: a,
		limits:  l,
		bucket:  newBucket(l.RatePerSecond, l.Burst, now),
		start:   now,
		now:     time.Now,
	}
	base := &http.Transport{
		Proxy:                 nil, // proxy environment variables are ignored
		DialContext:           g.dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: requestTimeout,
	}
	g.transport = &guardedTransport{c: g, base: base}
	return g.client(nil), nil
}

func (g *guard) client(jar http.CookieJar) *Client {
	return &Client{guard: g, hc: &http.Client{
		Transport:     g.transport,
		CheckRedirect: g.checkRedirect,
		Timeout:       requestTimeout,
		Jar:           jar,
	}}
}

// WithJar returns a client with its own cookie jar (nil for none) that
// shares this client's scope, limits, budget and audit log. Use one per
// test actor.
func (c *Client) WithJar(jar http.CookieJar) *Client {
	return c.client(jar)
}

// Do sends req through the guard.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, outOfScope("nil request")
	}
	return c.hc.Do(req)
}

// CloseIdleConnections closes idle keep-alive connections.
func (c *Client) CloseIdleConnections() { c.hc.CloseIdleConnections() }

func (c *guard) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("scope: stopped after %d redirects", maxRedirects)
	}
	if err := CheckURL(req.URL); err != nil {
		return c.block(req, err)
	}
	return nil
}

// admit enforces run duration and request budget.
func (c *guard) admit() error {
	if c.now().Sub(c.start) > c.limits.MaxDuration {
		return ErrDurationExceeded
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used >= c.limits.MaxRequests {
		return ErrBudgetExceeded
	}
	c.used++
	return nil
}

func (c *guard) entry(req *http.Request, phase string, seq uint64) audit.Entry {
	return audit.Entry{
		Time:   c.now().UTC(),
		Seq:    seq,
		Actor:  actorFrom(req.Context()),
		Phase:  phase,
		Method: req.Method,
		URL:    audit.MaskURL(req.URL.String()), // mask before any Auditor sees it
	}
}

// block audits a refused request and returns cause (joined with an audit
// failure, if any).
func (c *guard) block(req *http.Request, cause error) error {
	e := c.entry(req, audit.PhaseBlocked, c.seq.Add(1))
	e.Error = cause.Error()
	if err := c.auditor.Record(e); err != nil {
		return errors.Join(cause, fmt.Errorf("%w: %v", ErrAuditFailed, err))
	}
	return cause
}

type guardedTransport struct {
	c    *guard
	base http.RoundTripper
}

func (t *guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := t.c
	fail := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if err := CheckURL(req.URL); err != nil {
		return fail(c.block(req, err))
	}
	if err := c.admit(); err != nil {
		return fail(c.block(req, err))
	}
	if wait := c.bucket.reserve(c.now()); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return fail(req.Context().Err())
		case <-timer.C:
		}
	}

	seq := c.seq.Add(1)
	if err := c.auditor.Record(c.entry(req, audit.PhaseRequest, seq)); err != nil {
		return fail(fmt.Errorf("%w: %v", ErrAuditFailed, err))
	}
	resp, err := t.base.RoundTrip(req)
	e := c.entry(req, audit.PhaseResponse, seq)
	if err != nil {
		e.Error = err.Error()
	} else {
		e.Status = resp.StatusCode
	}
	if aerr := c.auditor.Record(e); aerr != nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, fmt.Errorf("%w: %v", ErrAuditFailed, aerr)
	}
	return resp, err
}
