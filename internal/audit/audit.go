// Package audit writes an append-only JSON Lines log of every network
// request Specter makes. It never opens network connections itself.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Phases of a request as seen by the audit log.
const (
	PhaseRequest  = "request"  // written before the request is sent
	PhaseResponse = "response" // written after a response or transport error
	PhaseBlocked  = "blocked"  // the request was refused before sending
)

// Entry is one line of the audit log.
type Entry struct {
	Time   time.Time `json:"ts"`
	Seq    uint64    `json:"seq"`
	Actor  string    `json:"actor"`
	Phase  string    `json:"phase"`
	Method string    `json:"method"`
	URL    string    `json:"url"`
	Status int       `json:"status,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// Log is an append-only audit log file. It is safe for concurrent use.
type Log struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens path for appending, creating it with owner-only permissions.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	return &Log{f: f}, nil
}

// Record writes e as a single JSON line. Secrets in the URL are masked.
func (l *Log) Record(e Entry) error {
	e.URL = MaskURL(e.URL)
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: encode: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("audit: log is closed")
	}
	if _, err := l.f.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	return nil
}

// Close flushes and closes the log. Further Record calls fail.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Sync()
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	l.f = nil
	return err
}

// sensitiveParams are query keys (lower-case) whose values are masked.
var sensitiveParams = []string{
	"token", "access_token", "refresh_token", "id_token", "jwt", "auth",
	"authorization", "key", "api_key", "apikey", "secret", "client_secret",
	"password", "pass", "code", "sig", "signature", "session", "sid",
}

const mask = "***"

// MaskURL returns raw with sensitive query values masked and the fragment
// and any userinfo removed. Unparseable input is redacted entirely.
func MaskURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparseable url redacted>"
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery != "" {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			u.RawQuery = "<unparseable query redacted>"
		} else {
			for k, vs := range q {
				if isSensitive(k) {
					for i := range vs {
						vs[i] = mask
					}
				}
			}
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

func isSensitive(key string) bool {
	k := strings.ToLower(key)
	for _, s := range sensitiveParams {
		if k == s {
			return true
		}
	}
	return false
}
