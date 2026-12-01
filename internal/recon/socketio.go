package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/scope"
)

// probeSocketIO sends one unauthenticated Engine.IO v4 polling handshake to
// wsURL (for example http://localhost:14000/rt) and records the outcome.
// The session id it returns is never stored.
func probeSocketIO(ctx context.Context, c *scope.Client, k *knowledge.Store, wsURL string) error {
	u, err := scope.ParseURL(wsURL)
	if err != nil {
		return err
	}
	switch strings.ToLower(u.Scheme) {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/"
	u.RawQuery = "EIO=4&transport=polling"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		if isFatal(err) {
			return err
		}
		k.Note(fmt.Sprintf("Socket.IO handshake at %s failed: %v", u.Path, err))
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	var open struct {
		SID      string   `json:"sid"`
		Upgrades []string `json:"upgrades"`
	}
	s := string(body)
	if resp.StatusCode == http.StatusOK && strings.HasPrefix(s, "0{") && json.Unmarshal([]byte(s[1:]), &open) == nil && open.SID != "" {
		k.Note(fmt.Sprintf("Socket.IO (Engine.IO v4) at %s answered an unauthenticated polling handshake; upgrades %v. Authentication, if any, happens after connect.",
			u.Path, open.Upgrades))
		return nil
	}
	k.Note(fmt.Sprintf("Socket.IO handshake at %s returned status %d without an Engine.IO open packet", u.Path, resp.StatusCode))
	return nil
}
