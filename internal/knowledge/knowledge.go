// Package knowledge is the shared, concurrency-safe store that recon,
// actors and (later) modules read from and write to. Its JSON form masks
// every secret.
package knowledge

import (
	"encoding/json"
	"sort"
	"sync"
)

// Page is a crawled page.
type Page struct {
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
}

// Endpoint is an API path found during recon. Path parameters are
// normalised to "{param}". Method is empty when it could not be inferred.
type Endpoint struct {
	Method  string   `json:"method,omitempty"`
	Path    string   `json:"path"`
	Sources []string `json:"sources"`
}

// Directions of a Socket.io event.
const (
	DirClientToServer = "client_to_server" // client emits, server handles
	DirServerToClient = "server_to_client" // client listens
)

// WSEvent is a Socket.io event name seen in the client.
type WSEvent struct {
	Direction string   `json:"direction"`
	Name      string   `json:"name"`
	Sources   []string `json:"sources"`
}

// Surface is everything recon found.
type Surface struct {
	Pages     []Page     `json:"pages"`
	Endpoints []Endpoint `json:"endpoints"`
	WSEvents  []WSEvent  `json:"ws_events"`
}

// Grant records a role Specter gave an actor itself (for example with psql
// on the stand) so later checks have a privileged actor to compare with. It
// is intentional test setup, never a finding: report and diff tooling must
// filter on IntentionalTestSetup, not on wording.
type Grant struct {
	Role                 string `json:"role"`
	Method               string `json:"method"`
	IntentionalTestSetup bool   `json:"intentional_test_setup"`
}

// GrantMethodStandDB is a role written directly into the stand database.
const GrantMethodStandDB = "stand_db_psql"

// SetupGrant is the Grant for a role written into the stand database.
func SetupGrant(role string) Grant {
	return Grant{Role: role, Method: GrantMethodStandDB, IntentionalTestSetup: true}
}

// Actor is a test identity. Password and AccessToken stay in memory only;
// MarshalJSON masks them. Grants explains every role Specter granted itself.
type Actor struct {
	Name        string
	Email       string
	Password    string
	AccessToken string
	UserID      string
	Roles       []string
	Grants      []Grant
}

func (a Actor) clone() Actor {
	a.Roles = append([]string(nil), a.Roles...)
	a.Grants = append([]Grant(nil), a.Grants...)
	return a
}

const mask = "***"

func maskIfSet(s string) string {
	if s == "" {
		return ""
	}
	return mask
}

// MarshalJSON writes the actor with secrets masked.
func (a Actor) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name        string   `json:"name"`
		Email       string   `json:"email,omitempty"`
		Password    string   `json:"password,omitempty"`
		AccessToken string   `json:"access_token,omitempty"`
		UserID      string   `json:"user_id,omitempty"`
		Roles       []string `json:"roles,omitempty"`
		Grants      []Grant  `json:"grants,omitempty"`
	}{a.Name, a.Email, maskIfSet(a.Password), maskIfSet(a.AccessToken), a.UserID, a.Roles, a.Grants})
}

// Snapshot is a point-in-time copy of the store.
type Snapshot struct {
	Surface  Surface   `json:"surface"`
	Actors   []Actor   `json:"actors"`
	Notes    []string  `json:"notes"`
	Findings []Finding `json:"-"`
}

// Store holds the knowledge of one run.
type Store struct {
	mu        sync.Mutex
	pages     map[string]Page
	endpoints map[string]*Endpoint
	events    map[string]*WSEvent
	actors    map[string]Actor
	findings  map[FindingKey]Finding
	notes     []string
}

// New returns an empty store.
func New() *Store {
	return &Store{
		pages:     map[string]Page{},
		endpoints: map[string]*Endpoint{},
		events:    map[string]*WSEvent{},
		actors:    map[string]Actor{},
		findings:  map[FindingKey]Finding{},
	}
}

func addSource(sources []string, src string) []string {
	if src == "" {
		return sources
	}
	for _, s := range sources {
		if s == src {
			return sources
		}
	}
	return append(sources, src)
}

// AddPage records a crawled page (first record per URL wins).
func (s *Store) AddPage(p Page) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pages[p.URL]; !ok {
		s.pages[p.URL] = p
	}
}

// AddEndpoint records an endpoint and where it was found.
func (s *Store) AddEndpoint(e Endpoint, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := e.Method + " " + e.Path
	cur, ok := s.endpoints[key]
	if !ok {
		cur = &Endpoint{Method: e.Method, Path: e.Path}
		s.endpoints[key] = cur
	}
	for _, src := range e.Sources {
		cur.Sources = addSource(cur.Sources, src)
	}
	cur.Sources = addSource(cur.Sources, source)
}

// AddWSEvent records a Socket.io event name.
func (s *Store) AddWSEvent(direction, name, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := direction + " " + name
	cur, ok := s.events[key]
	if !ok {
		cur = &WSEvent{Direction: direction, Name: name}
		s.events[key] = cur
	}
	cur.Sources = addSource(cur.Sources, source)
}

// SetActor stores or replaces an actor.
func (s *Store) SetActor(a Actor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actors[a.Name] = a.clone()
}

// Actor returns the named actor with its secrets.
func (s *Store) Actor(name string) (Actor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.actors[name]
	return a.clone(), ok
}

// Note records a free-form observation.
func (s *Store) Note(n string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notes = append(s.notes, n)
}

// Snapshot returns a sorted deep copy of the store.
func (s *Store) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out Snapshot
	for _, p := range s.pages {
		out.Surface.Pages = append(out.Surface.Pages, p)
	}
	sort.Slice(out.Surface.Pages, func(i, j int) bool { return out.Surface.Pages[i].URL < out.Surface.Pages[j].URL })

	for _, e := range s.endpoints {
		c := *e
		c.Sources = append([]string(nil), e.Sources...)
		sort.Strings(c.Sources)
		out.Surface.Endpoints = append(out.Surface.Endpoints, c)
	}
	sort.Slice(out.Surface.Endpoints, func(i, j int) bool {
		a, b := out.Surface.Endpoints[i], out.Surface.Endpoints[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Method < b.Method
	})

	for _, e := range s.events {
		c := *e
		c.Sources = append([]string(nil), e.Sources...)
		sort.Strings(c.Sources)
		out.Surface.WSEvents = append(out.Surface.WSEvents, c)
	}
	sort.Slice(out.Surface.WSEvents, func(i, j int) bool {
		a, b := out.Surface.WSEvents[i], out.Surface.WSEvents[j]
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		return a.Name < b.Name
	})

	for _, a := range s.actors {
		out.Actors = append(out.Actors, a.clone())
	}
	sort.Slice(out.Actors, func(i, j int) bool { return out.Actors[i].Name < out.Actors[j].Name })
	for _, finding := range s.findings {
		out.Findings = append(out.Findings, finding)
	}
	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].ID() < out.Findings[j].ID() })
	out.Notes = append([]string(nil), s.notes...)
	return out
}
