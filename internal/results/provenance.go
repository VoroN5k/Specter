package results

import (
	"errors"
	"regexp"
)

// Provenance records the identity and fixture state supplied by the test launcher.
type Provenance struct {
	RunID      string `json:"run_id,omitempty"`
	FixtureID  string `json:"fixture_id,omitempty"`
	CleanStart *bool  `json:"clean_start,omitempty"`
}

var launchID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// HasProvenanceMembers detects v2-only fields even when their values are empty.
func HasProvenanceMembers(members map[string]struct{}) bool {
	for _, name := range [...]string{"RUN_ID", "FIXTURE_ID", "CLEAN_START"} {
		if _, exists := members[name]; exists {
			return true
		}
	}
	return false
}

func (p Provenance) Validate(version int) error {
	switch version {
	case SchemaVersionV1:
		if p != (Provenance{}) {
			return errors.New("run provenance requires schema version 2")
		}
	case SchemaVersionV2:
		if !launchID.MatchString(p.RunID) {
			return errors.New("run ID must be a lowercase UUID v4")
		}
		if !launchID.MatchString(p.FixtureID) {
			return errors.New("fixture ID must be a lowercase UUID v4")
		}
		if p.CleanStart == nil {
			return errors.New("run provenance requires clean_start")
		}
	default:
		return errors.New("unsupported schema version")
	}
	return nil
}

func (p Provenance) DistinctFrom(other Provenance) error {
	if p.RunID == other.RunID {
		return errors.New("confirmation requires a different run ID")
	}
	if p.FixtureID == other.FixtureID {
		return errors.New("confirmation requires a different fixture ID")
	}
	return nil
}

func (p Provenance) IsClean() bool {
	return p.CleanStart != nil && *p.CleanStart
}
