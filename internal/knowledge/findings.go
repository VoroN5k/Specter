package knowledge

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// FindingKey identifies a check on an operation and resource across runs.
// Use a method and route template for HTTP, or a direction and event name
// for Socket.IO. CheckKey is stable even if the source test is renamed.
type FindingKey struct {
	Module    string
	CheckKey  string
	Operation string
	Resource  string
}

// Finding records a finding and the defensive test that produced it.
type Finding struct {
	Key      FindingKey
	TestName string
	TestFile string
	Severity Severity
	Impact   string
	Fix      string
}

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func (f Finding) ID() string {
	return f.Key.ID()
}

// ID returns the stable identity of the check. Length prefixes preserve field
// boundaries regardless of what characters appear in a route or event name.
func (key FindingKey) ID() string {
	input := []byte{1}
	for _, field := range [...]string{key.Module, key.CheckKey, key.Operation, key.Resource} {
		input = binary.AppendUvarint(input, uint64(len(field)))
		input = append(input, field...)
	}
	sum := sha256.Sum256(input)
	return hex.EncodeToString(sum[:])
}

// SetFinding records or replaces the finding for the same key.
func (s *Store) SetFinding(f Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings[f.Key] = f
}
