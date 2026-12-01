// Package results reads normalized results from a project's defensive tests.
package results

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/VoroN5k/specter/internal/jsoninput"
	"github.com/VoroN5k/specter/internal/knowledge"
)

const (
	SchemaVersionV1  = 1
	SchemaVersionV2  = 2
	maxArtifactBytes = 4 << 20
)

type State string

const (
	Complete   State = "complete"
	Incomplete State = "incomplete"
)

type Outcome string

const (
	Pass      Outcome = "pass"
	Violation Outcome = "violation"
	Error     Outcome = "error"
	Skipped   Outcome = "skipped"
)

// TestRef identifies a defensive test by repository-relative file and name.
type TestRef struct {
	File string `json:"file"`
	Name string `json:"name"`
}

type CheckResult struct {
	Module    string  `json:"module"`
	CheckKey  string  `json:"check_key"`
	Operation string  `json:"operation"`
	Resource  string  `json:"resource"`
	Outcome   Outcome `json:"outcome"`
	Test      TestRef `json:"test"`
}

func (r CheckResult) Key() knowledge.FindingKey {
	return knowledge.FindingKey{
		Module: r.Module, CheckKey: r.CheckKey, Operation: r.Operation, Resource: r.Resource,
	}
}

type Artifact struct {
	SchemaVersion int           `json:"schema_version"`
	ProjectID     string        `json:"project_id"`
	State         State         `json:"state"`
	Results       []CheckResult `json:"results"`
	Provenance
}

// Decode reads and validates a single, bounded JSON result artifact.
func Decode(input io.Reader) (Artifact, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxArtifactBytes+1))
	if err != nil {
		return Artifact{}, fmt.Errorf("read result artifact: %w", err)
	}
	if len(data) > maxArtifactBytes {
		return Artifact{}, errors.New("result artifact exceeds 4 MiB")
	}
	if !utf8.Valid(data) || !json.Valid(data) {
		return Artifact{}, errors.New("result artifact must be a single UTF-8 JSON value")
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	tokens.UseNumber()
	members, err := jsoninput.UniqueMembers(tokens)
	if err != nil {
		return Artifact{}, fmt.Errorf("result artifact: %w", err)
	}

	var artifact Artifact
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&artifact); err != nil {
		return Artifact{}, errors.New("result artifact does not match the result schema")
	}
	if artifact.SchemaVersion == SchemaVersionV1 && HasProvenanceMembers(members) {
		return Artifact{}, errors.New("run provenance requires schema version 2")
	}
	if err := artifact.Validate(); err != nil {
		return Artifact{}, err
	}
	return artifact, nil
}

var (
	identifier = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	operation  = regexp.MustCompile(`^[A-Z][A-Z0-9-]{0,31}$`)
	route      = regexp.MustCompile(`^/([a-zA-Z0-9._~/-]|\{param\})*$`)
	event      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,255}$`)
	testPath   = regexp.MustCompile(`^[a-zA-Z0-9_.@/-]+$`)
)

// Validate checks the same invariants for decoded and in-memory artifacts.
func (a Artifact) Validate() error {
	if err := a.Provenance.Validate(a.SchemaVersion); err != nil {
		return fmt.Errorf("result artifact: %w", err)
	}
	if !ValidProjectID(a.ProjectID) {
		return errors.New("invalid result project ID")
	}
	if a.State != Complete && a.State != Incomplete {
		return errors.New("invalid result artifact state")
	}
	if a.Results == nil {
		return errors.New("result artifact must contain an array of results")
	}
	seen := make(map[knowledge.FindingKey]struct{}, len(a.Results))
	for i, result := range a.Results {
		if err := result.validate(); err != nil {
			return fmt.Errorf("result %d: %w", i+1, err)
		}
		if a.SchemaVersion == SchemaVersionV2 && a.State == Complete &&
			(result.Outcome == Error || result.Outcome == Skipped) {
			return fmt.Errorf("result %d: a complete v2 run requires a pass or violation", i+1)
		}
		key := result.Key()
		if _, exists := seen[key]; exists {
			return fmt.Errorf("result %d: duplicate finding key", i+1)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (r CheckResult) validate() error {
	if err := ValidateKey(r.Key()); err != nil {
		return err
	}
	if len(r.Test.File) > 256 || !testPath.MatchString(r.Test.File) ||
		path.IsAbs(r.Test.File) || path.Clean(r.Test.File) != r.Test.File ||
		r.Test.File == "." || r.Test.File == ".." || strings.HasPrefix(r.Test.File, "../") ||
		!validTestName(r.Test.Name) {
		return errors.New("invalid test reference")
	}
	switch r.Outcome {
	case Pass, Violation, Error, Skipped:
		return nil
	default:
		return errors.New("invalid check outcome")
	}
}

// ValidProjectID reports whether the ID fits the shared import contract.
func ValidProjectID(id string) bool {
	return identifier.MatchString(id)
}

// ValidateKey checks the identity shared by a result and its catalog entry.
func ValidateKey(key knowledge.FindingKey) error {
	if !identifier.MatchString(key.Module) || !identifier.MatchString(key.CheckKey) {
		return errors.New("invalid module or check key")
	}
	switch key.Operation {
	case knowledge.DirClientToServer, knowledge.DirServerToClient:
		if !event.MatchString(key.Resource) {
			return errors.New("invalid Socket.IO event")
		}
	default:
		if !operation.MatchString(key.Operation) || len(key.Resource) > 1024 ||
			!route.MatchString(key.Resource) || strings.Contains(key.Resource, "//") ||
			strings.Contains(key.Resource+"/", "/../") || strings.Contains(key.Resource+"/", "/./") {
			return errors.New("invalid HTTP method or route template")
		}
	}
	return nil
}

func validTestName(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 256 &&
		strings.TrimSpace(name) == name &&
		strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) == -1
}
