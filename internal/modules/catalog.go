package modules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/results"
)

const (
	catalogVersion  = 1
	maxCatalogBytes = 1 << 20
)

type catalog struct {
	SchemaVersion int          `yaml:"schema_version"`
	ProjectID     string       `yaml:"project_id"`
	Checks        []catalogRow `yaml:"checks"`
}

type catalogRow struct {
	Module    string             `yaml:"module"`
	CheckKey  string             `yaml:"check_key"`
	Operation string             `yaml:"operation"`
	Resource  string             `yaml:"resource"`
	Severity  knowledge.Severity `yaml:"severity"`
	Impact    string             `yaml:"impact"`
	Fix       string             `yaml:"fix"`
}

// DecodeCatalog reads one project's policy file and registers its modules.
func DecodeCatalog(input io.Reader) (*Registry, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxCatalogBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read catalog: %w", err)
	}
	if len(data) > maxCatalogBytes {
		return nil, errors.New("catalog exceeds 1 MiB")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var file catalog
	if err := decoder.Decode(&file); err != nil {
		return nil, errors.New("catalog does not match the YAML schema")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("catalog must contain exactly one YAML document")
	}
	if file.SchemaVersion != catalogVersion || !results.ValidProjectID(file.ProjectID) || file.Checks == nil {
		return nil, errors.New("catalog requires schema version 1, a project ID, and a checks array")
	}

	grouped := make(map[string]map[knowledge.FindingKey]Policy)
	for i, entry := range file.Checks {
		key := knowledge.FindingKey{
			Module: entry.Module, CheckKey: entry.CheckKey, Operation: entry.Operation, Resource: entry.Resource,
		}
		if err := results.ValidateKey(key); err != nil {
			return nil, fmt.Errorf("catalog check %d: %w", i+1, err)
		}
		policy := Policy{Severity: entry.Severity, Impact: entry.Impact, Fix: entry.Fix}
		if !policy.valid() {
			return nil, fmt.Errorf("catalog check %d: invalid policy", i+1)
		}
		checks := grouped[key.Module]
		if checks == nil {
			checks = make(map[knowledge.FindingKey]Policy)
			grouped[key.Module] = checks
		}
		if _, exists := checks[key]; exists {
			return nil, fmt.Errorf("catalog check %d: duplicate finding key", i+1)
		}
		checks[key] = policy
	}
	registered := make([]Module, 0, len(grouped))
	for _, name := range slices.Sorted(maps.Keys(grouped)) {
		registered = append(registered, NewCatalogModule(name, grouped[name]))
	}
	return NewRegistry(file.ProjectID, registered...)
}
