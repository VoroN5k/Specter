// Package modules classifies already-recorded defensive test results.
package modules

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/results"
)

type Module interface {
	Name() string
	Classify(results []results.CheckResult) ([]knowledge.Finding, error)
}

// Registry binds a set of classifiers to one project.
type Registry struct {
	projectID string
	modules   map[string]Module
}

func NewRegistry(projectID string, modules ...Module) (*Registry, error) {
	if projectID == "" {
		return nil, errors.New("missing classifier project ID")
	}
	registry := &Registry{projectID: projectID, modules: make(map[string]Module, len(modules))}
	for _, module := range modules {
		name := module.Name()
		if name == "" {
			return nil, errors.New("missing module name")
		}
		if _, exists := registry.modules[name]; exists {
			return nil, fmt.Errorf("duplicate module %q", name)
		}
		registry.modules[name] = module
	}
	return registry, nil
}

func (r *Registry) Classify(artifact results.Artifact) ([]knowledge.Finding, error) {
	if err := artifact.Validate(); err != nil {
		return nil, err
	}
	if artifact.ProjectID != r.projectID {
		return nil, errors.New("result project does not match the module registry")
	}
	grouped := make(map[string][]results.CheckResult)
	for _, result := range artifact.Results {
		if _, ok := r.modules[result.Module]; !ok {
			return nil, fmt.Errorf("no classifier for module %q", result.Module)
		}
		grouped[result.Module] = append(grouped[result.Module], result)
	}
	store := knowledge.New()
	for _, name := range slices.Sorted(maps.Keys(grouped)) {
		batch := grouped[name]
		violations := make(map[knowledge.FindingKey]results.TestRef)
		for _, result := range batch {
			if result.Outcome == results.Violation {
				violations[result.Key()] = result.Test
			}
		}
		findings, err := r.modules[name].Classify(batch)
		if err != nil {
			return nil, fmt.Errorf("classify %s: %w", name, err)
		}
		for _, finding := range findings {
			test, ok := violations[finding.Key]
			if !ok {
				return nil, fmt.Errorf("module %q returned a finding without a distinct violation", name)
			}
			if !(Policy{Severity: finding.Severity, Impact: finding.Impact, Fix: finding.Fix}).valid() {
				return nil, fmt.Errorf("module %q returned an incomplete finding", name)
			}
			delete(violations, finding.Key)
			finding.TestFile, finding.TestName = test.File, test.Name
			store.SetFinding(finding)
		}
		if len(violations) != 0 {
			return nil, fmt.Errorf("module %q left violations unclassified", name)
		}
	}
	return store.Snapshot().Findings, nil
}

// Policy is the report metadata for a check in a project's catalog.
type Policy struct {
	Severity knowledge.Severity
	Impact   string
	Fix      string
}

func (p Policy) valid() bool {
	return p.Severity.Valid() && strings.TrimSpace(p.Impact) != "" && strings.TrimSpace(p.Fix) != ""
}

type catalogModule struct {
	name   string
	checks map[knowledge.FindingKey]Policy
}

// NewCatalogModule registers the same classification behavior for any project's check catalog.
func NewCatalogModule(name string, checks map[knowledge.FindingKey]Policy) Module {
	return catalogModule{name: name, checks: maps.Clone(checks)}
}

func (m catalogModule) Name() string {
	return m.name
}

func (m catalogModule) Classify(batch []results.CheckResult) ([]knowledge.Finding, error) {
	var findings []knowledge.Finding
	for _, result := range batch {
		key := result.Key()
		policy, ok := m.checks[key]
		if !ok {
			return nil, fmt.Errorf("no catalog entry for check %q on %s %s", key.CheckKey, key.Operation, key.Resource)
		}
		if result.Outcome == results.Violation {
			findings = append(findings, knowledge.Finding{
				Key: key, Severity: policy.Severity, Impact: policy.Impact, Fix: policy.Fix,
			})
		}
	}
	return findings, nil
}
