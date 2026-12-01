// Package report constructs reports from imported defensive test results.
package report

import (
	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/modules"
	"github.com/VoroN5k/specter/internal/results"
)

const (
	suspected = "suspected"
	confirmed = "confirmed"
)

type Endpoint struct {
	Operation string `json:"operation"`
	Resource  string `json:"resource"`
}

type Evidence struct {
	CheckKey string          `json:"check_key"`
	Outcome  results.Outcome `json:"outcome"`
}

type Finding struct {
	ID       string             `json:"id"`
	Severity knowledge.Severity `json:"severity"`
	Status   string             `json:"status"`
	Module   string             `json:"module"`
	Endpoint Endpoint           `json:"endpoint"`
	Evidence Evidence           `json:"evidence"`
	Repro    results.TestRef    `json:"repro"`
	Impact   string             `json:"impact"`
	Fix      string             `json:"fix"`
	Chain    []string           `json:"chain"`
}

type Report struct {
	SchemaVersion int                        `json:"schema_version"`
	ProjectID     string                     `json:"project_id"`
	State         results.State              `json:"state"`
	Findings      []Finding                  `json:"findings"`
	Coverage      map[string]results.Outcome `json:"coverage"`
	Diagnostics   []results.CheckResult      `json:"diagnostics"`
	results.Provenance
	ConfirmedAgainst *results.Provenance `json:"confirmed_against,omitempty"`
}

// Build classifies an artifact and projects it into the JSON report schema.
func Build(artifact results.Artifact, registry *modules.Registry) (Report, error) {
	classified, err := registry.Classify(artifact)
	if err != nil {
		return Report{}, err
	}
	report := Report{
		SchemaVersion: artifact.SchemaVersion,
		ProjectID:     artifact.ProjectID,
		State:         artifact.State,
		Findings:      make([]Finding, 0, len(classified)),
		Coverage:      make(map[string]results.Outcome, len(artifact.Results)),
		Diagnostics:   []results.CheckResult{},
		Provenance:    artifact.Provenance,
	}
	for _, finding := range classified {
		report.Findings = append(report.Findings, Finding{
			ID:       finding.ID(),
			Severity: finding.Severity,
			Status:   suspected,
			Module:   finding.Key.Module,
			Endpoint: Endpoint{Operation: finding.Key.Operation, Resource: finding.Key.Resource},
			Evidence: Evidence{CheckKey: finding.Key.CheckKey, Outcome: results.Violation},
			Repro:    results.TestRef{File: finding.TestFile, Name: finding.TestName},
			Impact:   finding.Impact,
			Fix:      finding.Fix,
			Chain:    []string{},
		})
	}
	for _, result := range artifact.Results {
		report.Coverage[result.Key().ID()] = result.Outcome
		if result.Outcome == results.Error {
			report.Diagnostics = append(report.Diagnostics, result)
		}
	}
	return report, nil
}
