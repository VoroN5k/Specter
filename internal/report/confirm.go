package report

import (
	"errors"
	"fmt"

	"github.com/VoroN5k/specter/internal/modules"
	"github.com/VoroN5k/specter/internal/results"
)

// Confirm builds a report for the repeat and confirms matching violations
// recorded by independent, complete runs on clean fixtures.
func Confirm(first, repeat results.Artifact, registry *modules.Registry) (Report, error) {
	if first.ProjectID != repeat.ProjectID {
		return Report{}, errors.New("confirmation requires results from the same project")
	}
	baseline, err := Build(first, registry)
	if err != nil {
		return Report{}, fmt.Errorf("first results: %w", err)
	}
	current, err := Build(repeat, registry)
	if err != nil {
		return Report{}, fmt.Errorf("repeat results: %w", err)
	}
	if baseline.SchemaVersion != results.SchemaVersionV2 || current.SchemaVersion != results.SchemaVersionV2 {
		return current, nil
	}
	if err := current.DistinctFrom(baseline.Provenance); err != nil {
		return Report{}, err
	}
	if baseline.State != results.Complete || current.State != results.Complete ||
		!baseline.IsClean() || !current.IsClean() {
		return current, nil
	}
	for i := range current.Findings {
		finding := &current.Findings[i]
		if baseline.Coverage[finding.ID] == results.Violation {
			finding.Status = confirmed
			current.ConfirmedAgainst = &baseline.Provenance
		}
	}
	return current, nil
}
