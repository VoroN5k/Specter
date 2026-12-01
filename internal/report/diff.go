package report

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/VoroN5k/specter/internal/results"
)

type Change struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type Comparison struct {
	ProjectID string   `json:"project_id"`
	Changes   []Change `json:"changes"`
}

// Diff reads and compares two reports for one project.
func Diff(oldReport, newReport io.Reader) (Comparison, error) {
	baseline, err := decodeSnapshot(oldReport)
	if err != nil {
		return Comparison{}, fmt.Errorf("baseline report: %w", err)
	}
	current, err := decodeSnapshot(newReport)
	if err != nil {
		return Comparison{}, fmt.Errorf("current report: %w", err)
	}
	if baseline.projectID != current.projectID {
		return Comparison{}, errors.New("reports must belong to the same project")
	}
	comparison := Comparison{ProjectID: current.projectID, Changes: []Change{}}
	for id := range current.findings {
		status := "new"
		switch baseline.coverage[id] {
		case results.Violation:
			status = "open"
		case results.Pass:
			if baseline.state == results.Complete {
				status = "regressed"
			}
		}
		comparison.Changes = append(comparison.Changes, Change{ID: id, Status: status})
	}
	for id := range baseline.findings {
		outcome := current.coverage[id]
		if outcome == results.Violation {
			continue // Already recorded as open.
		}
		status := "unverified"
		if outcome == results.Pass && current.state == results.Complete {
			status = "fixed"
		}
		comparison.Changes = append(comparison.Changes, Change{ID: id, Status: status})
	}
	slices.SortFunc(comparison.Changes, func(a, b Change) int { return strings.Compare(a.ID, b.ID) })
	return comparison, nil
}
