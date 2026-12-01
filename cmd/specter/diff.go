package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/VoroN5k/specter/internal/report"
)

func runDiff(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		say(stderr, usage)
		return 2
	}
	if err := diffReports(args[0], args[1], stdout); err != nil {
		say(stderr, "diff: %v\n", err)
		return 1
	}
	return 0
}

func diffReports(baselinePath, currentPath string, stdout io.Writer) error {
	baseline, err := openReportInput(baselinePath)
	if err != nil {
		return fmt.Errorf("baseline report: %w", err)
	}
	defer func() { _ = baseline.Close() }()
	current, err := openReportInput(currentPath)
	if err != nil {
		return fmt.Errorf("current report: %w", err)
	}
	defer func() { _ = current.Close() }()
	comparison, err := report.Diff(baseline, current)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(comparison)
}
