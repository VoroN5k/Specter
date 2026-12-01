package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/VoroN5k/specter/internal/modules"
	"github.com/VoroN5k/specter/internal/report"
	"github.com/VoroN5k/specter/internal/results"
)

func runReport(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 3 && args[0] == "import":
		err = importReport(args[1], args[2], stdout)
	case len(args) == 4 && args[0] == "confirm":
		err = confirmReport(args[1], args[2], args[3], stdout)
	case len(args) == 2 && args[0] == "markdown":
		err = markdownReport(args[1], stdout)
	default:
		say(stderr, usage)
		return 2
	}
	if err != nil {
		say(stderr, "report %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func markdownReport(path string, stdout io.Writer) error {
	file, err := openReportInput(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return report.Markdown(file, stdout)
}

func importReport(resultPath, catalogPath string, stdout io.Writer) error {
	artifact, err := readResultArtifact(resultPath)
	if err != nil {
		return err
	}
	registry, err := readReportRegistry(catalogPath)
	if err != nil {
		return err
	}
	result, err := report.Build(artifact, registry)
	if err != nil {
		return err
	}
	return writeReportJSON(stdout, result)
}

func confirmReport(firstPath, repeatPath, catalogPath string, stdout io.Writer) error {
	first, err := readResultArtifact(firstPath)
	if err != nil {
		return fmt.Errorf("first results: %w", err)
	}
	repeat, err := readResultArtifact(repeatPath)
	if err != nil {
		return fmt.Errorf("repeat results: %w", err)
	}
	registry, err := readReportRegistry(catalogPath)
	if err != nil {
		return err
	}
	result, err := report.Confirm(first, repeat, registry)
	if err != nil {
		return err
	}
	return writeReportJSON(stdout, result)
}

func readResultArtifact(path string) (results.Artifact, error) {
	file, err := openReportInput(path)
	if err != nil {
		return results.Artifact{}, err
	}
	defer func() { _ = file.Close() }()
	return results.Decode(file)
}

func readReportRegistry(path string) (*modules.Registry, error) {
	file, err := openReportInput(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return modules.DecodeCatalog(file)
}

func writeReportJSON(stdout io.Writer, result report.Report) error {
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func openReportInput(path string) (*os.File, error) {
	if strings.HasPrefix(strings.ReplaceAll(path, "\\", "/"), "//") {
		return nil, errors.New("report inputs must be local files")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("report inputs must be regular files")
	}
	return os.Open(path)
}
