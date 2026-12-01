package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/VoroN5k/specter/internal/modules"
	"github.com/VoroN5k/specter/internal/report"
	"github.com/VoroN5k/specter/internal/results"
)

func runReport(args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 || args[0] != "import" {
		say(stderr, usage)
		return 2
	}
	if err := importReport(args[1], args[2], stdout); err != nil {
		say(stderr, "report import: %v\n", err)
		return 1
	}
	return 0
}

func importReport(resultPath, catalogPath string, stdout io.Writer) error {
	resultFile, err := openReportInput(resultPath)
	if err != nil {
		return err
	}
	defer func() { _ = resultFile.Close() }()
	artifact, err := results.Decode(resultFile)
	if err != nil {
		return err
	}

	catalogFile, err := openReportInput(catalogPath)
	if err != nil {
		return err
	}
	defer func() { _ = catalogFile.Close() }()
	registry, err := modules.DecodeCatalog(catalogFile)
	if err != nil {
		return err
	}

	result, err := report.Build(artifact, registry)
	if err != nil {
		return err
	}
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
