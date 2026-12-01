package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/VoroN5k/specter/internal/knowledge"
	"github.com/VoroN5k/specter/internal/results"
)

const (
	// A report can repeat large catalog strings. Bound each decoded value
	// and the number of records, and retain only the data used by the diff.
	maxReportValueBytes = 16 << 20
	maxReportRecords    = 50_000 // More than the 4 MiB source artifact can hold.
)

var findingID = regexp.MustCompile(`^[a-f0-9]{64}$`)

type reportSnapshot struct {
	projectID string
	state     results.State
	findings  map[string]struct{}
	coverage  map[string]results.Outcome
}

type reportReader struct {
	source *io.LimitedReader
	json   *json.Decoder
}

func (r reportReader) token() (json.Token, error) {
	r.source.N = maxReportValueBytes + 1
	return r.json.Token()
}

func decodeSnapshot(input io.Reader) (reportSnapshot, error) {
	source := &io.LimitedReader{R: input}
	reader := reportReader{source: source, json: json.NewDecoder(source)}
	start, err := reader.token()
	if err != nil || start != json.Delim('{') {
		return reportSnapshot{}, errors.New("report must be a JSON object")
	}

	var r reportSnapshot
	var version int
	var diagnostics map[string]struct{}
	seen := map[string]struct{}{}
	for reader.json.More() {
		token, err := reader.token()
		if err != nil {
			return reportSnapshot{}, fmt.Errorf("invalid report JSON: %w", err)
		}
		name := foldJSONName(token.(string))
		if _, exists := seen[name]; exists {
			return reportSnapshot{}, errors.New("duplicate JSON object member in report")
		}
		seen[name] = struct{}{}
		switch name {
		case "SCHEMA_VERSION":
			version, err = readValue[int](reader)
		case "PROJECT_ID":
			r.projectID, err = readValue[string](reader)
		case "STATE":
			r.state, err = readValue[results.State](reader)
		case "FINDINGS":
			r.findings, err = readIDs(reader, validateFinding, "finding")
		case "COVERAGE":
			r.coverage, err = readValue[map[string]results.Outcome](reader)
		case "DIAGNOSTICS":
			diagnostics, err = readIDs(reader, validateDiagnostic, "diagnostic")
		default:
			return reportSnapshot{}, errors.New("unknown JSON member in report")
		}
		if err != nil {
			return reportSnapshot{}, err
		}
	}

	if end, err := reader.token(); err != nil || end != json.Delim('}') {
		return reportSnapshot{}, errors.New("invalid report JSON object")
	}
	// A LimitedReader reports EOF when its budget runs out, so check the
	// remaining budget before accepting EOF as the end of the document.
	if _, err := reader.token(); err != io.EOF || source.N == 0 {
		return reportSnapshot{}, errors.New("report must be a single JSON document")
	}
	if version != schemaVersion {
		return reportSnapshot{}, errors.New("unsupported report schema version")
	}
	if err := r.validate(diagnostics); err != nil {
		return reportSnapshot{}, err
	}
	return r, nil
}

func readValue[T any](reader reportReader) (T, error) {
	var value T
	var data json.RawMessage
	reader.source.N = maxReportValueBytes + 1
	if err := reader.json.Decode(&data); err != nil || len(data) > maxReportValueBytes || !utf8.Valid(data) {
		return value, errors.New("invalid or oversized JSON value in report")
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	tokens.UseNumber()
	if err := rejectDuplicateMembers(tokens); err != nil {
		return value, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, errors.New("JSON does not match the report schema")
	}
	return value, nil
}

func readIDs[T any](reader reportReader, validate func(T) (string, error), label string) (map[string]struct{}, error) {
	start, err := reader.token()
	if err != nil || start != json.Delim('[') {
		return nil, fmt.Errorf("invalid JSON array for report %s records", label)
	}
	ids := map[string]struct{}{}
	for reader.json.More() {
		index := len(ids) + 1
		if index > maxReportRecords {
			return nil, fmt.Errorf("too many %s records in report", label)
		}
		record, err := readValue[T](reader)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", label, index, err)
		}
		id, err := validate(record)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", label, index, err)
		}
		if _, exists := ids[id]; exists {
			return nil, fmt.Errorf("%s %d: duplicate %s ID", label, index, label)
		}
		ids[id] = struct{}{}
	}
	if end, err := reader.token(); err != nil || end != json.Delim(']') {
		return nil, fmt.Errorf("invalid JSON array for report %s records", label)
	}
	return ids, nil
}

// The standard decoder otherwise accepts repeated members, allowing one
// coverage outcome or run state to overwrite another. The input is valid JSON.
func rejectDuplicateMembers(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]struct{}{}
		for decoder.More() {
			member, err := decoder.Token()
			if err != nil {
				return err
			}
			name := foldJSONName(member.(string))
			if _, exists := seen[name]; exists {
				return errors.New("duplicate JSON object member in report")
			}
			seen[name] = struct{}{}
			if err := rejectDuplicateMembers(decoder); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for decoder.More() {
			if err := rejectDuplicateMembers(decoder); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = decoder.Token()
	return err
}

// Match the Unicode simple folding used by encoding/json for field names.
func foldJSONName(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, name)
}

func validateFinding(finding Finding) (string, error) {
	key := knowledge.FindingKey{
		Module: finding.Module, CheckKey: finding.Evidence.CheckKey,
		Operation: finding.Endpoint.Operation, Resource: finding.Endpoint.Resource,
	}
	if err := results.ValidateKey(key); err != nil {
		return "", err
	}
	if finding.ID != key.ID() {
		return "", errors.New("finding ID does not match its key")
	}
	if finding.Evidence.Outcome != results.Violation {
		return "", errors.New("finding evidence does not record a violation")
	}
	return finding.ID, nil
}

func validateDiagnostic(diagnostic results.CheckResult) (string, error) {
	key := diagnostic.Key()
	if err := results.ValidateKey(key); err != nil {
		return "", err
	}
	if diagnostic.Outcome != results.Error {
		return "", errors.New("diagnostic does not record an error")
	}
	return key.ID(), nil
}

func (r reportSnapshot) validate(diagnostics map[string]struct{}) error {
	if !results.ValidProjectID(r.projectID) {
		return errors.New("invalid report project ID")
	}
	if r.state != results.Complete && r.state != results.Incomplete {
		return errors.New("invalid report state")
	}
	if r.findings == nil || r.coverage == nil || diagnostics == nil {
		return errors.New("report requires findings, coverage, and diagnostics")
	}
	if len(r.coverage) > maxReportRecords {
		return errors.New("too many coverage records in report")
	}
	for id := range r.findings {
		if r.coverage[id] != results.Violation {
			return errors.New("report coverage does not record a violation for a finding")
		}
	}
	for id := range diagnostics {
		if r.coverage[id] != results.Error {
			return errors.New("report coverage does not record an error for a diagnostic")
		}
	}

	for id, outcome := range r.coverage {
		if !findingID.MatchString(id) {
			return errors.New("invalid ID in report coverage")
		}
		switch outcome {
		case results.Pass, results.Skipped:
		case results.Violation:
			if _, exists := r.findings[id]; !exists {
				return errors.New("report coverage records a violation without a finding")
			}
		case results.Error:
			if _, exists := diagnostics[id]; !exists {
				return errors.New("report coverage records an error without a diagnostic")
			}
		default:
			return errors.New("invalid outcome in report coverage")
		}
	}
	return nil
}
