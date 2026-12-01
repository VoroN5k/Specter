package report

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/VoroN5k/specter/internal/results"
)

// Markdown validates a JSON report and renders its findings and diagnostics.
func Markdown(input io.Reader, output io.Writer) error {
	// Stage rendered sections on disk so sorting large reports only retains
	// section offsets and IDs in memory. Publish after validating the report.
	spool, err := os.CreateTemp("", "specter-markdown-*")
	if err != nil {
		return fmt.Errorf("create Markdown staging file: %w", err)
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()

	staged := markdownSections{file: spool}
	snapshot, err := decodeReport(input, staged.addFinding, staged.addDiagnostic)
	if err != nil {
		return err
	}

	counts := make(map[results.Outcome]int)
	for _, outcome := range snapshot.coverage {
		counts[outcome]++
	}
	if _, err := fmt.Fprintf(output, "# Specter report\n\n- Project: %s\n- Run state: %s\n"+
		"\n## Coverage\n\n- Pass: %d\n- Violation: %d\n- Error: %d\n- Skipped: %d\n",
		markdownText(snapshot.projectID), snapshot.state, counts[results.Pass], counts[results.Violation],
		counts[results.Error], counts[results.Skipped]); err != nil {
		return err
	}
	if err := staged.write(output, "Findings", "No findings.", staged.findings); err != nil {
		return err
	}
	return staged.write(output, "Diagnostics", "No diagnostics.", staged.diagnostics)
}

type markdownSection struct {
	id     string
	offset int64
	size   int64
}

type markdownSections struct {
	file        *os.File
	offset      int64
	findings    []markdownSection
	diagnostics []markdownSection
}

func (s *markdownSections) addFinding(id string, f Finding) error {
	return s.add(&s.findings, id, "\n### %s\n\n"+
		"- Severity: %s\n- Status: %s\n- Module: %s\n- Endpoint: %s %s\n"+
		"- Check: %s\n- Test file: %s\n- Test name: %s\n- Impact: %s\n- Fix: %s\n",
		id, markdownText(string(f.Severity)), markdownText(f.Status), markdownText(f.Module),
		markdownText(f.Endpoint.Operation), markdownText(f.Endpoint.Resource), markdownText(f.Evidence.CheckKey),
		markdownText(f.Repro.File), markdownText(f.Repro.Name), markdownText(f.Impact), markdownText(f.Fix))
}

func (s *markdownSections) addDiagnostic(id string, d results.CheckResult) error {
	return s.add(&s.diagnostics, id, "\n### %s\n\n"+
		"- Module: %s\n- Endpoint: %s %s\n- Check: %s\n- Test file: %s\n- Test name: %s\n",
		id, markdownText(d.Module), markdownText(d.Operation), markdownText(d.Resource),
		markdownText(d.CheckKey), markdownText(d.Test.File), markdownText(d.Test.Name))
}

func (s *markdownSections) add(sections *[]markdownSection, id, format string, args ...any) error {
	n, err := fmt.Fprintf(s.file, format, args...)
	if err != nil {
		return fmt.Errorf("stage Markdown section: %w", err)
	}
	*sections = append(*sections, markdownSection{id: id, offset: s.offset, size: int64(n)})
	s.offset += int64(n)
	return nil
}

func (s *markdownSections) write(output io.Writer, title, empty string, sections []markdownSection) error {
	if _, err := fmt.Fprintf(output, "\n## %s\n", title); err != nil {
		return err
	}
	if len(sections) == 0 {
		_, err := fmt.Fprintf(output, "\n%s\n", empty)
		return err
	}
	slices.SortFunc(sections, func(a, b markdownSection) int { return strings.Compare(a.id, b.id) })
	for _, section := range sections {
		if _, err := io.Copy(output, io.NewSectionReader(s.file, section.offset, section.size)); err != nil {
			return err
		}
	}
	return nil
}

// Imported values only appear after fixed labels. Escape inline markup and
// GFM autolinks, and keep each value on the label's line.
var markdownEscapes = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", "\\", "&#92;",
	"`", "&#96;", "*", "&#42;", "_", "&#95;", "[", "&#91;", "]", "&#93;",
	"~", "&#126;", ":", "&#58;", "@", "&#64;", ".", "&#46;",
)

func markdownText(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, value)
	return markdownEscapes.Replace(strings.TrimSpace(value))
}
