package diff

import (
	"fmt"
	"io"

	"github.com/seibel777/tien.app/pkg/model"
)

func WriteTextDiff(writer io.Writer, result Result) error {
	if _, err := fmt.Fprintln(writer, "Tien Diff"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "New findings: %d\n", len(result.New)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "Fixed findings: %d\n", len(result.Fixed)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "Changed findings: %d\n", len(result.Changed)); err != nil {
		return err
	}

	if len(result.New) > 0 {
		if err := writeFindingSection(writer, "New", result.New); err != nil {
			return err
		}
	}
	if len(result.Fixed) > 0 {
		if err := writeFindingSection(writer, "Fixed", result.Fixed); err != nil {
			return err
		}
	}
	if len(result.Changed) > 0 {
		if err := writeChangedSection(writer, "Changed", result.Changed); err != nil {
			return err
		}
	}
	return nil
}

func writeFindingSection(writer io.Writer, title string, findings []model.Finding) error {
	if _, err := fmt.Fprintf(writer, "\n%s:\n", title); err != nil {
		return err
	}
	for _, finding := range findings {
		if _, err := fmt.Fprintf(writer, "- [%s] %s (%s)\n", finding.Severity, finding.Title, finding.Target); err != nil {
			return err
		}
	}
	return nil
}

func writeChangedSection(writer io.Writer, title string, changes []ChangedFinding) error {
	if _, err := fmt.Fprintf(writer, "\n%s:\n", title); err != nil {
		return err
	}
	for _, change := range changes {
		oldSeverity := change.Old.Severity
		newSeverity := change.New.Severity
		oldConfidence := change.Old.Confidence
		newConfidence := change.New.Confidence
		if oldSeverity == "" {
			oldSeverity = model.SeverityInfo
		}
		if newSeverity == "" {
			newSeverity = model.SeverityInfo
		}
		if oldConfidence == "" {
			oldConfidence = model.ConfidenceLow
		}
		if newConfidence == "" {
			newConfidence = model.ConfidenceLow
		}
		if _, err := fmt.Fprintf(writer, "- %s (%s): severity %s -> %s, confidence %s -> %s\n", change.New.Title, change.New.Target, oldSeverity, newSeverity, oldConfidence, newConfidence); err != nil {
			return err
		}
	}
	return nil
}
