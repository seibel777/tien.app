package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestNormalizeOptions(t *testing.T) {
	opts := NormalizeOptions(ReportOptions{})
	if opts.MinSeverity != model.SeverityInfo {
		t.Fatalf("min severity default got=%q", opts.MinSeverity)
	}
	if opts.TopN != 5 {
		t.Fatalf("top default got=%d", opts.TopN)
	}
	if opts.GroupBy != "none" {
		t.Fatalf("group by default got=%q", opts.GroupBy)
	}
}

func TestFilterFindings(t *testing.T) {
	findings := []model.Finding{
		{ID: "a", Severity: model.SeverityLow, Tags: []string{"Foo"}},
		{ID: "b", Severity: model.SeverityInfo, Tags: []string{"bar"}},
	}
	filtered := FilterFindings(findings, ReportOptions{MinSeverity: model.SeverityLow})
	if len(filtered) != 1 || filtered[0].ID != "a" {
		t.Fatalf("FilterFindings min severity mismatch: %+v", filtered)
	}

	filtered = FilterFindings(findings, ReportOptions{OnlyTags: []string{"foo"}})
	if len(filtered) != 1 || filtered[0].ID != "a" {
		t.Fatalf("FilterFindings tag mismatch: %+v", filtered)
	}
}

func TestGroupFindingsSeverityOrder(t *testing.T) {
	findings := []model.Finding{
		{ID: "a", Severity: model.SeverityLow},
		{ID: "b", Severity: model.SeverityHigh},
	}
	groups := GroupFindings(findings, "severity")
	if len(groups) != 2 {
		t.Fatalf("GroupFindings groups=%d", len(groups))
	}
	if groups[0].Key != "high" {
		t.Fatalf("GroupFindings order got=%q", groups[0].Key)
	}
}

func TestWriteTextReport(t *testing.T) {
	findings := []model.Finding{
		{ID: "id", Title: "Title", Target: "target", Severity: model.SeverityHigh, Source: model.SourceRepo},
	}
	var buf bytes.Buffer
	if err := WriteTextReport(&buf, findings, ReportOptions{}); err != nil {
		t.Fatalf("WriteTextReport error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Tien Report") {
		t.Fatalf("text report missing title")
	}
	if !strings.Contains(out, "Findings:") {
		t.Fatalf("text report missing findings section")
	}
	if !strings.Contains(out, "[high] Title") {
		t.Fatalf("text report missing finding details")
	}
}

func TestWriteMarkdownReport(t *testing.T) {
	findings := []model.Finding{
		{ID: "id", Title: "Title", Target: "target", Severity: model.SeverityLow, Source: model.SourceURL, Evidence: "tick`test"},
	}
	var buf bytes.Buffer
	if err := WriteMarkdownReport(&buf, findings, ReportOptions{}); err != nil {
		t.Fatalf("WriteMarkdownReport error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "# Tien Report") {
		t.Fatalf("markdown report missing title")
	}
	if !strings.Contains(out, "## Findings") {
		t.Fatalf("markdown report missing findings section")
	}
	if !strings.Contains(out, "tick\\`test") {
		t.Fatalf("markdown report did not escape backticks")
	}
}

func TestSarifHelpers(t *testing.T) {
	if got := sarifLevel(model.SeverityHigh); got != "error" {
		t.Fatalf("sarifLevel high got=%q", got)
	}
	path, line := parseTargetLine("main.go:42")
	if path != "main.go" || line != 42 {
		t.Fatalf("parseTargetLine got=%q:%d", path, line)
	}
	path, line = parseTargetLine("not-a-line")
	if path != "not-a-line" || line != 0 {
		t.Fatalf("parseTargetLine fallback got=%q:%d", path, line)
	}
}
