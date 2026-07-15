package plot

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestBuildSeverityStats(t *testing.T) {
	findings := []model.Finding{
		{Severity: model.SeverityHigh},
		{Severity: ""},
	}
	stats := buildSeverityStats(findings)
	if len(stats) != len(model.SeverityOrderDesc()) {
		t.Fatalf("stats length got=%d", len(stats))
	}
	var highCount, infoCount int
	for _, stat := range stats {
		if stat.Severity == "high" {
			highCount = stat.Count
			if stat.Percent != 50 {
				t.Fatalf("high percent got=%d", stat.Percent)
			}
		}
		if stat.Severity == "info" {
			infoCount = stat.Count
		}
	}
	if highCount != 1 || infoCount != 1 {
		t.Fatalf("counts mismatch high=%d info=%d", highCount, infoCount)
	}
}

func TestBuildTimelinePolyline(t *testing.T) {
	stats := []TimelineStat{{Date: "2024-01-01", Count: 1}, {Date: "2024-01-02", Count: 2}}
	poly := buildTimelinePolyline(stats)
	if poly == "" {
		t.Fatalf("expected non-empty polyline")
	}
}

func TestWriteHTMLReport(t *testing.T) {
	var buf bytes.Buffer
	findings := []model.Finding{{ID: "id", Title: "title", Target: "t", Severity: model.SeverityLow, Timestamp: time.Unix(1, 0).UTC()}}
	if err := WriteHTMLReport(&buf, findings); err != nil {
		t.Fatalf("WriteHTMLReport error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "<title>Tien Report</title>") {
		t.Fatalf("report title missing")
	}
	if !strings.Contains(out, "total 1") {
		t.Fatalf("total count missing")
	}
}

func TestShorten(t *testing.T) {
	if got := shorten("abcdef", 3); got != "abc" {
		t.Fatalf("shorten got=%q", got)
	}
	if got := shorten("abc", 5); got != "abc" {
		t.Fatalf("shorten got=%q", got)
	}
}
