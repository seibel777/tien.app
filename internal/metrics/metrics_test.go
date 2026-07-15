package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestCollectorSnapshot(t *testing.T) {
	collector := NewCollector("url")
	collector.Start(2)
	collector.MarkTargetDone()
	collector.AddFindings([]model.Finding{{Severity: model.SeverityHigh}, {Severity: ""}})
	collector.IncErrors()
	collector.MarkComplete()

	snap := collector.Snapshot()
	if snap.Source != "url" {
		t.Fatalf("snapshot source got=%q", snap.Source)
	}
	if snap.TargetsTotal != 2 || snap.TargetsDone != 1 {
		t.Fatalf("targets total/done got=%d/%d", snap.TargetsTotal, snap.TargetsDone)
	}
	if snap.Findings != 2 || snap.Errors != 1 {
		t.Fatalf("findings/errors got=%d/%d", snap.Findings, snap.Errors)
	}
	if snap.Severity["high"] != 1 || snap.Severity["info"] != 1 {
		t.Fatalf("severity counts mismatch: %+v", snap.Severity)
	}
}

func TestServeHTTP(t *testing.T) {
	collector := NewCollector("repo")
	collector.Start(1)
	collector.AddFindings([]model.Finding{{Severity: model.SeverityLow}})

	req := httptest.NewRequest("GET", "/metrics", nil)
	rec := httptest.NewRecorder()
	collector.ServeHTTP(rec, req)

	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("content-type got=%q", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "tien_targets_total") {
		t.Fatalf("metrics missing targets_total")
	}
	if !strings.Contains(body, "tien_findings_total") {
		t.Fatalf("metrics missing findings_total")
	}
	if !strings.Contains(body, "source=\"repo\"") {
		t.Fatalf("metrics missing source label")
	}
}
