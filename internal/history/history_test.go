package history

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestSummarizeFindings(t *testing.T) {
	findings := []model.Finding{
		{Severity: model.SeverityHigh},
		{Severity: ""},
		{Severity: model.SeverityHigh},
	}
	counts := SummarizeFindings(findings)
	if counts["high"] != 2 {
		t.Fatalf("high count got=%d", counts["high"])
	}
	if counts["info"] != 1 {
		t.Fatalf("info count got=%d", counts["info"])
	}
}

func TestAppendLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.jsonl")
	entry1 := RunEntry{ID: "1", Source: "url", StartedAt: time.Unix(1, 0).UTC(), Findings: 2}
	entry2 := RunEntry{ID: "2", Source: "repo", StartedAt: time.Unix(2, 0).UTC(), Findings: 0}

	if err := Append(path, entry1); err != nil {
		t.Fatalf("Append entry1: %v", err)
	}
	if err := Append(path, entry2); err != nil {
		t.Fatalf("Append entry2: %v", err)
	}

	entries, err := Load(path)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("Load entries=%d", len(entries))
	}
	if entries[0].ID != "1" || entries[1].ID != "2" {
		t.Fatalf("Load IDs mismatch: %+v", entries)
	}
}
