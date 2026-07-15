package diff

import (
	"testing"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestCompare(t *testing.T) {
	oldFindings := []model.Finding{
		{ID: "old", Fingerprint: "fp-old", Severity: model.SeverityLow, Title: "Old", Source: model.SourceURL},
		{ID: "change", Fingerprint: "fp-change", Severity: model.SeverityLow, Title: "Change", Source: model.SourceURL},
	}
	newFindings := []model.Finding{
		{ID: "change", Fingerprint: "fp-change", Severity: model.SeverityHigh, Title: "Change", Source: model.SourceURL},
		{ID: "new", Fingerprint: "fp-new", Severity: model.SeverityLow, Title: "New", Source: model.SourceURL},
	}

	result := Compare(oldFindings, newFindings)
	if len(result.New) != 1 || result.New[0].ID != "new" {
		t.Fatalf("new findings mismatch: %+v", result.New)
	}
	if len(result.Fixed) != 1 || result.Fixed[0].ID != "old" {
		t.Fatalf("fixed findings mismatch: %+v", result.Fixed)
	}
	if len(result.Changed) != 1 || result.Changed[0].New.Severity != model.SeverityHigh {
		t.Fatalf("changed findings mismatch: %+v", result.Changed)
	}
}
