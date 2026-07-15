package plugins

import (
	"bytes"
	"testing"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/store"
	"github.com/seibel777/tien.app/pkg/model"
)

func TestCountEnabled(t *testing.T) {
	cfg := app.Config{Plugins: []app.PluginConfig{
		{Name: "a", Kind: "repo", Enabled: true},
		{Name: "b", Kind: "url", Enabled: false},
		{Name: "c", Kind: "repo", Enabled: true},
	}}
	if got := CountEnabled(cfg, "repo"); got != 2 {
		t.Fatalf("CountEnabled repo got=%d", got)
	}
	if got := HasEnabled(cfg, "url"); got {
		t.Fatalf("HasEnabled url expected false")
	}
}

func TestParsePluginOutputJSONL(t *testing.T) {
	findings := []model.Finding{{ID: "id", Title: "title", Target: "t", Severity: model.SeverityLow}}
	var buf bytes.Buffer
	if err := store.WriteFindings(&buf, store.FormatJSONL, findings); err != nil {
		t.Fatalf("WriteFindings jsonl: %v", err)
	}
	plugin := app.PluginConfig{Format: "jsonl"}
	parsed, err := parsePluginOutput(buf.Bytes(), plugin)
	if err != nil {
		t.Fatalf("parsePluginOutput jsonl: %v", err)
	}
	if len(parsed) != 1 || parsed[0].ID != "id" {
		t.Fatalf("parsed jsonl mismatch: %+v", parsed)
	}
}

func TestParsePluginOutputGob(t *testing.T) {
	findings := []model.Finding{{ID: "id", Title: "title", Target: "t", Severity: model.SeverityLow}}
	var buf bytes.Buffer
	if err := store.WriteFindings(&buf, store.FormatGob, findings); err != nil {
		t.Fatalf("WriteFindings gob: %v", err)
	}
	plugin := app.PluginConfig{Format: "gob"}
	parsed, err := parsePluginOutput(buf.Bytes(), plugin)
	if err != nil {
		t.Fatalf("parsePluginOutput gob: %v", err)
	}
	if len(parsed) != 1 || parsed[0].ID != "id" {
		t.Fatalf("parsed gob mismatch: %+v", parsed)
	}
}

func TestNormalizeFindings(t *testing.T) {
	scanTime := time.Unix(10, 0).UTC()
	findings := []model.Finding{{ID: "id", Title: "title", Target: "t"}}
	normalized := normalizeFindings(findings, "example", model.SourceRepo, scanTime)
	if len(normalized) != 1 {
		t.Fatalf("normalizeFindings expected 1")
	}
	f := normalized[0]
	if f.Source != model.SourceRepo {
		t.Fatalf("normalizeFindings source got=%q", f.Source)
	}
	if f.Timestamp != scanTime {
		t.Fatalf("normalizeFindings timestamp mismatch")
	}
	tag := "plugin:example"
	found := false
	for _, tval := range f.Tags {
		if tval == tag {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("normalizeFindings missing tag")
	}
}
