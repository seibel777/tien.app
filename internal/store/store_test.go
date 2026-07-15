package store

import (
	"bytes"
	"testing"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestFormatParsing(t *testing.T) {
	if _, err := ParseFormat("gob"); err != nil {
		t.Fatalf("ParseFormat gob error: %v", err)
	}
	if _, err := DetectFormat("file.jsonl"); err != nil {
		t.Fatalf("DetectFormat jsonl error: %v", err)
	}
	if _, err := DetectFormat("file.tien"); err != nil {
		t.Fatalf("DetectFormat tien error: %v", err)
	}
	if _, err := DetectFormat("file.unknown"); err == nil {
		t.Fatalf("DetectFormat expected error for unknown")
	}
}

func TestJSONLRoundtrip(t *testing.T) {
	findings := []model.Finding{{ID: "id", Title: "title", Target: "t", Severity: model.SeverityLow}}
	var buf bytes.Buffer
	if err := WriteFindings(&buf, FormatJSONL, findings); err != nil {
		t.Fatalf("WriteFindings jsonl: %v", err)
	}
	out, err := ReadFindings(bytes.NewReader(buf.Bytes()), FormatJSONL)
	if err != nil {
		t.Fatalf("ReadFindings jsonl: %v", err)
	}
	if len(out) != 1 || out[0].ID != "id" {
		t.Fatalf("ReadFindings jsonl mismatch: %+v", out)
	}
}

func TestGobRoundtrip(t *testing.T) {
	findings := []model.Finding{{ID: "id", Title: "title", Target: "t", Severity: model.SeverityHigh}}
	var buf bytes.Buffer
	if err := WriteFindings(&buf, FormatGob, findings); err != nil {
		t.Fatalf("WriteFindings gob: %v", err)
	}
	out, err := ReadFindings(bytes.NewReader(buf.Bytes()), FormatGob)
	if err != nil {
		t.Fatalf("ReadFindings gob: %v", err)
	}
	if len(out) != 1 || out[0].ID != "id" {
		t.Fatalf("ReadFindings gob mismatch: %+v", out)
	}
}

func TestMergeFindings(t *testing.T) {
	f1 := model.Finding{ID: "id", Title: "title", Target: "t", Source: model.SourceRepo}
	f2 := model.Finding{ID: "id", Title: "title", Target: "t", Source: model.SourceRepo}
	merged := MergeFindings([]model.Finding{f1}, []model.Finding{f2})
	if len(merged) != 1 {
		t.Fatalf("MergeFindings expected 1, got=%d", len(merged))
	}
}
