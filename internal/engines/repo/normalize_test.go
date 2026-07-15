package repo

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

var fixedScanTime = time.Date(2024, 2, 1, 12, 0, 0, 0, time.UTC)

func TestGitleaksGolden(t *testing.T) {
	data := readTestdata(t, "gitleaks.json")
	leaks, err := parseGitleaksOutput(data)
	if err != nil {
		t.Fatalf("parse gitleaks: %v", err)
	}
	findings := make([]model.Finding, 0, len(leaks))
	for _, leak := range leaks {
		findings = append(findings, mapGitleaksFinding(leak, fixedScanTime, true))
	}
	model.SortFindings(findings)
	normalizeForGolden(findings)
	assertGolden(t, "gitleaks.golden.json", findings)
}

func TestOSVGolden(t *testing.T) {
	data := readTestdata(t, "osv.json")
	results, err := parseOSVOutput(data)
	if err != nil {
		t.Fatalf("parse osv: %v", err)
	}
	var findings []model.Finding
	for _, result := range results {
		findings = append(findings, mapOSVResult(result, fixedScanTime)...)
	}
	model.SortFindings(findings)
	normalizeForGolden(findings)
	assertGolden(t, "osv.golden.json", findings)
}

func TestOSVCurrentNestedPackageShape(t *testing.T) {
	data := []byte(`{"results":[{"source":{"path":"package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"lodash","version":"4.17.19","ecosystem":"npm","purl":"pkg:npm/lodash@4.17.19"},"vulnerabilities":[{"id":"OSV-TEST","summary":"test vulnerability"}]}]}]}`)
	results, err := parseOSVOutput(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	findings := mapOSVResult(results[0], fixedScanTime)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].Target != "lodash@4.17.19" || findings[0].Metadata["purl"] != "pkg:npm/lodash@4.17.19" {
		t.Fatalf("current OSV package shape was not normalized: %+v", findings[0])
	}
}

func TestSemgrepGolden(t *testing.T) {
	data := readTestdata(t, "semgrep.json")
	results, err := parseSemgrepOutput(data)
	if err != nil {
		t.Fatalf("parse semgrep: %v", err)
	}
	findings := make([]model.Finding, 0, len(results))
	for _, result := range results {
		findings = append(findings, mapSemgrepFinding(result, fixedScanTime))
	}
	model.SortFindings(findings)
	normalizeForGolden(findings)
	assertGolden(t, "semgrep.golden.json", findings)
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("testdata", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

func assertGolden(t *testing.T, name string, findings []model.Finding) {
	t.Helper()
	path := filepath.Join("testdata", name)
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(findings); err != nil {
		t.Fatalf("marshal findings: %v", err)
	}
	got := bytes.TrimSpace(buf.Bytes())
	if !bytes.Equal(bytes.TrimSpace(want), got) {
		t.Fatalf("golden mismatch for %s\nwant:\n%s\n\ngot:\n%s", name, string(want), string(got))
	}
}

func normalizeForGolden(findings []model.Finding) {
	for i := range findings {
		findings[i].Fingerprint = ""
		findings[i].RunID = ""
	}
}
