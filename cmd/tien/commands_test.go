package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/pkg/model"
)

func TestSplitCSV(t *testing.T) {
	got := splitCSV("a, b, ,c,")
	want := []string{"a", "b", "c"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitCSV mismatch: got=%v want=%v", got, want)
	}
}

func TestResolveTriState(t *testing.T) {
	cases := []struct {
		value    string
		fallback bool
		want     bool
		wantErr  bool
	}{
		{"", true, true, false},
		{"auto", false, false, false},
		{"true", false, true, false},
		{"yes", false, true, false},
		{"1", false, true, false},
		{"false", true, false, false},
		{"no", true, false, false},
		{"0", true, false, false},
		{"maybe", false, false, true},
	}
	for _, tc := range cases {
		got, err := resolveTriState(tc.value, tc.fallback)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("resolveTriState(%q) expected error", tc.value)
			}
			continue
		}
		if err != nil {
			t.Fatalf("resolveTriState(%q) unexpected error: %v", tc.value, err)
		}
		if got != tc.want {
			t.Fatalf("resolveTriState(%q) got=%v want=%v", tc.value, got, tc.want)
		}
	}
}

func TestResolvePolicy(t *testing.T) {
	cfg := app.PolicyConfig{Enabled: true, MinSeverity: "med"}
	active, sev, err := resolvePolicy("", cfg)
	if err != nil {
		t.Fatalf("resolvePolicy default error: %v", err)
	}
	if !active || sev != model.SeverityMed {
		t.Fatalf("resolvePolicy default got=%v,%v", active, sev)
	}

	active, sev, err = resolvePolicy("off", cfg)
	if err != nil {
		t.Fatalf("resolvePolicy off error: %v", err)
	}
	if active {
		t.Fatalf("resolvePolicy off expected inactive")
	}
	if sev != model.SeverityHigh {
		t.Fatalf("resolvePolicy off severity got=%v", sev)
	}

	active, sev, err = resolvePolicy("low", cfg)
	if err != nil {
		t.Fatalf("resolvePolicy low error: %v", err)
	}
	if !active || sev != model.SeverityLow {
		t.Fatalf("resolvePolicy low got=%v,%v", active, sev)
	}

	_, _, err = resolvePolicy("invalid", cfg)
	if err == nil {
		t.Fatalf("resolvePolicy invalid expected error")
	}
}

func TestParseShardSpec(t *testing.T) {
	idx, total, err := parseShardSpec("1/3")
	if err != nil {
		t.Fatalf("parseShardSpec error: %v", err)
	}
	if idx != 1 || total != 3 {
		t.Fatalf("parseShardSpec got=%d/%d", idx, total)
	}

	_, _, err = parseShardSpec("")
	if err != nil {
		t.Fatalf("parseShardSpec empty unexpected error: %v", err)
	}

	_, _, err = parseShardSpec("0/3")
	if err == nil {
		t.Fatalf("parseShardSpec expected error for 0/3")
	}
	_, _, err = parseShardSpec("a/b")
	if err == nil {
		t.Fatalf("parseShardSpec expected error for a/b")
	}
}

func TestCountPolicyViolations(t *testing.T) {
	findings := []model.Finding{
		{Severity: model.SeverityLow},
		{Severity: model.SeverityHigh},
		{Severity: ""},
	}
	count := countPolicyViolations(findings, model.SeverityMed)
	if count != 1 {
		t.Fatalf("countPolicyViolations got=%d want=1", count)
	}
}

func TestFormatSeveritySummaryCounts(t *testing.T) {
	counts := map[string]int64{
		"high": 2,
		"low":  1,
	}
	got := formatSeveritySummaryCounts(counts)
	want := "high=2 low=1"
	if got != want {
		t.Fatalf("formatSeveritySummaryCounts got=%q want=%q", got, want)
	}
}

func TestHistoryHelpers(t *testing.T) {
	if got := historyTargetLabel(""); got != "stdin" {
		t.Fatalf("historyTargetLabel got=%q", got)
	}
	if got := historyTargetLabel("targets.txt"); got != "targets.txt" {
		t.Fatalf("historyTargetLabel got=%q", got)
	}
	if got := historyError(nil); got != "" {
		t.Fatalf("historyError expected empty")
	}
}

func TestReadTargets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	content := "https://example.com\n# comment\n\nhttp://localhost\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write targets: %v", err)
	}
	got, err := readTargets(path)
	if err != nil {
		t.Fatalf("readTargets error: %v", err)
	}
	want := []string{"https://example.com", "http://localhost"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("readTargets got=%v want=%v", got, want)
	}

	emptyPath := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyPath, []byte("# only comments\n"), 0o644); err != nil {
		t.Fatalf("write empty targets: %v", err)
	}
	_, err = readTargets(emptyPath)
	if err == nil {
		t.Fatalf("readTargets expected error for empty list")
	}
}
