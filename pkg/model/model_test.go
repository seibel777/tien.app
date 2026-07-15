package model

import "testing"

func TestParseSeverity(t *testing.T) {
	if sev, ok := ParseSeverity("HIGH"); !ok || sev != SeverityHigh {
		t.Fatalf("ParseSeverity HIGH failed")
	}
	if _, ok := ParseSeverity("unknown"); ok {
		t.Fatalf("ParseSeverity expected failure")
	}
}

func TestNormalizeFinding(t *testing.T) {
	finding := Finding{ID: " id ", Title: " title ", Target: " t "}
	finding.Normalize()
	if finding.ID != "id" || finding.Title != "title" || finding.Target != "t" {
		t.Fatalf("Normalize trimming failed: %+v", finding)
	}
	if finding.Severity != SeverityInfo {
		t.Fatalf("Normalize default severity got=%q", finding.Severity)
	}
	if finding.Confidence != ConfidenceLow {
		t.Fatalf("Normalize default confidence got=%q", finding.Confidence)
	}
	if finding.Category != CategoryOther {
		t.Fatalf("Normalize default category got=%q", finding.Category)
	}
	if finding.Fingerprint == "" {
		t.Fatalf("Normalize should set fingerprint")
	}
}

func TestComputeFingerprintDeterministic(t *testing.T) {
	finding := Finding{ID: "id", Title: "title", Target: "t", Source: SourceRepo, Category: CategoryOther}
	fp1 := ComputeFingerprint(finding)
	fp2 := ComputeFingerprint(finding)
	if fp1 != fp2 {
		t.Fatalf("ComputeFingerprint not deterministic")
	}
}

func TestSortFindings(t *testing.T) {
	findings := []Finding{
		{ID: "b", Severity: SeverityLow, Source: SourceURL},
		{ID: "a", Severity: SeverityHigh, Source: SourceRepo},
	}
	SortFindings(findings)
	if findings[0].Source != SourceRepo {
		t.Fatalf("SortFindings expected repo first")
	}
	if findings[0].Severity != SeverityHigh {
		t.Fatalf("SortFindings expected high severity first")
	}
}
