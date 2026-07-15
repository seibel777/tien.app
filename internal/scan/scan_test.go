package scan

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseURLTarget(t *testing.T) {
	target, err := parseURLTarget("https://Example.com:443/path")
	if err != nil {
		t.Fatalf("parseURLTarget error: %v", err)
	}
	if target.Normalized != "https://example.com/path" {
		t.Fatalf("normalized got=%q", target.Normalized)
	}

	_, err = parseURLTarget("ftp://example.com")
	if err == nil {
		t.Fatalf("expected error for unsupported scheme")
	}
}

func TestNormalizeURL(t *testing.T) {
	parsed, err := url.Parse("https://Example.com")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	if got := normalizeURL(parsed); got != "https://example.com/" {
		t.Fatalf("normalizeURL got=%q", got)
	}
}

func TestFilterShardTargets(t *testing.T) {
	targets := []string{"https://example.com", "https://example.org"}
	filtered, err := FilterShardTargets(targets, 1, 2)
	if err != nil {
		t.Fatalf("FilterShardTargets error: %v", err)
	}
	for _, raw := range filtered {
		parsed, err := parseURLTarget(raw)
		if err != nil {
			t.Fatalf("parseURLTarget error: %v", err)
		}
		if shardForTarget(parsed.Normalized, 2) != 1 {
			t.Fatalf("target %q not in shard 1", raw)
		}
	}
}

func TestSecurityTxtParsing(t *testing.T) {
	content := "# comment\nContact: mailto:security@example.com\n"
	info := parseSecurityTxt(content)
	if !info.HasContact {
		t.Fatalf("expected contact")
	}
	info = parseSecurityTxt("Expires: 2025-01-01\n")
	if info.HasContact {
		t.Fatalf("expected missing contact")
	}
}

func TestPermissiveOrigin(t *testing.T) {
	permissive, reason := isPermissiveOrigin("*")
	if !permissive || reason == "" {
		t.Fatalf("expected wildcard permissive")
	}
	permissive, _ = isPermissiveOrigin("https://example.com")
	if permissive {
		t.Fatalf("expected non-permissive")
	}
}

func TestSnippetAround(t *testing.T) {
	body := "line1\nline2\nhttp://example.com\nline3"
	idx := strings.Index(body, "http://")
	snippet := snippetAround(body, idx, 30)
	if strings.Contains(snippet, "\n") {
		t.Fatalf("snippet should not contain newlines")
	}
	if len(snippet) > 30 {
		t.Fatalf("snippet length exceeded")
	}
}

func TestHeaderMissing(t *testing.T) {
	if !headerMissing(nil, "X-Test") {
		t.Fatalf("headerMissing expected true")
	}
	headers := http.Header{}
	headers.Set("X-Test", "value")
	if headerMissing(headers, "X-Test") {
		t.Fatalf("headerMissing expected false")
	}
}

func TestSummarizeScanErrors(t *testing.T) {
	err := summarizeScanErrors([]scanError{{Target: "a", Err: errTest}})
	if err == nil || !strings.Contains(err.Error(), "target a") {
		t.Fatalf("summarizeScanErrors single error")
	}

	var errs []scanError
	for i := 0; i < 6; i++ {
		errs = append(errs, scanError{Target: "t", Err: errTest})
	}
	err = summarizeScanErrors(errs)
	if err == nil || !strings.Contains(err.Error(), "targets failed") {
		t.Fatalf("summarizeScanErrors multi error")
	}
}

var errTest = &testError{}

type testError struct{}

func (e *testError) Error() string {
	return "boom"
}

func TestMakeFindingDefaults(t *testing.T) {
	finding := makeFinding("id", "category", "", "", "target", "title", "desc", "evidence", "remediation", time.Unix(1, 0).UTC())
	if finding.Severity == "" || finding.Confidence == "" {
		t.Fatalf("makeFinding should normalize severity/confidence")
	}
}
