package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Repo.EngineMode != "hybrid" {
		t.Fatalf("default engine mode got=%q", cfg.Repo.EngineMode)
	}
	if cfg.URL.Concurrency <= 0 {
		t.Fatalf("default URL concurrency not set")
	}
	if cfg.URL.MaxRedirects <= 0 {
		t.Fatalf("default URL redirect budget not set")
	}
	if cfg.Repo.Engines.Semgrep.MaxTargetBytes != 0 {
		t.Fatalf("Tien must not impose a default Semgrep target-size cap")
	}
	if cfg.Safety.Proof.Method != "dns" || cfg.Safety.Proof.Scope != "url-scan" {
		t.Fatalf("default authorization policy not set: %+v", cfg.Safety.Proof)
	}
	if !cfg.Cache.Repo.Enabled {
		t.Fatalf("default cache repo enabled not set")
	}
	if cfg.Policy.MinSeverity != "high" {
		t.Fatalf("default policy min severity got=%q", cfg.Policy.MinSeverity)
	}
	if cfg.Metrics.Listen == "" {
		t.Fatalf("default metrics listen empty")
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `repo:
  engine_mode: local
url:
  concurrency: 5
safety:
  proof:
    method: dns
    hosts:
      example.com: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY
output:
  default_format: jsonl
cache:
  dir: "` + dir + `"
policy:
  enabled: true
  min_severity: low
metrics:
  enabled: true
plugins:
  - name: example
    kind: repo
    command: echo
    enabled: true
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig error: %v", err)
	}
	if cfg.Repo.EngineMode != "local" {
		t.Fatalf("engine mode override got=%q", cfg.Repo.EngineMode)
	}
	if cfg.URL.Concurrency != 5 {
		t.Fatalf("url concurrency override got=%d", cfg.URL.Concurrency)
	}
	if cfg.Safety.Proof.Method != "dns" || cfg.Safety.Proof.Hosts["example.com"] == "" {
		t.Fatalf("authorization override not applied: %+v", cfg.Safety.Proof)
	}
	if cfg.Output.DefaultFormat != "jsonl" {
		t.Fatalf("output default format got=%q", cfg.Output.DefaultFormat)
	}
	if cfg.Cache.Dir != dir {
		t.Fatalf("cache dir override got=%q", cfg.Cache.Dir)
	}
	if !cfg.Policy.Enabled || cfg.Policy.MinSeverity != "low" {
		t.Fatalf("policy override got=%v/%q", cfg.Policy.Enabled, cfg.Policy.MinSeverity)
	}
	if !cfg.Metrics.Enabled {
		t.Fatalf("metrics enabled override not applied")
	}
	if cfg.URL.MaxBodyKB == 0 {
		t.Fatalf("default URL max body KB should remain")
	}
}

func TestLoadConfigRejectsUnknownOrLegacySecurityFields(t *testing.T) {
	for _, content := range []string{
		"safety:\n  proof:\n    max_validity_minute: 5\n",
		"safety:\n  require_ownership_proof: false\n",
		"safety:\n  allow_resolved_private_ips: true\n",
		"safety:\n  proof:\n    token: legacy\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("expected strict config parsing to reject %q", content)
		}
	}
}

func TestLoadConfigFailsClosedForMissingExplicitPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-config.yaml")
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("expected an explicitly selected missing config to fail closed, got %v", err)
	}
}

func TestValidateConfigRejectsAmbiguousHostsAndNegativeBudgets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Safety.Proof.Hosts = map[string]string{
		"Example.com":  "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
		"example.com.": "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA",
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected normalized duplicate authorization hosts to fail")
	}
	cfg = DefaultConfig()
	cfg.Repo.Engines.Semgrep.TimeoutSeconds = -1
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected negative Semgrep budget to fail")
	}
}

func TestValidateConfigRejectsLegacyAuthorizationMethods(t *testing.T) {
	for _, method := range []string{"http", "dns+http"} {
		cfg := DefaultConfig()
		cfg.Safety.Proof.Method = method
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected legacy authorization method %q to fail", method)
		}
	}
}

func TestValidateConfigRequiresExactResolvedPrivateHosts(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Safety.AllowResolvedPrivateHosts = []string{"Internal.Example.com.", "internal.example.com"}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected duplicate normalized resolved-private hosts to fail")
	}

	cfg = DefaultConfig()
	cfg.Safety.AllowResolvedPrivateHosts = []string{"10.0.0.1"}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected an IP literal in resolved-private hosts to fail")
	}
}

func TestValidateURLTargets(t *testing.T) {
	if err := ValidateURLTargets(nil, SafetyConfig{}); err == nil {
		t.Fatalf("expected error for empty targets")
	}

	cfg := SafetyConfig{}
	if err := ValidateURLTargets([]string{"ftp://example.com"}, cfg); err == nil {
		t.Fatalf("expected error for unsupported scheme")
	}

	cfg = SafetyConfig{}
	if err := ValidateURLTargets([]string{"https://example.com"}, cfg); err == nil {
		t.Fatalf("expected error for missing proof config")
	}

	cfg = SafetyConfig{AllowLocalhostWithoutProof: true}
	if err := ValidateURLTargets([]string{"http://localhost"}, cfg); err != nil {
		t.Fatalf("localhost without proof should pass: %v", err)
	}

	cfg = SafetyConfig{Proof: ProofConfig{Method: "dns", Hosts: map[string]string{"example.com": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}, Scope: "url-scan"}}
	if err := ValidateURLTargets([]string{"https://example.com"}, cfg); err != nil {
		t.Fatalf("expected proof config to pass: %v", err)
	}

	cfg.Proof.Method = "weak"
	if err := ValidateURLTargets([]string{"https://example.com"}, cfg); err == nil {
		t.Fatal("expected unsupported authorization method to fail")
	}

	for _, method := range []string{"http", "dns+http"} {
		cfg.Proof.Method = method
		if err := ValidateURLTargets([]string{"https://example.com"}, cfg); err == nil {
			t.Fatalf("expected legacy authorization method %q to fail", method)
		}
	}
}

func TestValidateURLTargetsDoesNotEchoCredentials(t *testing.T) {
	err := ValidateURLTargets([]string{"https://user:super-secret@example.com/path"}, SafetyConfig{})
	if err == nil {
		t.Fatal("expected credentials in URL to be rejected")
	}
	if strings.Contains(err.Error(), "super-secret") || strings.Contains(err.Error(), "user:") {
		t.Fatalf("URL validation leaked credentials: %v", err)
	}
}

func TestHostHelpers(t *testing.T) {
	if !IsLocalhost("localhost") {
		t.Fatalf("IsLocalhost localhost expected true")
	}
	if !IsLocalhost("127.0.0.1") {
		t.Fatalf("IsLocalhost 127.0.0.1 expected true")
	}
	if IsLocalhost("example.com") {
		t.Fatalf("IsLocalhost example.com expected false")
	}

	if !IsPrivateIP("10.0.0.1") {
		t.Fatalf("IsPrivateIP 10.0.0.1 expected true")
	}
	if IsPrivateIP("8.8.8.8") {
		t.Fatalf("IsPrivateIP 8.8.8.8 expected false")
	}
}

func TestAuthorizationChallengeRequiresExactOperatorAllowlist(t *testing.T) {
	proof := ProofConfig{Hosts: map[string]string{"App.Example.com.": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
	challenge, err := AuthorizationChallengeForHost(proof, "app.example.com")
	if err != nil || challenge == "" {
		t.Fatalf("normalized exact host should match: challenge=%q err=%v", challenge, err)
	}
	if _, err := AuthorizationChallengeForHost(proof, "api.example.com"); err == nil {
		t.Fatal("sibling host must not inherit operator authorization")
	}
	proof.Hosts["app.example.com"] = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA"
	if _, err := AuthorizationChallengeForHost(proof, "app.example.com"); err == nil {
		t.Fatal("duplicate normalized allowlist hosts must fail closed")
	}
}

func TestResolvedPrivateHostAllowedRequiresExactOperatorAllowlist(t *testing.T) {
	cfg := SafetyConfig{AllowResolvedPrivateHosts: []string{"Internal.Example.com."}}
	if !ResolvedPrivateHostAllowed("internal.example.com", cfg) {
		t.Fatal("expected normalized exact host to be allowed")
	}
	if ResolvedPrivateHostAllowed("other.example.com", cfg) {
		t.Fatal("sibling host must not inherit private-resolution access")
	}
}
