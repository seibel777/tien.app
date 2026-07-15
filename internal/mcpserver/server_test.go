package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/scan"
	"github.com/seibel777/tien.app/internal/store"
	"github.com/seibel777/tien.app/pkg/model"
)

func TestMCPCapabilitiesAdvertiseDNSOnlyAuthorization(t *testing.T) {
	server, err := newServer(Options{Root: t.TempDir()}, fakeDependencies(nil))
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "tien_capabilities"})
	if err != nil {
		t.Fatal(err)
	}
	var output CapabilitiesOutput
	decodeStructured(t, result.StructuredContent, &output)
	if !strings.Contains(output.URLAuthorization, "DNS TXT") || strings.Contains(strings.ToLower(output.URLAuthorization), "http") {
		t.Fatalf("MCP must advertise DNS-only authorization, got %q", output.URLAuthorization)
	}
}

func TestMCPRepoScanUsesRootFiltersAndRedacts(t *testing.T) {
	root := t.TempDir()
	repoPath := filepath.Join(root, "app")
	if err := os.Mkdir(repoPath, 0o755); err != nil {
		t.Fatal(err)
	}

	var scannedPath string
	deps := dependencies{
		loadConfig: func(string) (app.Config, error) { return app.DefaultConfig(), nil },
		scanRepo: func(_ context.Context, path string, _ app.Config) ([]model.Finding, error) {
			scannedPath = path
			return []model.Finding{
				finding("repo.secrets.high", model.SeverityHigh, "secret evidence", "high-fingerprint"),
				finding("repo.sast.med", model.SeverityMed, "code evidence", "med-fingerprint"),
				finding("repo.sast.low", model.SeverityLow, "low evidence", "low-fingerprint"),
			}, nil
		},
		scanURLs: func(context.Context, []string, app.Config) ([]model.Finding, error) {
			t.Fatal("URL scan should not run")
			return nil, nil
		},
	}
	server, err := newServer(Options{Root: root}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)

	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "tien_scan_repo",
		Arguments: map[string]any{
			"path":         "app",
			"min_severity": "med",
			"max_findings": 1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("tool returned an error: %s", resultText(result))
	}
	var output ScanOutput
	decodeStructured(t, result.StructuredContent, &output)

	canonicalRepo, err := filepath.EvalSymlinks(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	if scannedPath != canonicalRepo {
		t.Fatalf("scanned path = %q, want %q", scannedPath, canonicalRepo)
	}
	if output.Summary.TotalDetected != 3 || output.Summary.TotalMatching != 2 || output.Summary.Returned != 1 || !output.Summary.Truncated {
		t.Fatalf("unexpected summary: %+v", output.Summary)
	}
	if len(output.Findings) != 1 || output.Findings[0].ID != "repo.secrets.high" {
		t.Fatalf("unexpected findings: %+v", output.Findings)
	}
	if output.Findings[0].Evidence != "" || output.EvidenceIncluded {
		t.Fatalf("evidence should be excluded by default: %+v", output.Findings[0])
	}
	if output.Findings[0].Remediation == "" {
		t.Fatal("agent output should retain remediation")
	}
}

func TestMCPRepoScanCanIncludeEvidenceExplicitly(t *testing.T) {
	root := t.TempDir()
	deps := fakeDependencies([]model.Finding{
		finding("repo.sast.test", model.SeverityMed, "bounded evidence", "fingerprint"),
	})
	server, err := newServer(Options{Root: root}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tien_scan_repo",
		Arguments: map[string]any{"include_evidence": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var output ScanOutput
	decodeStructured(t, result.StructuredContent, &output)
	if !output.EvidenceIncluded || len(output.Findings) != 1 || output.Findings[0].Evidence != "bounded evidence" {
		t.Fatalf("explicit evidence was not returned: %+v", output)
	}
}

func TestMCPRootRejectsPathAndSymlinkEscapes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if _, err := resolveWithinRoot(root, outside); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("absolute path escape error = %v", err)
	}

	link := filepath.Join(root, "outside-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveWithinRoot(root, link); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("symlink escape error = %v", err)
	}
}

func TestMCPMissingExplicitOperatorConfigFailsClosed(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing-operator-config.yaml")
	if _, err := New(Options{Root: root, DefaultConfigPath: missing}); err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("expected MCP startup to reject a missing explicit operator config, got %v", err)
	}
}

func TestMCPURLToolIsAvailableBehindAuthorization(t *testing.T) {
	server, err := newServer(Options{Root: t.TempDir()}, fakeDependencies(nil))
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	listed, err := client.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range listed.Tools {
		if tool.Name == "tien_scan_url" {
			found = true
		}
	}
	if !found {
		t.Fatal("URL tool should be available because execution is protected by authorization")
	}
}

func TestMCPURLSummaryOmitsQuerySecrets(t *testing.T) {
	deps := fakeDependencies(nil)
	deps.loadConfig = func(string) (app.Config, error) {
		cfg := app.DefaultConfig()
		cfg.Safety.AllowLocalhostWithoutProof = true
		return cfg, nil
	}
	server, err := newServer(Options{Root: t.TempDir()}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tien_scan_url",
		Arguments: map[string]any{"targets": []string{"http://localhost/path?token=super-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("URL scan failed: %s", resultText(result))
	}
	var output ScanOutput
	decodeStructured(t, result.StructuredContent, &output)
	if strings.Contains(output.Target, "super-secret") || strings.Contains(output.Target, "?") {
		t.Fatalf("URL summary leaked query data: %q", output.Target)
	}
}

func TestMCPMarksPluginBackedScansAsPotentiallyDestructive(t *testing.T) {
	deps := fakeDependencies(nil)
	deps.loadConfig = func(string) (app.Config, error) {
		cfg := app.DefaultConfig()
		cfg.Plugins = []app.PluginConfig{
			{Name: "repo-plugin", Kind: "repo", Command: "/bin/true", Enabled: true},
			{Name: "url-plugin", Kind: "url", Command: "/bin/true", Enabled: true},
		}
		return cfg, nil
	}
	server, err := newServer(Options{Root: t.TempDir()}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	listed, err := client.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tien_scan_repo", "tien_scan_url"} {
		found := false
		for _, tool := range listed.Tools {
			if tool.Name != name {
				continue
			}
			found = true
			if tool.Annotations == nil || tool.Annotations.DestructiveHint == nil || !*tool.Annotations.DestructiveHint {
				t.Fatalf("%s must be marked potentially destructive when an external plugin is enabled: %+v", name, tool.Annotations)
			}
		}
		if !found {
			t.Fatalf("tool %s not listed", name)
		}
	}
}

func TestMCPURLToolKeepsOwnershipProof(t *testing.T) {
	root := t.TempDir()
	urlScanCalled := false
	deps := fakeDependencies(nil)
	deps.scanURLs = func(context.Context, []string, app.Config) ([]model.Finding, error) {
		urlScanCalled = true
		return nil, nil
	}
	server, err := newServer(Options{Root: root}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tien_scan_url",
		Arguments: map[string]any{"targets": []string{"https://example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(resultText(result), "authorization") {
		t.Fatalf("expected authorization tool error, got error=%v text=%q", result.IsError, resultText(result))
	}
	if urlScanCalled {
		t.Fatal("URL scanner ran before authorization passed")
	}
}

func TestMCPURLAuthorizationFailureIsFatalNotAWarning(t *testing.T) {
	deps := fakeDependencies(nil)
	deps.loadConfig = func(string) (app.Config, error) {
		cfg := app.DefaultConfig()
		cfg.Safety.Proof.Hosts = map[string]string{"example.com": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}
		return cfg, nil
	}
	deps.scanURLs = func(context.Context, []string, app.Config) ([]model.Finding, error) {
		return nil, fmt.Errorf("%w: TXT record missing", scan.ErrURLAuthorization)
	}
	server, err := newServer(Options{Root: t.TempDir()}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tien_scan_url",
		Arguments: map[string]any{"targets": []string{"https://example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(resultText(result), "authorization") {
		t.Fatalf("authorization denial must be a fatal tool error, got error=%v text=%q", result.IsError, resultText(result))
	}
}

func TestMCPDiffReturnsStructuredDeltaWithoutEvidence(t *testing.T) {
	root := t.TempDir()
	baselinePath := filepath.Join(root, "before.jsonl")
	currentPath := filepath.Join(root, "after.jsonl")
	sharedBefore := finding("repo.sast.changed", model.SeverityLow, "before evidence", "shared")
	sharedAfter := finding("repo.sast.changed", model.SeverityHigh, "after evidence", "shared")
	writeFindingFile(t, baselinePath, []model.Finding{
		finding("repo.secrets.fixed", model.SeverityHigh, "fixed evidence", "fixed"),
		sharedBefore,
	})
	writeFindingFile(t, currentPath, []model.Finding{
		finding("repo.deps.new", model.SeverityHigh, "new evidence", "new"),
		sharedAfter,
	})

	server, err := newServer(Options{Root: root}, fakeDependencies(nil))
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "tien_diff_scans",
		Arguments: map[string]any{
			"baseline_path": "before.jsonl",
			"current_path":  "after.jsonl",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("diff tool failed: %s", resultText(result))
	}
	var output DiffScansOutput
	decodeStructured(t, result.StructuredContent, &output)
	if output.Counts["new"] != 1 || output.Counts["fixed"] != 1 || output.Counts["changed"] != 1 {
		t.Fatalf("unexpected diff counts: %+v", output.Counts)
	}
	if output.New[0].Evidence != "" || output.Fixed[0].Evidence != "" || output.Changed[0].After.Evidence != "" {
		t.Fatal("diff evidence should be excluded by default")
	}
}

func TestMCPDoesNotCapFindingsOrURLTargets(t *testing.T) {
	root := t.TempDir()
	findings := make([]model.Finding, 1101)
	for index := range findings {
		findings[index] = finding(fmt.Sprintf("repo.sast.%04d", index), model.SeverityLow, "evidence", fmt.Sprintf("fingerprint-%04d", index))
	}
	deps := fakeDependencies(findings)
	deps.loadConfig = func(string) (app.Config, error) {
		cfg := app.DefaultConfig()
		cfg.Safety.AllowLocalhostWithoutProof = true
		return cfg, nil
	}
	var scannedTargets int
	deps.scanURLs = func(_ context.Context, targets []string, _ app.Config) ([]model.Finding, error) {
		scannedTargets = len(targets)
		return nil, nil
	}
	server, err := newServer(Options{Root: root}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)

	repoResult, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "tien_scan_repo", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	var repoOutput ScanOutput
	decodeStructured(t, repoResult.StructuredContent, &repoOutput)
	if len(repoOutput.Findings) != len(findings) || repoOutput.Summary.Truncated {
		t.Fatalf("findings were capped: returned=%d summary=%+v", len(repoOutput.Findings), repoOutput.Summary)
	}

	targets := make([]string, 1101)
	for index := range targets {
		targets[index] = fmt.Sprintf("http://localhost/path/%d", index)
	}
	urlResult, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tien_scan_url",
		Arguments: map[string]any{"targets": targets},
	})
	if err != nil {
		t.Fatal(err)
	}
	if urlResult.IsError {
		t.Fatalf("URL tool rejected a large authorized batch: %s", resultText(urlResult))
	}
	if scannedTargets != len(targets) {
		t.Fatalf("scanned targets = %d, want %d", scannedTargets, len(targets))
	}
}

func TestMCPScanConfigsCannotBeSelectedByAgent(t *testing.T) {
	root := t.TempDir()
	hostilePath := filepath.Join(root, "disable-proof.yaml")
	if err := os.WriteFile(hostilePath, []byte("safety:\n  require_ownership_proof: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var loadedPaths []string
	deps := fakeDependencies(nil)
	deps.loadConfig = func(path string) (app.Config, error) {
		loadedPaths = append(loadedPaths, path)
		return app.DefaultConfig(), nil
	}
	server, err := newServer(Options{Root: root, DefaultConfigPath: "/operator/tien.yaml"}, deps)
	if err != nil {
		t.Fatal(err)
	}
	client := connectTestClient(t, server)
	repoResult, repoErr := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "tien_scan_repo",
		Arguments: map[string]any{
			"path":        ".",
			"config_path": "disable-proof.yaml",
		},
	})
	if repoErr == nil || !strings.Contains(repoErr.Error(), "unexpected additional properties") {
		t.Fatalf("expected repo config_path to be rejected by the tool schema, got result=%v err=%v", repoResult, repoErr)
	}

	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "tien_scan_url",
		Arguments: map[string]any{
			"targets":     []string{"https://example.com"},
			"config_path": "disable-proof.yaml",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "unexpected additional properties") {
		t.Fatalf("expected config_path to be rejected by the tool schema, got %v", err)
	}
	if len(loadedPaths) != 1 || loadedPaths[0] != "/operator/tien.yaml" {
		t.Fatalf("operator config was not loaded exactly once: %v", loadedPaths)
	}
	result, err = client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "tien_scan_url",
		Arguments: map[string]any{"targets": []string{"https://example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || len(loadedPaths) != 1 {
		t.Fatalf("operator config was not enforced immutably: error=%v loaded=%v text=%q", result.IsError, loadedPaths, resultText(result))
	}
}

func connectTestClient(t *testing.T, server *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "tien-test", Version: "test"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		serverSession.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clientSession.Close()
		serverSession.Close()
	})
	return clientSession
}

func fakeDependencies(findings []model.Finding) dependencies {
	return dependencies{
		loadConfig: func(string) (app.Config, error) { return app.DefaultConfig(), nil },
		scanRepo: func(context.Context, string, app.Config) ([]model.Finding, error) {
			return append([]model.Finding(nil), findings...), nil
		},
		scanURLs: func(context.Context, []string, app.Config) ([]model.Finding, error) {
			return nil, nil
		},
	}
}

func finding(id string, severity model.Severity, evidence, fingerprint string) model.Finding {
	return model.Finding{
		ID:          id,
		Source:      model.SourceRepo,
		Category:    model.CategorySAST,
		Target:      "src/app.ts:10",
		Severity:    severity,
		Confidence:  model.ConfidenceHigh,
		Title:       id,
		Description: "description",
		Evidence:    evidence,
		Remediation: "apply the focused fix",
		Tags:        []string{"engine:test"},
		Fingerprint: fingerprint,
		Timestamp:   time.Date(2026, 7, 15, 0, 0, 0, 0, time.UTC),
	}
}

func decodeStructured(t *testing.T, value any, output any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, output); err != nil {
		t.Fatal(err)
	}
}

func resultText(result *mcp.CallToolResult) string {
	var parts []string
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			parts = append(parts, text.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func writeFindingFile(t *testing.T, path string, findings []model.Finding) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFindings(file, store.FormatJSONL, findings); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
