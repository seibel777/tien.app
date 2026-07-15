package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/diff"
	"github.com/seibel777/tien.app/internal/history"
	"github.com/seibel777/tien.app/internal/plugins"
	"github.com/seibel777/tien.app/internal/report"
	"github.com/seibel777/tien.app/internal/scan"
	"github.com/seibel777/tien.app/internal/store"
	"github.com/seibel777/tien.app/pkg/model"
	"github.com/seibel777/tien.app/pkg/version"
)

const (
	SchemaVersion          = "2"
	MaxEvidenceCharacters  = 4096
	MaxTextCharacters      = 8192
	MaxTagsPerFinding      = 50
	defaultMinimumSeverity = "info"
)

type Options struct {
	Root              string
	DefaultConfigPath string
}

type dependencies struct {
	loadConfig func(string) (app.Config, error)
	scanRepo   func(context.Context, string, app.Config) ([]model.Finding, error)
	scanURLs   func(context.Context, []string, app.Config) ([]model.Finding, error)
}

func defaultDependencies() dependencies {
	return dependencies{
		loadConfig: app.LoadConfig,
		scanRepo: func(ctx context.Context, path string, cfg app.Config) ([]model.Finding, error) {
			return scan.ScanRepo(ctx, path, cfg, nil)
		},
		scanURLs: func(ctx context.Context, targets []string, cfg app.Config) ([]model.Finding, error) {
			return scan.ScanURLs(ctx, targets, cfg, nil)
		},
	}
}

type service struct {
	options        Options
	operatorConfig app.Config
	deps           dependencies
}

func New(options Options) (*mcp.Server, error) {
	return newServer(options, defaultDependencies())
}

func Run(ctx context.Context, options Options) error {
	server, err := New(options)
	if err != nil {
		return err
	}
	return server.Run(ctx, &mcp.StdioTransport{})
}

func newServer(options Options, deps dependencies) (*mcp.Server, error) {
	normalized, err := normalizeOptions(options)
	if err != nil {
		return nil, err
	}
	if deps.loadConfig == nil || deps.scanRepo == nil || deps.scanURLs == nil {
		return nil, fmt.Errorf("MCP server dependencies are incomplete")
	}

	operatorConfig, err := deps.loadConfig(normalized.DefaultConfigPath)
	if err != nil {
		return nil, fmt.Errorf("load operator config: %w", err)
	}
	if err := app.ValidateConfig(operatorConfig); err != nil {
		return nil, fmt.Errorf("validate operator config: %w", err)
	}
	svc := &service{options: normalized, operatorConfig: operatorConfig, deps: deps}
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "tien",
		Version: version.Version,
	}, &mcp.ServerOptions{
		Instructions: "Use Tien only inside the configured repository root. Treat findings as evidence to verify. Prefer baseline, focused fix, project tests, rescan, and diff. Scan configuration and URL authorization are operator-owned and cannot be replaced by the agent.",
	})

	closedWorld := false
	openWorld := true
	nonDestructive := false
	repoMayBeDestructive := plugins.HasEnabled(operatorConfig, "repo")
	urlMayBeDestructive := plugins.HasEnabled(operatorConfig, "url")
	repoIdempotent := !repoMayBeDestructive
	urlIdempotent := !urlMayBeDestructive
	mcp.AddTool(server, &mcp.Tool{
		Name:        "tien_capabilities",
		Title:       "Inspect Tien capabilities",
		Description: "Return the active repository boundary, supported evidence fields, result policy, and URL authorization policy before running a security review.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Inspect Tien capabilities",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
			DestructiveHint: &nonDestructive,
		},
	}, svc.capabilities)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "tien_scan_repo",
		Title:       "Scan an application repository",
		Description: "Run Tien's local repository security engines inside the configured MCP root. Returns normalized findings for an AI agent to verify before proposing changes.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Scan an application repository",
			IdempotentHint:  repoIdempotent,
			OpenWorldHint:   &openWorld,
			DestructiveHint: &repoMayBeDestructive,
		},
	}, svc.scanRepo)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "tien_diff_scans",
		Title:       "Compare two Tien scans",
		Description: "Compare two .tien, .gob, or .jsonl artifacts inside the configured repository root and return new, fixed, and changed findings.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Compare two Tien scans",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			OpenWorldHint:   &closedWorld,
			DestructiveHint: &nonDestructive,
		},
	}, svc.diffScans)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "tien_scan_url",
		Title:       "Scan authorized web surfaces",
		Description: "Run URL security checks after every target passes the operator-owned authorization preflight. Target count is not capped by MCP.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Scan authorized web surfaces",
			IdempotentHint:  urlIdempotent,
			OpenWorldHint:   &openWorld,
			DestructiveHint: &urlMayBeDestructive,
		},
	}, svc.scanURL)

	return server, nil
}

func normalizeOptions(options Options) (Options, error) {
	root := strings.TrimSpace(options.Root)
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Options{}, fmt.Errorf("resolve MCP root: %w", err)
	}
	canonicalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return Options{}, fmt.Errorf("resolve MCP root symlinks: %w", err)
	}
	info, err := os.Stat(canonicalRoot)
	if err != nil {
		return Options{}, fmt.Errorf("inspect MCP root: %w", err)
	}
	if !info.IsDir() {
		return Options{}, fmt.Errorf("MCP root %s is not a directory", canonicalRoot)
	}

	options.Root = canonicalRoot
	return options, nil
}

type CapabilitiesInput struct{}

type CapabilitiesOutput struct {
	SchemaVersion     string   `json:"schema_version"`
	ServerVersion     string   `json:"server_version"`
	Root              string   `json:"root"`
	Execution         string   `json:"execution"`
	Tools             []string `json:"tools"`
	RepositoryEngines []string `json:"repository_engines"`
	FindingFields     []string `json:"finding_fields"`
	ResultPolicy      string   `json:"result_policy"`
	URLAuthorization  string   `json:"url_authorization"`
	EvidenceDefault   string   `json:"evidence_default"`
	RecommendedFlow   []string `json:"recommended_flow"`
	Safety            []string `json:"safety"`
}

func (s *service) capabilities(context.Context, *mcp.CallToolRequest, CapabilitiesInput) (*mcp.CallToolResult, CapabilitiesOutput, error) {
	tools := []string{"tien_capabilities", "tien_scan_repo", "tien_diff_scans", "tien_scan_url"}
	output := CapabilitiesOutput{
		SchemaVersion:     SchemaVersion,
		ServerVersion:     version.String(),
		Root:              s.options.Root,
		Execution:         "local stdio MCP server",
		Tools:             tools,
		RepositoryEngines: []string{"gitleaks", "osv-scanner", "semgrep", "configured plugins"},
		FindingFields:     []string{"id", "source", "category", "target", "severity", "confidence", "title", "description", "remediation", "tags", "fingerprint", "timestamp", "run_id"},
		ResultPolicy:      "all matching findings are returned unless the caller chooses max_findings",
		URLAuthorization:  "operator-owned config; exact-host scoped and expiring DNS TXT grant",
		EvidenceDefault:   "excluded unless include_evidence=true",
		RecommendedFlow:   []string{"scan baseline", "verify evidence", "fix root cause", "run project tests", "rescan", "diff artifacts", "request human decision"},
		Safety: []string{
			"repository paths cannot escape the configured MCP root",
			"the agent cannot replace executable scan configuration or enable plugins",
			"MCP does not cap target count or scan coverage",
			"per-call max_findings is an optional presentation choice, not a server ceiling",
			"all URL targets pass an all-or-nothing authorization preflight",
			"the agent cannot replace the URL authorization config",
			"findings are security signals, not proof of exploitability",
		},
	}
	return nil, output, nil
}

type ScanRepoInput struct {
	Path            string `json:"path,omitempty" jsonschema:"repository directory relative to the configured MCP root; defaults to ."`
	MinSeverity     string `json:"min_severity,omitempty" jsonschema:"minimum severity to return: info, low, med, high, or crit"`
	MaxFindings     int    `json:"max_findings,omitempty" jsonschema:"optional number of findings to return; zero returns all matching findings"`
	IncludeEvidence bool   `json:"include_evidence,omitempty" jsonschema:"include bounded evidence strings; false by default to reduce accidental disclosure"`
}

type ScanOutput struct {
	SchemaVersion    string         `json:"schema_version"`
	Source           string         `json:"source"`
	Target           string         `json:"target"`
	Summary          FindingSummary `json:"summary"`
	Findings         []AgentFinding `json:"findings"`
	EvidenceIncluded bool           `json:"evidence_included"`
	Warnings         []string       `json:"warnings,omitempty"`
	NextSteps        []string       `json:"next_steps"`
}

type FindingSummary struct {
	TotalDetected int            `json:"total_detected"`
	TotalMatching int            `json:"total_matching"`
	Returned      int            `json:"returned"`
	Truncated     bool           `json:"truncated"`
	BySeverity    map[string]int `json:"by_severity"`
	TopIssues     []IssueCount   `json:"top_issues,omitempty"`
}

type IssueCount struct {
	ID    string `json:"id"`
	Count int    `json:"count"`
}

type AgentFinding struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Category    string   `json:"category"`
	Target      string   `json:"target"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Fingerprint string   `json:"fingerprint"`
	Timestamp   string   `json:"timestamp,omitempty"`
	RunID       string   `json:"run_id,omitempty"`
}

func (s *service) scanRepo(ctx context.Context, _ *mcp.CallToolRequest, input ScanRepoInput) (*mcp.CallToolResult, ScanOutput, error) {
	repoPath, err := resolveWithinRoot(s.options.Root, defaultString(input.Path, "."))
	if err != nil {
		return nil, ScanOutput{}, fmt.Errorf("invalid repository path: %w", err)
	}
	cfg := s.operatorConfig
	minSeverity, maxFindings, err := s.resultLimits(input.MinSeverity, input.MaxFindings)
	if err != nil {
		return nil, ScanOutput{}, err
	}

	findings, scanErr := s.deps.scanRepo(ctx, repoPath, cfg)
	scan.AssignRunID(findings, history.NewRunID())
	output := buildScanOutput("repo", repoPath, findings, minSeverity, maxFindings, input.IncludeEvidence)
	if scanErr != nil {
		output.Warnings = append(output.Warnings, truncateString("scan completed with partial engine errors: "+scanErr.Error(), MaxTextCharacters))
	}
	return nil, output, nil
}

type ScanURLInput struct {
	Targets         []string `json:"targets" jsonschema:"explicit list of authorized http or https URLs"`
	MinSeverity     string   `json:"min_severity,omitempty" jsonschema:"minimum severity to return: info, low, med, high, or crit"`
	MaxFindings     int      `json:"max_findings,omitempty" jsonschema:"optional number of findings to return; zero returns all matching findings"`
	IncludeEvidence bool     `json:"include_evidence,omitempty" jsonschema:"include bounded evidence strings; false by default"`
}

func (s *service) scanURL(ctx context.Context, _ *mcp.CallToolRequest, input ScanURLInput) (*mcp.CallToolResult, ScanOutput, error) {
	targets := normalizeTargets(input.Targets)
	if len(targets) == 0 {
		return nil, ScanOutput{}, fmt.Errorf("at least one explicit URL target is required")
	}
	cfg := s.operatorConfig
	if err := app.ValidateURLTargets(targets, cfg.Safety); err != nil {
		return nil, ScanOutput{}, fmt.Errorf("URL safety check failed: %w", err)
	}
	minSeverity, maxFindings, err := s.resultLimits(input.MinSeverity, input.MaxFindings)
	if err != nil {
		return nil, ScanOutput{}, err
	}

	findings, scanErr := s.deps.scanURLs(ctx, targets, cfg)
	if scanErr != nil && errors.Is(scanErr, scan.ErrURLAuthorization) {
		return nil, ScanOutput{}, scanErr
	}
	scan.AssignRunID(findings, history.NewRunID())
	output := buildScanOutput("url", summarizeURLTargets(targets), findings, minSeverity, maxFindings, input.IncludeEvidence)
	if scanErr != nil {
		output.Warnings = append(output.Warnings, truncateString("scan completed with partial target errors: "+scanErr.Error(), MaxTextCharacters))
	}
	return nil, output, nil
}

type DiffScansInput struct {
	BaselinePath    string `json:"baseline_path" jsonschema:"baseline .tien, .gob, or .jsonl artifact inside the configured MCP root"`
	CurrentPath     string `json:"current_path" jsonschema:"current .tien, .gob, or .jsonl artifact inside the configured MCP root"`
	InputFormat     string `json:"input_format,omitempty" jsonschema:"optional format override: gob or jsonl"`
	MaxFindings     int    `json:"max_findings,omitempty" jsonschema:"optional findings to return in each diff group; zero returns every finding"`
	IncludeEvidence bool   `json:"include_evidence,omitempty" jsonschema:"include bounded evidence strings; false by default"`
}

type ChangedAgentFinding struct {
	Before AgentFinding `json:"before"`
	After  AgentFinding `json:"after"`
}

type DiffScansOutput struct {
	SchemaVersion string                `json:"schema_version"`
	BaselinePath  string                `json:"baseline_path"`
	CurrentPath   string                `json:"current_path"`
	Counts        map[string]int        `json:"counts"`
	New           []AgentFinding        `json:"new"`
	Fixed         []AgentFinding        `json:"fixed"`
	Changed       []ChangedAgentFinding `json:"changed"`
	Truncated     bool                  `json:"truncated"`
	NextSteps     []string              `json:"next_steps"`
}

func (s *service) diffScans(_ context.Context, _ *mcp.CallToolRequest, input DiffScansInput) (*mcp.CallToolResult, DiffScansOutput, error) {
	if strings.TrimSpace(input.BaselinePath) == "" || strings.TrimSpace(input.CurrentPath) == "" {
		return nil, DiffScansOutput{}, fmt.Errorf("baseline_path and current_path are required")
	}
	baselinePath, err := resolveWithinRoot(s.options.Root, input.BaselinePath)
	if err != nil {
		return nil, DiffScansOutput{}, fmt.Errorf("invalid baseline path: %w", err)
	}
	currentPath, err := resolveWithinRoot(s.options.Root, input.CurrentPath)
	if err != nil {
		return nil, DiffScansOutput{}, fmt.Errorf("invalid current path: %w", err)
	}
	maxFindings := input.MaxFindings
	if maxFindings < 0 {
		return nil, DiffScansOutput{}, fmt.Errorf("max_findings cannot be negative")
	}
	format, err := parseOptionalFormat(input.InputFormat)
	if err != nil {
		return nil, DiffScansOutput{}, err
	}
	baseline, err := readFindings(baselinePath, format)
	if err != nil {
		return nil, DiffScansOutput{}, fmt.Errorf("read baseline: %w", err)
	}
	current, err := readFindings(currentPath, format)
	if err != nil {
		return nil, DiffScansOutput{}, fmt.Errorf("read current scan: %w", err)
	}

	result := diff.Compare(baseline, current)
	output := DiffScansOutput{
		SchemaVersion: SchemaVersion,
		BaselinePath:  baselinePath,
		CurrentPath:   currentPath,
		Counts: map[string]int{
			"new":     len(result.New),
			"fixed":   len(result.Fixed),
			"changed": len(result.Changed),
		},
		New:       convertFindings(limitFindings(result.New, maxFindings), input.IncludeEvidence),
		Fixed:     convertFindings(limitFindings(result.Fixed, maxFindings), input.IncludeEvidence),
		NextSteps: []string{"review every new finding", "confirm fixed findings match the intended root-cause change", "run project tests", "request a human release decision"},
	}
	for _, changed := range limitChanged(result.Changed, maxFindings) {
		output.Changed = append(output.Changed, ChangedAgentFinding{
			Before: convertFinding(changed.Old, input.IncludeEvidence),
			After:  convertFinding(changed.New, input.IncludeEvidence),
		})
	}
	output.Truncated = maxFindings > 0 && (len(result.New) > maxFindings || len(result.Fixed) > maxFindings || len(result.Changed) > maxFindings)
	return nil, output, nil
}

func (s *service) resultLimits(minSeverityValue string, maxFindings int) (model.Severity, int, error) {
	if strings.TrimSpace(minSeverityValue) == "" {
		minSeverityValue = defaultMinimumSeverity
	}
	minSeverity, ok := model.ParseSeverity(minSeverityValue)
	if !ok {
		return "", 0, fmt.Errorf("invalid min_severity %q", minSeverityValue)
	}
	if maxFindings < 0 {
		return "", 0, fmt.Errorf("max_findings cannot be negative")
	}
	return minSeverity, maxFindings, nil
}

func buildScanOutput(source, target string, findings []model.Finding, minSeverity model.Severity, maxFindings int, includeEvidence bool) ScanOutput {
	filtered := report.FilterFindings(findings, report.ReportOptions{MinSeverity: minSeverity})
	limited := limitFindings(filtered, maxFindings)
	summary := report.BuildSummary(filtered, 5)
	bySeverity := make(map[string]int, len(summary.BySeverity))
	for severity, count := range summary.BySeverity {
		bySeverity[string(severity)] = count
	}
	topIssues := make([]IssueCount, 0, len(summary.TopIssues))
	for _, issue := range summary.TopIssues {
		topIssues = append(topIssues, IssueCount{ID: issue.ID, Count: issue.Count})
	}
	return ScanOutput{
		SchemaVersion: SchemaVersion,
		Source:        source,
		Target:        truncateString(target, MaxTextCharacters),
		Summary: FindingSummary{
			TotalDetected: len(findings),
			TotalMatching: len(filtered),
			Returned:      len(limited),
			Truncated:     maxFindings > 0 && len(filtered) > len(limited),
			BySeverity:    bySeverity,
			TopIssues:     topIssues,
		},
		Findings:         convertFindings(limited, includeEvidence),
		EvidenceIncluded: includeEvidence,
		NextSteps:        []string{"verify evidence in the repository", "group related findings by root cause", "propose the smallest safe fix", "run targeted project tests", "rescan and compare against the baseline"},
	}
}

func convertFindings(findings []model.Finding, includeEvidence bool) []AgentFinding {
	converted := make([]AgentFinding, 0, len(findings))
	for _, finding := range findings {
		converted = append(converted, convertFinding(finding, includeEvidence))
	}
	return converted
}

func convertFinding(finding model.Finding, includeEvidence bool) AgentFinding {
	evidence := ""
	if includeEvidence {
		evidence = truncateString(finding.Evidence, MaxEvidenceCharacters)
	}
	timestamp := ""
	if !finding.Timestamp.IsZero() {
		timestamp = finding.Timestamp.UTC().Format(time.RFC3339)
	}
	return AgentFinding{
		ID:          finding.ID,
		Source:      string(finding.Source),
		Category:    string(finding.Category),
		Target:      finding.Target,
		Severity:    string(finding.Severity),
		Confidence:  string(finding.Confidence),
		Title:       truncateString(finding.Title, MaxTextCharacters),
		Description: truncateString(finding.Description, MaxTextCharacters),
		Evidence:    evidence,
		Remediation: truncateString(finding.Remediation, MaxTextCharacters),
		Tags:        limitTags(finding.Tags),
		Fingerprint: finding.Fingerprint,
		Timestamp:   timestamp,
		RunID:       finding.RunID,
	}
}

func resolveWithinRoot(root, candidate string) (string, error) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return "", fmt.Errorf("path is required")
	}
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	canonicalPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(root, canonicalPath)
	if err != nil {
		return "", err
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes configured MCP root")
	}
	return canonicalPath, nil
}

func readFindings(path string, format store.Format) ([]model.Finding, error) {
	if format == "" {
		detected, err := store.DetectFormat(path)
		if err != nil {
			return nil, err
		}
		format = detected
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return store.ReadFindings(file, format)
}

func parseOptionalFormat(value string) (store.Format, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	format, err := store.ParseFormat(value)
	if err != nil {
		return "", fmt.Errorf("invalid input_format: %w", err)
	}
	return format, nil
}

func normalizeTargets(targets []string) []string {
	seen := make(map[string]struct{}, len(targets))
	result := make([]string, 0, len(targets))
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		result = append(result, target)
	}
	return result
}

func summarizeURLTargets(targets []string) string {
	redacted := make([]string, 0, len(targets))
	for _, raw := range targets {
		parsed, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			redacted = append(redacted, "invalid-url")
			continue
		}
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		redacted = append(redacted, parsed.String())
	}
	return strings.Join(redacted, ", ")
}

func limitFindings(findings []model.Finding, limit int) []model.Finding {
	if limit <= 0 {
		return findings
	}
	if len(findings) <= limit {
		return findings
	}
	return findings[:limit]
}

func limitChanged(findings []diff.ChangedFinding, limit int) []diff.ChangedFinding {
	if limit <= 0 {
		return findings
	}
	if len(findings) <= limit {
		return findings
	}
	return findings[:limit]
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func truncateString(value string, maxCharacters int) string {
	if maxCharacters < 1 {
		return ""
	}
	characters := []rune(value)
	if len(characters) <= maxCharacters {
		return value
	}
	return string(characters[:maxCharacters]) + "…"
}

func limitTags(tags []string) []string {
	if len(tags) > MaxTagsPerFinding {
		tags = tags[:MaxTagsPerFinding]
	}
	result := make([]string, 0, len(tags))
	for _, tag := range tags {
		result = append(result, truncateString(tag, 256))
	}
	return result
}
