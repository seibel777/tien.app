package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/pkg/model"
)

const defaultSemgrepImage = "semgrep/semgrep:latest"

func RunSemgrep(ctx context.Context, repoPath string, cfg app.Config, scanTime time.Time) ([]model.Finding, error) {
	mode, err := ParseEngineMode(cfg.Repo.EngineMode)
	if err != nil {
		return nil, err
	}

	image := cfg.Repo.Engines.Semgrep.Image
	if image == "" {
		image = defaultSemgrepImage
	}

	repoPath, err = filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve repo path: %w", err)
	}

	stdout, err := runSemgrep(ctx, mode, repoPath, image, cfg.Repo.Engines.Semgrep, cfg.Repo.Exclude)
	if err != nil {
		return nil, err
	}

	results, err := parseSemgrepOutput(stdout)
	if err != nil {
		return nil, err
	}

	findings := make([]model.Finding, 0, len(results))
	for _, result := range results {
		findings = append(findings, mapSemgrepFinding(result, scanTime))
	}
	model.SortFindings(findings)
	return findings, nil
}

func runSemgrep(ctx context.Context, mode EngineMode, repoPath, image string, cfg app.EngineConfig, excludes []string) ([]byte, error) {
	args, err := semgrepScanArgs(repoPath, cfg, excludes)
	if err != nil {
		return nil, err
	}

	switch mode {
	case EngineModeCLI:
		path, ok := pathExists("semgrep")
		if !ok {
			return nil, errors.New("semgrep not found in PATH")
		}
		result, err := runCommandCapture(ctx, path, args, 1)
		return result.stdout, err
	case EngineModeDocker:
		if _, ok := pathExists("docker"); !ok {
			return nil, errors.New("docker not found in PATH")
		}
		dockerArgs := semgrepDockerArgs(repoPath, image, args)
		result, err := runCommandCapture(ctx, "docker", dockerArgs, 1)
		return result.stdout, err
	case EngineModeHybrid:
		if path, ok := pathExists("semgrep"); ok {
			result, err := runCommandCapture(ctx, path, args, 1)
			return result.stdout, err
		}
		if _, ok := pathExists("docker"); !ok {
			return nil, errors.New("semgrep not found and docker is not available")
		}
		fmt.Fprintf(os.Stderr, "warning: semgrep not found; running via docker image %s\n", image)
		dockerArgs := semgrepDockerArgs(repoPath, image, args)
		result, err := runCommandCapture(ctx, "docker", dockerArgs, 1)
		return result.stdout, err
	default:
		return nil, fmt.Errorf("unsupported engine mode %q", mode)
	}
}

func semgrepScanArgs(repoPath string, cfg app.EngineConfig, excludes []string) ([]string, error) {
	if cfg.MaxTargetBytes < 0 {
		return nil, fmt.Errorf("semgrep max_target_bytes cannot be negative")
	}
	if cfg.TimeoutSeconds < 0 {
		return nil, fmt.Errorf("semgrep timeout_seconds cannot be negative")
	}
	if cfg.TimeoutThreshold < 0 {
		return nil, fmt.Errorf("semgrep timeout_threshold cannot be negative")
	}
	args := []string{"scan", "--json", "--quiet", "--metrics", "off", "--disable-version-check"}
	if cfg.Config != "" {
		args = append(args, "--config", cfg.Config)
	}
	// Semgrep's own default silently skips files over 1 MB. Passing zero
	// explicitly disables that filter; positive values remain operator budgets.
	args = append(args, "--max-target-bytes", fmt.Sprintf("%d", cfg.MaxTargetBytes))
	// Semgrep also has implicit per-rule time and file-skip thresholds. Zero
	// disables both so coverage is not reduced unless the operator opts in.
	args = append(args, "--timeout", fmt.Sprintf("%d", cfg.TimeoutSeconds))
	args = append(args, "--timeout-threshold", fmt.Sprintf("%d", cfg.TimeoutThreshold))
	for _, pattern := range excludes {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		args = append(args, "--exclude", pattern)
	}
	args = append(args, repoPath)
	return args, nil
}

func semgrepDockerArgs(repoPath, image string, semgrepArgs []string) []string {
	volume := fmt.Sprintf("%s:/repo:ro", repoPath)
	args := []string{"run", "--rm", "-v", volume, "-w", "/repo", image, "semgrep"}
	args = append(args, rewriteRepoPathsForContainer(repoPath, semgrepArgs)...)
	return args
}

func parseSemgrepOutput(data []byte) ([]semgrepResult, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}

	var report semgrepReport
	if err := json.Unmarshal([]byte(trimmed), &report); err != nil {
		return nil, fmt.Errorf("parse semgrep output: %w", err)
	}
	return report.Results, nil
}

type semgrepReport struct {
	Results []semgrepResult `json:"results"`
}

type semgrepResult struct {
	CheckID string       `json:"check_id"`
	Path    string       `json:"path"`
	Start   semgrepPos   `json:"start"`
	End     semgrepPos   `json:"end"`
	Extra   semgrepExtra `json:"extra"`
}

type semgrepPos struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

type semgrepExtra struct {
	Message  string                 `json:"message"`
	Severity string                 `json:"severity"`
	Lines    string                 `json:"lines"`
	Metadata map[string]interface{} `json:"metadata"`
}

func mapSemgrepFinding(result semgrepResult, scanTime time.Time) model.Finding {
	path := strings.TrimSpace(result.Path)
	path = filepath.ToSlash(path)
	target := path
	if result.Start.Line > 0 {
		target = fmt.Sprintf("%s:%d", path, result.Start.Line)
	}

	checkID := strings.TrimSpace(result.CheckID)
	id := "repo.sast.semgrep"
	if checkID != "" {
		id = id + "." + sanitizeID(checkID)
	}

	title := "Semgrep finding"
	if checkID != "" {
		title = fmt.Sprintf("Semgrep: %s", checkID)
	}
	message := strings.TrimSpace(result.Extra.Message)
	if message != "" {
		title = message
	}

	description := message
	if description == "" {
		description = "Semgrep reported an insecure pattern."
	}
	severity := semgrepSeverity(result.Extra.Severity)
	evidence := semgrepEvidence(result.Extra)
	tags := semgrepTags(result)

	finding := model.Finding{
		ID:          id,
		Source:      model.SourceRepo,
		Category:    model.CategorySAST,
		Target:      target,
		Severity:    severity,
		Confidence:  model.ConfidenceMed,
		Title:       title,
		Description: description,
		Evidence:    evidence,
		Remediation: "Review the finding and apply the recommended secure pattern.",
		Tags:        tags,
		Timestamp:   scanTime,
	}
	finding.Normalize()
	return finding
}

func semgrepSeverity(value string) model.Severity {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CRITICAL":
		return model.SeverityCrit
	case "ERROR", "HIGH":
		return model.SeverityHigh
	case "WARNING", "MEDIUM":
		return model.SeverityMed
	case "INFO", "LOW":
		return model.SeverityLow
	default:
		return model.SeverityMed
	}
}

func semgrepEvidence(extra semgrepExtra) string {
	lines := strings.TrimSpace(extra.Lines)
	if lines == "" {
		return "semgrep match"
	}
	return truncate(lines, 200)
}

func semgrepTags(result semgrepResult) []string {
	tags := []string{"engine:semgrep"}
	for _, value := range extractTagValues(result.Extra.Metadata, "cwe") {
		tags = append(tags, "cwe:"+value)
	}
	for _, value := range extractTagValues(result.Extra.Metadata, "owasp") {
		tags = append(tags, "owasp:"+value)
	}
	for _, value := range extractTagValues(result.Extra.Metadata, "category") {
		tags = append(tags, "category:"+value)
	}
	if result.CheckID != "" {
		tags = append(tags, "rule:"+result.CheckID)
	}
	return tags
}

func extractTagValues(metadata map[string]interface{}, key string) []string {
	if metadata == nil {
		return nil
	}
	value, ok := metadata[key]
	if !ok {
		return nil
	}

	switch data := value.(type) {
	case string:
		trimmed := strings.TrimSpace(data)
		if trimmed == "" {
			return nil
		}
		return []string{trimmed}
	case []interface{}:
		var values []string
		for _, item := range data {
			if str, ok := item.(string); ok {
				str = strings.TrimSpace(str)
				if str != "" {
					values = append(values, str)
				}
			}
		}
		return values
	default:
		return nil
	}
}
