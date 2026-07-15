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

const defaultGitleaksImage = "ghcr.io/gitleaks/gitleaks:latest"
const gitleaksFindingExitCode = 10

func RunGitleaks(ctx context.Context, repoPath string, cfg app.Config, scanTime time.Time) ([]model.Finding, error) {
	mode, err := ParseEngineMode(cfg.Repo.EngineMode)
	if err != nil {
		return nil, err
	}

	image := cfg.Repo.Engines.Gitleaks.Image
	if image == "" {
		image = defaultGitleaksImage
	}

	repoPath, err = filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve repo path: %w", err)
	}

	stdout, err := runGitleaks(ctx, mode, repoPath, image, cfg.Repo.ExtraArgs)
	if err != nil {
		return nil, err
	}

	leaks, err := parseGitleaksOutput(stdout)
	if err != nil {
		return nil, err
	}

	findings := make([]model.Finding, 0, len(leaks))
	for _, leak := range leaks {
		findings = append(findings, mapGitleaksFinding(leak, scanTime, cfg.Output.RedactSecretsInEvidence))
	}
	model.SortFindings(findings)
	return findings, nil
}

func runGitleaks(ctx context.Context, mode EngineMode, repoPath, image string, extraArgs []string) ([]byte, error) {
	args := gitleaksScanArgs(repoPath, extraArgs)

	switch mode {
	case EngineModeCLI:
		path, ok := pathExists("gitleaks")
		if !ok {
			return nil, errors.New("gitleaks not found in PATH")
		}
		result, err := runCommandCapture(ctx, path, args, gitleaksFindingExitCode)
		return result.stdout, err
	case EngineModeDocker:
		if _, ok := pathExists("docker"); !ok {
			return nil, errors.New("docker not found in PATH")
		}
		dockerArgs := gitleaksDockerArgs(repoPath, image, args)
		result, err := runCommandCapture(ctx, "docker", dockerArgs, gitleaksFindingExitCode)
		return result.stdout, err
	case EngineModeHybrid:
		if path, ok := pathExists("gitleaks"); ok {
			result, err := runCommandCapture(ctx, path, args, gitleaksFindingExitCode)
			return result.stdout, err
		}
		if _, ok := pathExists("docker"); !ok {
			return nil, errors.New("gitleaks not found and docker is not available")
		}
		fmt.Fprintf(os.Stderr, "warning: gitleaks not found; running via docker image %s\n", image)
		dockerArgs := gitleaksDockerArgs(repoPath, image, args)
		result, err := runCommandCapture(ctx, "docker", dockerArgs, gitleaksFindingExitCode)
		return result.stdout, err
	default:
		return nil, fmt.Errorf("unsupported engine mode %q", mode)
	}
}

func gitleaksScanArgs(repoPath string, extraArgs []string) []string {
	args := []string{"dir", "--report-format", "json", "--report-path", "-", "--exit-code", fmt.Sprintf("%d", gitleaksFindingExitCode)}
	args = append(args, extraArgs...)
	return append(args, repoPath)
}

func gitleaksDockerArgs(repoPath, image string, gitleaksArgs []string) []string {
	volume := fmt.Sprintf("%s:/repo:ro", repoPath)
	args := []string{"run", "--rm", "-v", volume, "-w", "/repo", image}
	args = append(args, rewriteRepoPathsForContainer(repoPath, gitleaksArgs)...)
	return args
}

func parseGitleaksOutput(data []byte) ([]gitleaksLeak, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}

	var leaks []gitleaksLeak
	if err := json.Unmarshal([]byte(trimmed), &leaks); err == nil {
		return leaks, nil
	}

	var wrapper struct {
		Leaks []gitleaksLeak `json:"Leaks"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && len(wrapper.Leaks) > 0 {
		return wrapper.Leaks, nil
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &raw); err == nil {
		for _, key := range []string{"Leaks", "leaks"} {
			if payload, ok := raw[key]; ok {
				if err := json.Unmarshal(payload, &leaks); err == nil {
					return leaks, nil
				}
			}
		}
	}

	return nil, errors.New("unexpected gitleaks output")
}

type gitleaksLeak struct {
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	EndLine     int      `json:"EndLine"`
	StartColumn int      `json:"StartColumn"`
	EndColumn   int      `json:"EndColumn"`
	Match       string   `json:"Match"`
	Secret      string   `json:"Secret"`
	File        string   `json:"File"`
	SymlinkFile string   `json:"SymlinkFile"`
	Commit      string   `json:"Commit"`
	Entropy     float64  `json:"Entropy"`
	Author      string   `json:"Author"`
	Email       string   `json:"Email"`
	Date        string   `json:"Date"`
	Message     string   `json:"Message"`
	Tags        []string `json:"Tags"`
	RuleID      string   `json:"RuleID"`
	Fingerprint string   `json:"Fingerprint"`
}

func mapGitleaksFinding(leak gitleaksLeak, scanTime time.Time, redact bool) model.Finding {
	filePath := strings.TrimSpace(leak.File)
	if filePath == "" {
		filePath = "unknown"
	}
	filePath = filepath.ToSlash(filePath)
	target := filePath
	if leak.StartLine > 0 {
		target = fmt.Sprintf("%s:%d", filePath, leak.StartLine)
	}

	ruleID := strings.TrimSpace(leak.RuleID)
	id := "repo.secrets.gitleaks"
	if ruleID != "" {
		id = id + "." + sanitizeID(ruleID)
	}

	title := "Gitleaks secret detected"
	if ruleID != "" {
		title = fmt.Sprintf("Gitleaks: %s", ruleID)
	}

	description := strings.TrimSpace(leak.Description)
	if description == "" {
		description = "Gitleaks reported a potential secret in the repository."
	}

	evidence := buildGitleaksEvidence(leak, redact)

	finding := model.Finding{
		ID:          id,
		Source:      model.SourceRepo,
		Category:    model.CategorySecrets,
		Target:      target,
		Severity:    model.SeverityHigh,
		Confidence:  model.ConfidenceHigh,
		Title:       title,
		Description: description,
		Evidence:    evidence,
		Remediation: "Remove the secret, rotate it, and purge it from git history.",
		Tags:        buildGitleaksTags(leak),
		Timestamp:   scanTime,
		Metadata:    buildGitleaksMetadata(leak),
	}
	finding.Normalize()
	return finding
}

func buildGitleaksEvidence(leak gitleaksLeak, redact bool) string {
	if redact {
		return "match=redacted"
	}

	match := strings.TrimSpace(leak.Match)
	if match == "" {
		match = strings.TrimSpace(leak.Secret)
	}
	match = truncate(match, 200)
	if match == "" {
		return "match=unavailable"
	}
	return fmt.Sprintf("match=%s", match)
}

func buildGitleaksTags(leak gitleaksLeak) []string {
	tags := []string{"engine:gitleaks"}
	if leak.RuleID != "" {
		tags = append(tags, "rule:"+leak.RuleID)
	}
	return tags
}

func buildGitleaksMetadata(leak gitleaksLeak) map[string]string {
	metadata := make(map[string]string)
	if leak.Commit != "" {
		metadata["commit"] = leak.Commit
	}
	if leak.Author != "" {
		metadata["author"] = leak.Author
	}
	if leak.Email != "" {
		metadata["email"] = leak.Email
	}
	if leak.Entropy > 0 {
		metadata["entropy"] = fmt.Sprintf("%.2f", leak.Entropy)
	}
	if leak.Date != "" {
		metadata["date"] = leak.Date
	}
	if leak.Message != "" {
		metadata["message"] = truncate(leak.Message, 200)
	}
	return metadata
}

func sanitizeID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, " ", "_")
	value = strings.ReplaceAll(value, "/", "_")
	value = strings.ReplaceAll(value, ":", "_")
	value = strings.ReplaceAll(value, "-", "_")
	value = strings.ReplaceAll(value, "*", "_")
	return value
}

func truncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 || len(value) <= max {
		return value
	}
	return value[:max] + "..."
}
