package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/pkg/model"
)

const defaultOSVImage = "ghcr.io/google/osv-scanner:latest"

func RunOSV(ctx context.Context, repoPath string, cfg app.Config, scanTime time.Time) ([]model.Finding, error) {
	mode, err := ParseEngineMode(cfg.Repo.EngineMode)
	if err != nil {
		return nil, err
	}

	image := cfg.Repo.Engines.OSV.Image
	if image == "" {
		image = defaultOSVImage
	}

	repoPath, err = filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve repo path: %w", err)
	}

	stdout, err := runOSV(ctx, mode, repoPath, image)
	if err != nil {
		return nil, err
	}

	results, err := parseOSVOutput(stdout)
	if err != nil {
		return nil, err
	}

	findings := make([]model.Finding, 0)
	for _, result := range results {
		findings = append(findings, mapOSVResult(result, scanTime)...)
	}
	model.SortFindings(findings)
	return findings, nil
}

func runOSV(ctx context.Context, mode EngineMode, repoPath, image string) ([]byte, error) {
	args := osvScanArgs(repoPath)

	switch mode {
	case EngineModeCLI:
		path, ok := pathExists("osv-scanner")
		if !ok {
			return nil, errors.New("osv-scanner not found in PATH")
		}
		result, err := runCommandCapture(ctx, path, args, 1)
		return result.stdout, err
	case EngineModeDocker:
		if _, ok := pathExists("docker"); !ok {
			return nil, errors.New("docker not found in PATH")
		}
		dockerArgs := osvDockerArgs(repoPath, image, args)
		result, err := runCommandCapture(ctx, "docker", dockerArgs, 1)
		return result.stdout, err
	case EngineModeHybrid:
		if path, ok := pathExists("osv-scanner"); ok {
			result, err := runCommandCapture(ctx, path, args, 1)
			return result.stdout, err
		}
		if _, ok := pathExists("docker"); !ok {
			return nil, errors.New("osv-scanner not found and docker is not available")
		}
		fmt.Fprintf(os.Stderr, "warning: osv-scanner not found; running via docker image %s\n", image)
		dockerArgs := osvDockerArgs(repoPath, image, args)
		result, err := runCommandCapture(ctx, "docker", dockerArgs, 1)
		return result.stdout, err
	default:
		return nil, fmt.Errorf("unsupported engine mode %q", mode)
	}
}

func osvScanArgs(repoPath string) []string {
	return []string{"scan", "source", "--format", "json", "--recursive", repoPath}
}

func osvDockerArgs(repoPath, image string, osvArgs []string) []string {
	volume := fmt.Sprintf("%s:/repo:ro", repoPath)
	args := []string{"run", "--rm", "-v", volume, "-w", "/repo", image}
	args = append(args, rewriteRepoPathsForContainer(repoPath, osvArgs)...)
	return args
}

func parseOSVOutput(data []byte) ([]osvResult, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}

	var report osvReport
	if err := json.Unmarshal([]byte(trimmed), &report); err != nil {
		return nil, fmt.Errorf("parse osv output: %w", err)
	}
	return report.Results, nil
}

type osvReport struct {
	Results []osvResult `json:"results"`
}

type osvResult struct {
	Source          osvSource    `json:"source"`
	Packages        []osvPackage `json:"packages"`
	Vulnerabilities []osvVuln    `json:"vulnerabilities"`
}

type osvSource struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type osvPackage struct {
	Package         osvPackageInfo `json:"package"`
	Name            string         `json:"name"`
	Ecosystem       string         `json:"ecosystem"`
	Version         string         `json:"version"`
	Purl            string         `json:"purl"`
	Vulnerabilities []osvVuln      `json:"vulnerabilities"`
}

type osvPackageInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	Purl      string `json:"purl"`
}

type osvVuln struct {
	ID       string        `json:"id"`
	Summary  string        `json:"summary"`
	Details  string        `json:"details"`
	Aliases  []string      `json:"aliases"`
	Severity []osvSeverity `json:"severity"`
	Affected []osvAffected `json:"affected"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package osvPackageInfo `json:"package"`
	Ranges  []osvRange     `json:"ranges"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed"`
}

func mapOSVResult(result osvResult, scanTime time.Time) []model.Finding {
	var findings []model.Finding

	if len(result.Packages) == 0 && len(result.Vulnerabilities) > 0 {
		for _, vuln := range result.Vulnerabilities {
			findings = append(findings, mapOSVFinding(osvPackage{}, vuln, result.Source, scanTime))
		}
		return findings
	}

	for _, pkg := range result.Packages {
		vulns := pkg.Vulnerabilities
		if len(vulns) == 0 {
			vulns = result.Vulnerabilities
		}
		for _, vuln := range vulns {
			findings = append(findings, mapOSVFinding(pkg, vuln, result.Source, scanTime))
		}
	}

	return findings
}

func mapOSVFinding(pkg osvPackage, vuln osvVuln, source osvSource, scanTime time.Time) model.Finding {
	pkgName := packageName(pkg)
	pkgVersion := packageVersion(pkg)
	pkgPurl := packagePurl(pkg)
	if pkgVersion == "" && pkgPurl != "" {
		pkgVersion = parsePurlVersion(pkgPurl)
	}

	target := strings.TrimSpace(source.Path)
	if pkgName != "" {
		if pkgVersion != "" {
			target = fmt.Sprintf("%s@%s", pkgName, pkgVersion)
		} else {
			target = pkgName
		}
	}

	vulnID := strings.TrimSpace(vuln.ID)
	if vulnID == "" {
		vulnID = "unknown"
	}

	id := "repo.deps.osv." + sanitizeID(vulnID)
	title := "Vulnerable dependency"
	if pkgName != "" {
		title = fmt.Sprintf("Vulnerable dependency: %s", pkgName)
	}

	description := strings.TrimSpace(vuln.Summary)
	if description == "" {
		description = strings.TrimSpace(vuln.Details)
	}
	if description == "" {
		description = fmt.Sprintf("OSV reported %s.", vulnID)
	}
	description = truncate(description, 400)

	severity := severityFromOSV(vuln)
	remediation := osvRemediation(vuln)
	evidence := osvEvidence(pkg, source)

	finding := model.Finding{
		ID:          id,
		Source:      model.SourceRepo,
		Category:    model.CategoryDeps,
		Target:      target,
		Severity:    severity,
		Confidence:  model.ConfidenceMed,
		Title:       title,
		Description: description,
		Evidence:    evidence,
		Remediation: remediation,
		Tags:        osvTags(pkg, vuln),
		Timestamp:   scanTime,
		Metadata:    osvMetadata(pkg, source, vuln),
	}
	finding.Normalize()
	return finding
}

func packageName(pkg osvPackage) string {
	if pkg.Name != "" {
		return pkg.Name
	}
	if pkg.Package.Name != "" {
		return pkg.Package.Name
	}
	return ""
}

func packageVersion(pkg osvPackage) string {
	if version := strings.TrimSpace(pkg.Version); version != "" {
		return version
	}
	return strings.TrimSpace(pkg.Package.Version)
}

func packagePurl(pkg osvPackage) string {
	if purl := strings.TrimSpace(pkg.Purl); purl != "" {
		return purl
	}
	return strings.TrimSpace(pkg.Package.Purl)
}

func parsePurlVersion(purl string) string {
	parts := strings.Split(purl, "@")
	if len(parts) < 2 {
		return ""
	}
	version := parts[len(parts)-1]
	version = strings.TrimSpace(version)
	return version
}

func severityFromOSV(vuln osvVuln) model.Severity {
	maxScore := 0.0
	for _, sev := range vuln.Severity {
		score, err := strconv.ParseFloat(sev.Score, 64)
		if err != nil {
			continue
		}
		if score > maxScore {
			maxScore = score
		}
	}

	switch {
	case maxScore >= 9.0:
		return model.SeverityCrit
	case maxScore >= 7.0:
		return model.SeverityHigh
	case maxScore >= 4.0:
		return model.SeverityMed
	case maxScore > 0:
		return model.SeverityLow
	default:
		return model.SeverityMed
	}
}

func osvRemediation(vuln osvVuln) string {
	fixed := firstFixedVersion(vuln)
	if fixed != "" {
		return fmt.Sprintf("Upgrade to %s or later.", fixed)
	}
	return "Upgrade to a non-vulnerable version of the dependency."
}

func firstFixedVersion(vuln osvVuln) string {
	for _, affected := range vuln.Affected {
		for _, r := range affected.Ranges {
			for _, event := range r.Events {
				if event.Fixed != "" {
					return event.Fixed
				}
			}
		}
	}
	return ""
}

func osvEvidence(pkg osvPackage, source osvSource) string {
	parts := []string{}
	if name := packageName(pkg); name != "" {
		parts = append(parts, "package="+name)
	}
	if version := packageVersion(pkg); version != "" {
		parts = append(parts, "version="+version)
	}
	if source.Path != "" {
		parts = append(parts, "source="+source.Path)
	}
	if len(parts) == 0 {
		return "osv finding"
	}
	return strings.Join(parts, ", ")
}

func osvTags(pkg osvPackage, vuln osvVuln) []string {
	tags := []string{"engine:osv"}
	ecosystem := pkg.Ecosystem
	if ecosystem == "" {
		ecosystem = pkg.Package.Ecosystem
	}
	if ecosystem != "" {
		tags = append(tags, "ecosystem:"+ecosystem)
	}
	for _, alias := range vuln.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" {
			continue
		}
		if strings.HasPrefix(alias, "CVE-") {
			tags = append(tags, "cve:"+alias)
		} else {
			tags = append(tags, "alias:"+alias)
		}
	}
	return tags
}

func osvMetadata(pkg osvPackage, source osvSource, vuln osvVuln) map[string]string {
	metadata := make(map[string]string)
	if source.Path != "" {
		metadata["source_path"] = source.Path
	}
	if purl := packagePurl(pkg); purl != "" {
		metadata["purl"] = purl
	}
	if vuln.ID != "" {
		metadata["osv_id"] = vuln.ID
	}
	return metadata
}
