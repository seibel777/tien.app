package report

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/seibel777/tien.app/pkg/model"
)

func WriteSarifReport(writer io.Writer, findings []model.Finding, opts ReportOptions) error {
	filtered := FilterFindings(findings, opts)
	tool := sarifTool{Driver: sarifDriver{Name: "tien"}}

	ruleIndex := make(map[string]int)
	var rules []sarifRule
	var results []sarifResult

	for _, finding := range filtered {
		if _, ok := ruleIndex[finding.ID]; !ok {
			ruleIndex[finding.ID] = len(rules)
			rules = append(rules, sarifRule{
				ID:   finding.ID,
				Name: finding.Title,
				ShortDescription: sarifText{
					Text: finding.Title,
				},
				FullDescription: sarifText{
					Text: finding.Description,
				},
			})
		}

		location := sarifLocation{}
		if uri, line := sarifLocationFromFinding(finding); uri != "" {
			physical := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
			}
			if line > 0 {
				physical.Region = &sarifRegion{StartLine: line}
			}
			location.PhysicalLocation = physical
		}

		result := sarifResult{
			RuleID: finding.ID,
			Level:  sarifLevel(finding.Severity),
			Message: sarifText{
				Text: finding.Title,
			},
			Properties: sarifProperties(finding),
		}
		if location.PhysicalLocation.ArtifactLocation.URI != "" {
			result.Locations = []sarifLocation{location}
		}
		results = append(results, result)
	}

	tool.Driver.Rules = rules

	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool:    tool,
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(writer)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

type sarifReport struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	Name             string    `json:"name,omitempty"`
	ShortDescription sarifText `json:"shortDescription,omitempty"`
	FullDescription  sarifText `json:"fullDescription,omitempty"`
}

type sarifResult struct {
	RuleID     string                 `json:"ruleId"`
	Level      string                 `json:"level,omitempty"`
	Message    sarifText              `json:"message"`
	Locations  []sarifLocation        `json:"locations,omitempty"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifText struct {
	Text string `json:"text"`
}

func sarifLevel(severity model.Severity) string {
	switch severity {
	case model.SeverityCrit, model.SeverityHigh:
		return "error"
	case model.SeverityMed:
		return "warning"
	case model.SeverityLow, model.SeverityInfo:
		return "note"
	default:
		return "warning"
	}
}

func sarifLocationFromFinding(finding model.Finding) (string, int) {
	target := strings.TrimSpace(finding.Target)
	if target == "" {
		return "", 0
	}
	if strings.Contains(target, "://") {
		return target, 0
	}

	path, line := parseTargetLine(target)
	return path, line
}

func parseTargetLine(target string) (string, int) {
	idx := strings.LastIndex(target, ":")
	if idx <= 0 {
		return target, 0
	}
	lineStr := target[idx+1:]
	line, err := strconv.Atoi(lineStr)
	if err != nil {
		return target, 0
	}
	return target[:idx], line
}

func sarifProperties(finding model.Finding) map[string]interface{} {
	props := map[string]interface{}{
		"severity":   string(finding.Severity),
		"confidence": string(finding.Confidence),
		"source":     string(finding.Source),
		"category":   string(finding.Category),
		"target":     finding.Target,
	}
	if len(finding.Tags) > 0 {
		props["tags"] = finding.Tags
	}
	return props
}
