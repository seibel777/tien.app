package scan

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/seibel777/tien.app/pkg/model"
)

type HostSummary struct {
	Host          string
	Total         int
	SeverityCount map[model.Severity]int
	TopIssues     []IssueCount
}

type IssueCount struct {
	ID    string
	Count int
}

type hostSummaryWork struct {
	HostSummary
	issueCounts map[string]int
}

func SummarizeFindingsByHost(findings []model.Finding) []HostSummary {
	byHost := make(map[string]*hostSummaryWork)
	for _, finding := range findings {
		if finding.Source != model.SourceURL {
			continue
		}
		host := hostFromTarget(finding.Target)
		if host == "" {
			continue
		}

		summary, exists := byHost[host]
		if !exists {
			summary = &hostSummaryWork{
				HostSummary: HostSummary{
					Host:          host,
					SeverityCount: make(map[model.Severity]int),
				},
				issueCounts: make(map[string]int),
			}
			byHost[host] = summary
		}

		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		summary.Total++
		summary.SeverityCount[severity]++
		if finding.ID != "" {
			summary.issueCounts[finding.ID]++
		}
	}

	summaries := make([]HostSummary, 0, len(byHost))
	for _, summary := range byHost {
		summary.TopIssues = topIssues(summary.issueCounts, 3)
		summaries = append(summaries, summary.HostSummary)
	}

	sort.SliceStable(summaries, func(i, j int) bool {
		if summaries[i].Total != summaries[j].Total {
			return summaries[i].Total > summaries[j].Total
		}
		return summaries[i].Host < summaries[j].Host
	})

	return summaries
}

func WriteHostSummary(writer io.Writer, summaries []HostSummary) error {
	if len(summaries) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(writer, "Host summary:"); err != nil {
		return err
	}

	severities := model.SeverityOrderDesc()
	for _, summary := range summaries {
		parts := make([]string, 0, len(severities))
		for _, severity := range severities {
			count := summary.SeverityCount[severity]
			parts = append(parts, fmt.Sprintf("%s=%d", severity, count))
		}

		line := fmt.Sprintf("- %s: total=%d (%s)", summary.Host, summary.Total, strings.Join(parts, ", "))
		if len(summary.TopIssues) > 0 {
			line = fmt.Sprintf("%s top issues: %s", line, formatIssueCounts(summary.TopIssues))
		}
		if _, err := fmt.Fprintln(writer, line); err != nil {
			return err
		}
	}

	return nil
}

func hostFromTarget(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return ""
	}
	host := strings.TrimSpace(strings.ToLower(parsed.Host))
	if host == "" {
		return ""
	}
	return host
}

func topIssues(counts map[string]int, limit int) []IssueCount {
	issues := make([]IssueCount, 0, len(counts))
	for id, count := range counts {
		issues = append(issues, IssueCount{ID: id, Count: count})
	}
	sort.SliceStable(issues, func(i, j int) bool {
		if issues[i].Count != issues[j].Count {
			return issues[i].Count > issues[j].Count
		}
		return issues[i].ID < issues[j].ID
	})
	if limit > 0 && len(issues) > limit {
		issues = issues[:limit]
	}
	return issues
}

func formatIssueCounts(issues []IssueCount) string {
	parts := make([]string, 0, len(issues))
	for _, issue := range issues {
		parts = append(parts, fmt.Sprintf("%s(%d)", issue.ID, issue.Count))
	}
	return strings.Join(parts, ", ")
}
