package report

import (
	"sort"

	"github.com/seibel777/tien.app/pkg/model"
)

type Summary struct {
	Total      int
	BySeverity map[model.Severity]int
	TopIssues  []IssueCount
}

type IssueCount struct {
	ID    string
	Count int
}

func BuildSummary(findings []model.Finding, topN int) Summary {
	counts := make(map[model.Severity]int)
	issueCounts := make(map[string]int)
	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		counts[severity]++
		if finding.ID != "" {
			issueCounts[finding.ID]++
		}
	}

	return Summary{
		Total:      len(findings),
		BySeverity: counts,
		TopIssues:  topIssues(issueCounts, topN),
	}
}

func topIssues(counts map[string]int, limit int) []IssueCount {
	issues := make([]IssueCount, 0, len(counts))
	for id, count := range counts {
		issues = append(issues, IssueCount{ID: id, Count: count})
	}
	if len(issues) == 0 {
		return nil
	}
	if limit <= 0 {
		limit = 5
	}

	sort.SliceStable(issues, func(i, j int) bool {
		if issues[i].Count != issues[j].Count {
			return issues[i].Count > issues[j].Count
		}
		return issues[i].ID < issues[j].ID
	})

	if len(issues) > limit {
		issues = issues[:limit]
	}
	return issues
}
