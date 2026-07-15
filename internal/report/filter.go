package report

import (
	"sort"
	"strings"

	"github.com/seibel777/tien.app/pkg/model"
)

type Group struct {
	Key      string
	Findings []model.Finding
}

func FilterFindings(findings []model.Finding, opts ReportOptions) []model.Finding {
	opts = NormalizeOptions(opts)
	minRank := model.SeverityRank(opts.MinSeverity)
	var filtered []model.Finding
	var tagSet map[string]struct{}
	if len(opts.OnlyTags) > 0 {
		tagSet = make(map[string]struct{}, len(opts.OnlyTags))
		for _, tag := range opts.OnlyTags {
			tagSet[tag] = struct{}{}
		}
	}

	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		if model.SeverityRank(severity) < minRank {
			continue
		}

		if tagSet != nil {
			if !hasAnyTag(finding.Tags, tagSet) {
				continue
			}
		}

		filtered = append(filtered, finding)
	}

	model.SortFindings(filtered)
	return filtered
}

func GroupFindings(findings []model.Finding, groupBy string) []Group {
	groupBy = strings.ToLower(strings.TrimSpace(groupBy))
	if groupBy == "" || groupBy == "none" {
		return []Group{{Key: "", Findings: findings}}
	}

	groups := make(map[string][]model.Finding)
	for _, finding := range findings {
		key := groupKey(groupBy, finding)
		groups[key] = append(groups[key], finding)
	}

	orderedKeys := orderGroupKeys(groupBy, groups)
	result := make([]Group, 0, len(orderedKeys))
	for _, key := range orderedKeys {
		items := groups[key]
		model.SortFindings(items)
		result = append(result, Group{Key: key, Findings: items})
	}
	return result
}

func groupKey(groupBy string, finding model.Finding) string {
	switch groupBy {
	case "source":
		return string(finding.Source)
	case "severity":
		if finding.Severity == "" {
			return string(model.SeverityInfo)
		}
		return string(finding.Severity)
	case "target":
		return finding.Target
	default:
		return ""
	}
}

func orderGroupKeys(groupBy string, groups map[string][]model.Finding) []string {
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}

	switch groupBy {
	case "severity":
		order := model.SeverityOrderDesc()
		ordered := make([]string, 0, len(order))
		seen := make(map[string]struct{})
		for _, severity := range order {
			key := string(severity)
			if _, ok := groups[key]; ok {
				ordered = append(ordered, key)
				seen[key] = struct{}{}
			}
		}
		for _, key := range keys {
			if _, ok := seen[key]; !ok {
				ordered = append(ordered, key)
			}
		}
		return ordered
	case "source":
		order := []string{string(model.SourceRepo), string(model.SourceURL)}
		ordered := make([]string, 0, len(keys))
		seen := make(map[string]struct{})
		for _, key := range order {
			if _, ok := groups[key]; ok {
				ordered = append(ordered, key)
				seen[key] = struct{}{}
			}
		}
		for _, key := range keys {
			if _, ok := seen[key]; !ok {
				ordered = append(ordered, key)
			}
		}
		return ordered
	default:
		sort.Strings(keys)
		return keys
	}
}

func hasAnyTag(tags []string, tagSet map[string]struct{}) bool {
	for _, tag := range tags {
		if _, ok := tagSet[strings.ToLower(strings.TrimSpace(tag))]; ok {
			return true
		}
	}
	return false
}
