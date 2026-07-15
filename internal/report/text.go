package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/seibel777/tien.app/pkg/model"
)

func WriteTextReport(writer io.Writer, findings []model.Finding, opts ReportOptions) error {
	filtered := FilterFindings(findings, opts)
	opts = NormalizeOptions(opts)
	summary := BuildSummary(filtered, opts.TopN)
	groups := GroupFindings(filtered, opts.GroupBy)

	if _, err := fmt.Fprintln(writer, "Tien Report"); err != nil {
		return err
	}
	if err := writeTextSummary(writer, summary); err != nil {
		return err
	}

	if len(filtered) == 0 {
		return nil
	}

	if _, err := fmt.Fprintln(writer, ""); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(writer, "Findings:"); err != nil {
		return err
	}

	for gi, group := range groups {
		if group.Key != "" {
			if _, err := fmt.Fprintf(writer, "\n== %s ==\n", groupHeading(opts.GroupBy, group.Key)); err != nil {
				return err
			}
		}
		for idx, finding := range group.Findings {
			if _, err := fmt.Fprintf(writer, "[%s] %s\n", finding.Severity, finding.Title); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(writer, "  id: %s\n", finding.ID); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(writer, "  source: %s\n", finding.Source); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(writer, "  target: %s\n", finding.Target); err != nil {
				return err
			}
			if finding.Evidence != "" {
				if _, err := fmt.Fprintf(writer, "  evidence: %s\n", finding.Evidence); err != nil {
					return err
				}
			}
			if finding.Remediation != "" {
				if _, err := fmt.Fprintf(writer, "  remediation: %s\n", finding.Remediation); err != nil {
					return err
				}
			}
			if len(finding.Tags) > 0 {
				sortedTags := append([]string(nil), finding.Tags...)
				sort.Strings(sortedTags)
				if _, err := fmt.Fprintf(writer, "  tags: %s\n", strings.Join(sortedTags, ", ")); err != nil {
					return err
				}
			}
			if idx < len(group.Findings)-1 {
				if _, err := fmt.Fprintln(writer, ""); err != nil {
					return err
				}
			}
		}
		if gi < len(groups)-1 {
			if _, err := fmt.Fprintln(writer, ""); err != nil {
				return err
			}
		}
	}

	return nil
}

func writeTextSummary(writer io.Writer, summary Summary) error {
	if _, err := fmt.Fprintf(writer, "Total findings: %d\n", summary.Total); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(writer, "By severity:"); err != nil {
		return err
	}
	for _, sev := range model.SeverityOrderDesc() {
		if _, err := fmt.Fprintf(writer, "- %s: %d\n", sev, summary.BySeverity[sev]); err != nil {
			return err
		}
	}
	if len(summary.TopIssues) > 0 {
		if _, err := fmt.Fprintln(writer, "Top issues:"); err != nil {
			return err
		}
		for _, issue := range summary.TopIssues {
			if _, err := fmt.Fprintf(writer, "- %s: %d\n", issue.ID, issue.Count); err != nil {
				return err
			}
		}
	}
	return nil
}

func groupHeading(groupBy, key string) string {
	if key == "" {
		return "Findings"
	}
	switch strings.ToLower(strings.TrimSpace(groupBy)) {
	case "source":
		return "Source: " + key
	case "severity":
		return "Severity: " + key
	case "target":
		return "Target: " + key
	default:
		return key
	}
}
