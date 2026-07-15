package report

import (
	"strings"

	"github.com/seibel777/tien.app/pkg/model"
)

type ReportOptions struct {
	MinSeverity model.Severity
	OnlyTags    []string
	GroupBy     string
	TopN        int
}

func NormalizeOptions(opts ReportOptions) ReportOptions {
	if opts.MinSeverity == "" {
		opts.MinSeverity = model.SeverityInfo
	}
	if opts.TopN <= 0 {
		opts.TopN = 5
	}
	group := strings.ToLower(strings.TrimSpace(opts.GroupBy))
	if group == "" {
		group = "none"
	}
	opts.GroupBy = group

	if len(opts.OnlyTags) > 0 {
		normalized := make([]string, 0, len(opts.OnlyTags))
		for _, tag := range opts.OnlyTags {
			trimmed := strings.ToLower(strings.TrimSpace(tag))
			if trimmed != "" {
				normalized = append(normalized, trimmed)
			}
		}
		opts.OnlyTags = normalized
	}
	return opts
}
