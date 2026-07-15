package report

import (
	"encoding/json"
	"io"

	"github.com/seibel777/tien.app/pkg/model"
)

type JSONReport struct {
	Summary  Summary         `json:"summary"`
	Findings []model.Finding `json:"findings"`
}

func WriteJSONReport(writer io.Writer, findings []model.Finding, opts ReportOptions) error {
	filtered := FilterFindings(findings, opts)
	opts = NormalizeOptions(opts)
	report := JSONReport{
		Summary:  BuildSummary(filtered, opts.TopN),
		Findings: filtered,
	}
	enc := json.NewEncoder(writer)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
