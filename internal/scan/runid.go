package scan

import "github.com/seibel777/tien.app/pkg/model"

func AssignRunID(findings []model.Finding, runID string) {
	if runID == "" {
		return
	}
	for i := range findings {
		findings[i].RunID = runID
	}
}
