package diff

import (
	"sort"

	"github.com/seibel777/tien.app/pkg/model"
)

type Result struct {
	New     []model.Finding
	Fixed   []model.Finding
	Changed []ChangedFinding
}

type ChangedFinding struct {
	Old model.Finding
	New model.Finding
}

func Compare(oldFindings, newFindings []model.Finding) Result {
	oldMap := make(map[string]model.Finding)
	newMap := make(map[string]model.Finding)

	for _, finding := range oldFindings {
		fingerprint := fingerprintForFinding(finding)
		oldMap[fingerprint] = finding
	}
	for _, finding := range newFindings {
		fingerprint := fingerprintForFinding(finding)
		newMap[fingerprint] = finding
	}

	var result Result

	for fingerprint, newFinding := range newMap {
		oldFinding, exists := oldMap[fingerprint]
		if !exists {
			result.New = append(result.New, newFinding)
			continue
		}
		if changedSeverity(oldFinding, newFinding) || changedConfidence(oldFinding, newFinding) {
			result.Changed = append(result.Changed, ChangedFinding{Old: oldFinding, New: newFinding})
		}
	}

	for fingerprint, oldFinding := range oldMap {
		if _, exists := newMap[fingerprint]; !exists {
			result.Fixed = append(result.Fixed, oldFinding)
		}
	}

	model.SortFindings(result.New)
	model.SortFindings(result.Fixed)
	sortChanged(result.Changed)
	return result
}

func fingerprintForFinding(finding model.Finding) string {
	if finding.Fingerprint != "" {
		return finding.Fingerprint
	}
	return model.ComputeFingerprint(finding)
}

func changedSeverity(oldFinding, newFinding model.Finding) bool {
	oldSeverity := oldFinding.Severity
	newSeverity := newFinding.Severity
	if oldSeverity == "" {
		oldSeverity = model.SeverityInfo
	}
	if newSeverity == "" {
		newSeverity = model.SeverityInfo
	}
	return oldSeverity != newSeverity
}

func changedConfidence(oldFinding, newFinding model.Finding) bool {
	oldConfidence := oldFinding.Confidence
	newConfidence := newFinding.Confidence
	if oldConfidence == "" {
		oldConfidence = model.ConfidenceLow
	}
	if newConfidence == "" {
		newConfidence = model.ConfidenceLow
	}
	return oldConfidence != newConfidence
}

func sortChanged(changes []ChangedFinding) {
	if len(changes) == 0 {
		return
	}
	sort.SliceStable(changes, func(i, j int) bool {
		return model.CompareFindings(changes[i].New, changes[j].New) < 0
	})
}
