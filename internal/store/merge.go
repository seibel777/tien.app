package store

import "github.com/seibel777/tien.app/pkg/model"

func MergeFindings(batches ...[]model.Finding) []model.Finding {
	dedup := make(map[string]model.Finding)
	for _, batch := range batches {
		for _, finding := range batch {
			finding.Normalize()
			if finding.Fingerprint == "" {
				finding.Fingerprint = model.ComputeFingerprint(finding)
			}
			if _, exists := dedup[finding.Fingerprint]; exists {
				continue
			}
			dedup[finding.Fingerprint] = finding
		}
	}

	merged := make([]model.Finding, 0, len(dedup))
	for _, finding := range dedup {
		merged = append(merged, finding)
	}
	model.SortFindings(merged)
	return merged
}
