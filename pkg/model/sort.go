package model

import (
	"sort"
	"strings"
)

func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		return CompareFindings(findings[i], findings[j]) < 0
	})
}

func CompareFindings(a, b Finding) int {
	if cmp := compareSource(a.Source, b.Source); cmp != 0 {
		return cmp
	}
	if cmp := compareSeverity(a.Severity, b.Severity); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.ID, b.ID); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.Target, b.Target); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.Fingerprint, b.Fingerprint); cmp != 0 {
		return cmp
	}
	return strings.Compare(a.Title, b.Title)
}

func compareSource(a, b Source) int {
	return compareOrdered(string(a), string(b), []string{string(SourceRepo), string(SourceURL)})
}

func compareSeverity(a, b Severity) int {
	rankA := SeverityRank(a)
	rankB := SeverityRank(b)
	if rankA == rankB {
		return 0
	}
	if rankA > rankB {
		return -1
	}
	return 1
}

func compareOrdered(a, b string, order []string) int {
	if a == b {
		return 0
	}
	idxA := orderedIndex(a, order)
	idxB := orderedIndex(b, order)
	if idxA == idxB {
		return strings.Compare(a, b)
	}
	if idxA < idxB {
		return -1
	}
	return 1
}

func orderedIndex(value string, order []string) int {
	for idx, candidate := range order {
		if value == candidate {
			return idx
		}
	}
	return len(order)
}
