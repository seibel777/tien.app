package model

import "strings"

type Severity string

type Confidence string

type Source string

type Category string

const (
	SeverityInfo Severity = "info"
	SeverityLow  Severity = "low"
	SeverityMed  Severity = "med"
	SeverityHigh Severity = "high"
	SeverityCrit Severity = "crit"
)

const (
	ConfidenceLow  Confidence = "low"
	ConfidenceMed  Confidence = "med"
	ConfidenceHigh Confidence = "high"
)

const (
	SourceRepo Source = "repo"
	SourceURL  Source = "url"
)

const (
	CategorySecrets     Category = "secrets"
	CategoryDeps        Category = "deps"
	CategorySAST        Category = "sast"
	CategoryTLS         Category = "tls"
	CategoryHeaders     Category = "headers"
	CategoryCookies     Category = "cookies"
	CategoryCORS        Category = "cors"
	CategorySecurityTxt Category = "securitytxt"
	CategoryMixed       Category = "mixed_content"
	CategoryOther       Category = "other"
)

var severityOrderDesc = []Severity{
	SeverityCrit,
	SeverityHigh,
	SeverityMed,
	SeverityLow,
	SeverityInfo,
}

var confidenceOrderDesc = []Confidence{
	ConfidenceHigh,
	ConfidenceMed,
	ConfidenceLow,
}

func ParseSeverity(value string) (Severity, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch Severity(value) {
	case SeverityInfo, SeverityLow, SeverityMed, SeverityHigh, SeverityCrit:
		return Severity(value), true
	default:
		return "", false
	}
}

func ParseConfidence(value string) (Confidence, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch Confidence(value) {
	case ConfidenceLow, ConfidenceMed, ConfidenceHigh:
		return Confidence(value), true
	default:
		return "", false
	}
}

func ParseSource(value string) (Source, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch Source(value) {
	case SourceRepo, SourceURL:
		return Source(value), true
	default:
		return "", false
	}
}

func ParseCategory(value string) (Category, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch Category(value) {
	case CategorySecrets, CategoryDeps, CategorySAST, CategoryTLS, CategoryHeaders, CategoryCookies, CategoryCORS, CategorySecurityTxt, CategoryMixed, CategoryOther:
		return Category(value), true
	default:
		return "", false
	}
}

func SeverityRank(value Severity) int {
	for idx, severity := range severityOrderDesc {
		if value == severity {
			return len(severityOrderDesc) - idx
		}
	}
	return 0
}

func ConfidenceRank(value Confidence) int {
	for idx, confidence := range confidenceOrderDesc {
		if value == confidence {
			return len(confidenceOrderDesc) - idx
		}
	}
	return 0
}

func SeverityOrderDesc() []Severity {
	return append([]Severity(nil), severityOrderDesc...)
}

func ConfidenceOrderDesc() []Confidence {
	return append([]Confidence(nil), confidenceOrderDesc...)
}
