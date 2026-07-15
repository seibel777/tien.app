package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

type Finding struct {
	ID          string            `json:"id"`
	Source      Source            `json:"source"`
	Category    Category          `json:"category"`
	Target      string            `json:"target"`
	Severity    Severity          `json:"severity"`
	Confidence  Confidence        `json:"confidence"`
	Title       string            `json:"title"`
	Description string            `json:"description,omitempty"`
	Evidence    string            `json:"evidence,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Fingerprint string            `json:"fingerprint"`
	Timestamp   time.Time         `json:"timestamp"`
	RunID       string            `json:"run_id,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

func (f *Finding) Normalize() {
	f.ID = strings.TrimSpace(f.ID)
	f.Target = strings.TrimSpace(f.Target)
	f.Title = strings.TrimSpace(f.Title)
	if f.Severity == "" {
		f.Severity = SeverityInfo
	}
	if f.Confidence == "" {
		f.Confidence = ConfidenceLow
	}
	if f.Category == "" {
		f.Category = CategoryOther
	}
	if f.Fingerprint == "" {
		f.Fingerprint = ComputeFingerprint(*f)
	}
}

func ComputeFingerprint(f Finding) string {
	parts := []string{
		normalizeFingerprintPart(string(f.Source)),
		normalizeFingerprintPart(string(f.Category)),
		normalizeFingerprintPart(f.ID),
		normalizeFingerprintPart(f.Target),
		normalizeFingerprintPart(f.Title),
	}
	fingerprintInput := strings.Join(parts, "\n")
	sum := sha256.Sum256([]byte(fingerprintInput))
	return hex.EncodeToString(sum[:])
}

func normalizeFingerprintPart(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}
