package scan

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

const (
	certExpiryWarningDays = 30
)

func checkTLS(target urlTarget, resp responseData, scanTime time.Time) []model.Finding {
	finalTarget := target.Normalized
	scheme := schemeFromResponse(resp, target)
	if resp.URL != nil {
		finalTarget = normalizeURL(resp.URL)
	}

	var findings []model.Finding
	if scheme != "https" {
		findings = append(findings, makeFinding(
			"url.tls.not_https",
			model.CategoryTLS,
			model.SeverityMed,
			model.ConfidenceHigh,
			finalTarget,
			"HTTPS not enabled",
			"The target did not negotiate HTTPS.",
			fmt.Sprintf("scheme=%s", scheme),
			"Serve the site over HTTPS and redirect HTTP to HTTPS.",
			scanTime,
		))
		return findings
	}

	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return findings
	}

	cert := resp.TLS.PeerCertificates[0]
	if scanTime.After(cert.NotAfter) {
		findings = append(findings, makeFinding(
			"url.tls.cert_expired",
			model.CategoryTLS,
			model.SeverityHigh,
			model.ConfidenceHigh,
			finalTarget,
			"TLS certificate expired",
			"The TLS certificate has expired.",
			fmt.Sprintf("expired_on=%s", cert.NotAfter.Format(time.RFC3339)),
			"Renew the TLS certificate and deploy it on the server.",
			scanTime,
		))
		return findings
	}

	if cert.NotAfter.Sub(scanTime) <= certExpiryWarningDays*24*time.Hour {
		findings = append(findings, makeFinding(
			"url.tls.cert_expiring_soon",
			model.CategoryTLS,
			model.SeverityLow,
			model.ConfidenceHigh,
			finalTarget,
			"TLS certificate expiring soon",
			"The TLS certificate expires soon.",
			fmt.Sprintf("expires_on=%s", cert.NotAfter.Format(time.RFC3339)),
			"Schedule a certificate renewal to avoid downtime.",
			scanTime,
		))
	}

	return findings
}

func checkHeaders(target urlTarget, resp responseData, scanTime time.Time) []model.Finding {
	finalTarget := target.Normalized
	if resp.URL != nil {
		finalTarget = normalizeURL(resp.URL)
	}

	headers := resp.Headers
	var findings []model.Finding

	if schemeFromResponse(resp, target) == "https" && headerMissing(headers, "Strict-Transport-Security") {
		findings = append(findings, missingHeaderFinding(
			finalTarget,
			"Strict-Transport-Security",
			"url.headers.hsts_missing",
			"HSTS header missing",
			model.SeverityLow,
			"Enable HSTS to prevent protocol downgrade attacks.",
			scanTime,
		))
	}
	if headerMissing(headers, "Content-Security-Policy") {
		findings = append(findings, missingHeaderFinding(
			finalTarget,
			"Content-Security-Policy",
			"url.headers.csp_missing",
			"Content Security Policy missing",
			model.SeverityLow,
			"Define a CSP to reduce XSS and injection risk.",
			scanTime,
		))
	}
	if headerMissing(headers, "X-Content-Type-Options") {
		findings = append(findings, missingHeaderFinding(
			finalTarget,
			"X-Content-Type-Options",
			"url.headers.xcto_missing",
			"X-Content-Type-Options missing",
			model.SeverityInfo,
			"Set X-Content-Type-Options: nosniff to reduce MIME confusion.",
			scanTime,
		))
	}
	if headerMissing(headers, "X-Frame-Options") {
		findings = append(findings, missingHeaderFinding(
			finalTarget,
			"X-Frame-Options",
			"url.headers.xfo_missing",
			"X-Frame-Options missing",
			model.SeverityLow,
			"Set X-Frame-Options or frame-ancestors to prevent clickjacking.",
			scanTime,
		))
	}
	if headerMissing(headers, "Referrer-Policy") {
		findings = append(findings, missingHeaderFinding(
			finalTarget,
			"Referrer-Policy",
			"url.headers.referrer_policy_missing",
			"Referrer-Policy missing",
			model.SeverityInfo,
			"Set Referrer-Policy to control referrer leakage.",
			scanTime,
		))
	}
	if headerMissing(headers, "Permissions-Policy") {
		findings = append(findings, missingHeaderFinding(
			finalTarget,
			"Permissions-Policy",
			"url.headers.permissions_policy_missing",
			"Permissions-Policy missing",
			model.SeverityInfo,
			"Define Permissions-Policy to limit powerful browser features.",
			scanTime,
		))
	}

	return findings
}

func missingHeaderFinding(target, header, id, title string, severity model.Severity, remediation string, scanTime time.Time) model.Finding {
	return makeFinding(
		id,
		model.CategoryHeaders,
		severity,
		model.ConfidenceMed,
		target,
		title,
		fmt.Sprintf("Response is missing the %s header.", header),
		fmt.Sprintf("missing header: %s", header),
		remediation,
		scanTime,
	)
}

func headerMissing(headers http.Header, name string) bool {
	if headers == nil {
		return true
	}
	return strings.TrimSpace(headers.Get(name)) == ""
}

func schemeFromResponse(resp responseData, target urlTarget) string {
	if resp.URL != nil {
		return strings.ToLower(resp.URL.Scheme)
	}
	if target.URL != nil {
		return strings.ToLower(target.URL.Scheme)
	}
	return ""
}

func makeFinding(id string, category model.Category, severity model.Severity, confidence model.Confidence, target, title, description, evidence, remediation string, scanTime time.Time) model.Finding {
	finding := model.Finding{
		ID:          id,
		Source:      model.SourceURL,
		Category:    category,
		Target:      target,
		Severity:    severity,
		Confidence:  confidence,
		Title:       title,
		Description: description,
		Evidence:    evidence,
		Remediation: remediation,
		Timestamp:   scanTime,
	}
	finding.Normalize()
	return finding
}
