package scan

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/pkg/model"
)

const (
	securityTxtPath        = "/.well-known/security.txt"
	securityTxtBodyLimitKB = 32
	mixedContentSnippetLen = 120
)

func checkCookies(target urlTarget, resp responseData, scanTime time.Time) []model.Finding {
	if resp.Headers == nil {
		return nil
	}

	finalTarget := target.Normalized
	if resp.URL != nil {
		finalTarget = normalizeURL(resp.URL)
	}

	cookies := (&http.Response{Header: resp.Headers}).Cookies()
	if len(cookies) == 0 {
		return nil
	}

	scheme := schemeFromResponse(resp, target)
	var findings []model.Finding
	for _, cookie := range cookies {
		name := cookie.Name
		if name == "" {
			name = "(unnamed)"
		}

		if scheme == "https" && !cookie.Secure {
			findings = append(findings, makeFinding(
				"url.cookies.secure_missing",
				model.CategoryCookies,
				model.SeverityMed,
				model.ConfidenceMed,
				finalTarget,
				"Cookie without Secure flag",
				"A cookie was set without the Secure flag on an HTTPS response.",
				fmt.Sprintf("cookie=%s missing Secure", name),
				"Set the Secure attribute on cookies used over HTTPS.",
				scanTime,
			))
		}

		if !cookie.HttpOnly {
			findings = append(findings, makeFinding(
				"url.cookies.httponly_missing",
				model.CategoryCookies,
				model.SeverityLow,
				model.ConfidenceMed,
				finalTarget,
				"Cookie without HttpOnly flag",
				"A cookie was set without the HttpOnly flag.",
				fmt.Sprintf("cookie=%s missing HttpOnly", name),
				"Set the HttpOnly attribute to reduce exposure to client-side scripts.",
				scanTime,
			))
		}

		if cookie.SameSite == http.SameSiteDefaultMode {
			findings = append(findings, makeFinding(
				"url.cookies.samesite_missing",
				model.CategoryCookies,
				model.SeverityInfo,
				model.ConfidenceMed,
				finalTarget,
				"Cookie without SameSite attribute",
				"A cookie was set without an explicit SameSite attribute.",
				fmt.Sprintf("cookie=%s missing SameSite", name),
				"Set SameSite to Lax or Strict where possible.",
				scanTime,
			))
		}

		if cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			findings = append(findings, makeFinding(
				"url.cookies.samesite_none_without_secure",
				model.CategoryCookies,
				model.SeverityMed,
				model.ConfidenceHigh,
				finalTarget,
				"SameSite=None without Secure",
				"Cookies with SameSite=None must also include the Secure attribute.",
				fmt.Sprintf("cookie=%s SameSite=None without Secure", name),
				"Add Secure or change SameSite to Lax/Strict.",
				scanTime,
			))
		}
	}

	return findings
}

func checkCORS(target urlTarget, resp responseData, scanTime time.Time) []model.Finding {
	finalTarget := target.Normalized
	if resp.URL != nil {
		finalTarget = normalizeURL(resp.URL)
	}

	origin := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Origin"))
	if origin == "" {
		return nil
	}
	credentials := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Credentials"))
	credentialsEnabled := strings.EqualFold(credentials, "true")

	permissive, reason := isPermissiveOrigin(origin)
	if !permissive {
		return nil
	}

	id := "url.cors.permissive_origin"
	title := "Permissive CORS origin"
	severity := model.SeverityLow
	if credentialsEnabled {
		id = "url.cors.wildcard_with_credentials"
		title = "CORS wildcard with credentials"
		severity = model.SeverityHigh
	}

	evidence := fmt.Sprintf("acao=%s, acac=%s", origin, credentials)
	description := fmt.Sprintf("Response sets Access-Control-Allow-Origin to a permissive value (%s).", reason)
	remediation := "Restrict Access-Control-Allow-Origin to trusted origins and avoid wildcard with credentials."
	return []model.Finding{makeFinding(
		id,
		model.CategoryCORS,
		severity,
		model.ConfidenceMed,
		finalTarget,
		title,
		description,
		evidence,
		remediation,
		scanTime,
	)}
}

func checkSecurityTxt(ctx context.Context, client *http.Client, target urlTarget, resp responseData, scanTime time.Time, urlCfg app.URLConfig) []model.Finding {
	base := target.URL
	if resp.URL != nil {
		base = resp.URL
	}
	if base == nil {
		return nil
	}

	securityURL := *base
	securityURL.Path = securityTxtPath
	securityURL.RawQuery = ""
	securityURL.Fragment = ""

	securityResp, body, err := doRequest(ctx, client, http.MethodGet, &securityURL, securityTxtBodyLimitKB, nil, urlCfg.Retry)
	if err != nil {
		return nil
	}

	switch securityResp.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		return []model.Finding{makeFinding(
			"url.securitytxt.missing",
			model.CategorySecurityTxt,
			model.SeverityLow,
			model.ConfidenceHigh,
			normalizeURL(&securityURL),
			"security.txt missing",
			"The /.well-known/security.txt file was not found.",
			fmt.Sprintf("status=%d", securityResp.StatusCode),
			"Add a security.txt file to publish security contact details.",
			scanTime,
		)}
	case http.StatusOK:
		// Continue parsing.
	default:
		return nil
	}

	content := string(body)
	if strings.TrimSpace(content) == "" {
		return []model.Finding{makeFinding(
			"url.securitytxt.empty",
			model.CategorySecurityTxt,
			model.SeverityInfo,
			model.ConfidenceHigh,
			normalizeURL(&securityURL),
			"security.txt empty",
			"The /.well-known/security.txt file is empty.",
			"empty body",
			"Populate security.txt with at least a Contact field.",
			scanTime,
		)}
	}

	info := parseSecurityTxt(content)
	if !info.HasContact {
		return []model.Finding{makeFinding(
			"url.securitytxt.missing_contact",
			model.CategorySecurityTxt,
			model.SeverityInfo,
			model.ConfidenceMed,
			normalizeURL(&securityURL),
			"security.txt missing Contact",
			"The security.txt file does not include a Contact field.",
			"missing Contact",
			"Add a Contact field with a security email or URL.",
			scanTime,
		)}
	}

	return nil
}

func checkMixedContent(target urlTarget, resp responseData, scanTime time.Time) []model.Finding {
	if schemeFromResponse(resp, target) != "https" {
		return nil
	}
	if len(resp.Body) == 0 {
		return nil
	}

	finalTarget := target.Normalized
	if resp.URL != nil {
		finalTarget = normalizeURL(resp.URL)
	}

	contentType := strings.ToLower(resp.Headers.Get("Content-Type"))
	if contentType != "" && !strings.Contains(contentType, "text/html") && !strings.Contains(contentType, "application/xhtml") {
		return nil
	}

	body := string(resp.Body)
	lowerBody := strings.ToLower(body)
	idx := strings.Index(lowerBody, "http://")
	if idx == -1 {
		return nil
	}

	snippet := snippetAround(body, idx, mixedContentSnippetLen)
	return []model.Finding{makeFinding(
		"url.mixed_content.http_asset",
		model.CategoryMixed,
		model.SeverityLow,
		model.ConfidenceMed,
		finalTarget,
		"Mixed content references",
		"The HTML response references HTTP resources from an HTTPS page.",
		snippet,
		"Serve all assets over HTTPS and update references to https:// URLs.",
		scanTime,
	)}
}

type securityTxtInfo struct {
	HasContact bool
}

func parseSecurityTxt(content string) securityTxtInfo {
	info := securityTxtInfo{}
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "contact:") {
			info.HasContact = true
		}
	}
	return info
}

func isPermissiveOrigin(origin string) (bool, string) {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return false, ""
	}
	lower := strings.ToLower(trimmed)
	if lower == "*" {
		return true, "wildcard"
	}
	if lower == "null" {
		return true, "null"
	}
	if strings.Contains(lower, "*") {
		return true, "wildcard pattern"
	}
	return false, ""
}

func snippetAround(body string, idx int, maxLen int) string {
	if maxLen <= 0 {
		maxLen = mixedContentSnippetLen
	}
	start := idx - maxLen/3
	if start < 0 {
		start = 0
	}
	end := start + maxLen
	if end > len(body) {
		end = len(body)
	}
	snippet := body[start:end]
	snippet = strings.ReplaceAll(snippet, "\n", " ")
	snippet = strings.ReplaceAll(snippet, "\r", " ")
	snippet = strings.ReplaceAll(snippet, "\t", " ")
	return strings.TrimSpace(snippet)
}
