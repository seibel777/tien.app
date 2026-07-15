package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/metrics"
	"github.com/seibel777/tien.app/internal/plugins"
	"github.com/seibel777/tien.app/pkg/model"
)

const (
	defaultTimeoutMS      = 8000
	defaultMaxTargetMS    = 15000
	defaultMaxBodyKB      = 256
	defaultConcurrency    = 10
	defaultRetryAttempts  = 2
	defaultRetryBackoffMS = 200
	defaultMaxRedirects   = 5
)

var ErrURLAuthorization = errors.New("URL authorization denied")

var blockedOutboundPrefixes = []netip.Prefix{
	// IPv4 special-purpose, documentation, benchmark, multicast, and reserved space.
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	// IPv6 translation, discard, protocol-assignment, documentation, 6to4, local, and multicast space.
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

type urlTarget struct {
	Raw        string
	URL        *url.URL
	Normalized string
}

type responseData struct {
	URL         *url.URL
	Headers     http.Header
	TLS         *tls.ConnectionState
	StatusCode  int
	Method      string
	Body        []byte
	NotModified bool
}

type scanError struct {
	Target string
	Err    error
}

func ScanURLs(ctx context.Context, targets []string, cfg app.Config, collector *metrics.Collector) ([]model.Finding, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("no URL targets")
	}

	urlCfg := effectiveURLConfig(cfg.URL)
	client, authorizationExpiry, err := authorizeURLTargets(ctx, targets, cfg, urlCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: authorization preflight failed: %w", ErrURLAuthorization, err)
	}
	if !authorizationExpiry.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, authorizationExpiry)
		defer cancel()
	}
	scanTime := time.Now().UTC()
	cacheState, cachePath := loadURLCache(cfg)
	if collector != nil {
		collector.Start(len(targets))
	}

	jobs := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var findings []model.Finding
	var errs []scanError

	worker := func() {
		defer wg.Done()
		for raw := range jobs {
			if ctx.Err() != nil {
				return
			}
			result, err := scanTarget(ctx, raw, cfg, urlCfg, client, scanTime, cacheState)
			if collector != nil {
				if err != nil {
					collector.IncErrors()
				}
				collector.AddFindings(result)
				collector.MarkTargetDone()
			}
			mu.Lock()
			if err != nil {
				errs = append(errs, scanError{Target: raw, Err: err})
			}
			findings = append(findings, result...)
			mu.Unlock()
		}
	}

	concurrency := urlCfg.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go worker()
	}

sendLoop:
	for _, target := range targets {
		select {
		case <-ctx.Done():
			break sendLoop
		case jobs <- target:
		}
	}
	close(jobs)
	wg.Wait()

	prePluginErr := authorizationContextError(ctx.Err(), authorizationExpiry, time.Now().UTC())
	if prePluginErr == nil {
		pluginFindings, pluginErr := plugins.RunURLPlugins(ctx, targets, cfg, scanTime)
		if pluginErr != nil {
			errs = append(errs, scanError{Target: "plugins", Err: pluginErr})
		}
		if len(pluginFindings) > 0 {
			if collector != nil {
				collector.AddFindings(pluginFindings)
			}
			findings = append(findings, pluginFindings...)
		}
	}
	executionErr := authorizationContextError(ctx.Err(), authorizationExpiry, time.Now().UTC())

	model.SortFindings(findings)
	if executionErr == nil && cacheState != nil && cacheState.dirty {
		_ = saveURLCache(cachePath, cacheState)
	}
	if collector != nil {
		collector.MarkComplete()
	}

	if len(errs) > 0 {
		err := summarizeScanErrors(errs)
		if executionErr != nil {
			return findings, errors.Join(err, executionErr)
		}
		return findings, err
	}
	if executionErr != nil {
		return findings, executionErr
	}
	return findings, nil
}

func authorizationContextError(ctxErr error, expiresAt, now time.Time) error {
	if expiresAt.IsZero() || now.Before(expiresAt) {
		return ctxErr
	}
	if ctxErr == nil {
		ctxErr = context.DeadlineExceeded
	}
	return errors.Join(
		ErrURLAuthorization,
		fmt.Errorf("URL authorization expired during scan at %s: %w", expiresAt.UTC().Format(time.RFC3339Nano), ctxErr),
	)
}

func scanTarget(ctx context.Context, raw string, cfg app.Config, urlCfg app.URLConfig, client *http.Client, scanTime time.Time, cacheState *urlCacheState) ([]model.Finding, error) {
	target, err := parseURLTarget(raw)
	if err != nil {
		return nil, err
	}
	targetCtx := ctx
	if urlCfg.MaxTargetMS > 0 {
		var cancel context.CancelFunc
		targetCtx, cancel = context.WithTimeout(ctx, time.Duration(urlCfg.MaxTargetMS)*time.Millisecond)
		defer cancel()
	}
	needsBody := cfg.URL.Checks.MixedContent
	cacheHeaders, cachedEntry, cacheKey := cacheHeadersForTarget(target, cacheState)
	resp, err := fetchTarget(targetCtx, client, target, urlCfg, needsBody, cacheHeaders)
	if err != nil {
		return []model.Finding{fetchErrorFinding(target.Normalized, err, scanTime)}, nil
	}
	if resp.NotModified && cachedEntry != nil && len(cachedEntry.Findings) > 0 {
		cachedFindings := cloneFindings(cachedEntry.Findings)
		applyTimestamp(cachedFindings, scanTime)
		touchURLCache(cacheState, cacheKey, cachedEntry, scanTime)
		return cachedFindings, nil
	}

	var findings []model.Finding
	if cfg.URL.Checks.TLS {
		findings = append(findings, checkTLS(target, resp, scanTime)...)
	}
	if cfg.URL.Checks.Headers {
		findings = append(findings, checkHeaders(target, resp, scanTime)...)
	}
	if cfg.URL.Checks.Cookies {
		findings = append(findings, checkCookies(target, resp, scanTime)...)
	}
	if cfg.URL.Checks.CORS {
		findings = append(findings, checkCORS(target, resp, scanTime)...)
	}
	if cfg.URL.Checks.SecurityTxt {
		findings = append(findings, checkSecurityTxt(targetCtx, client, target, resp, scanTime, urlCfg)...)
	}
	if cfg.URL.Checks.MixedContent {
		findings = append(findings, checkMixedContent(target, resp, scanTime)...)
	}
	updateURLCache(cacheState, cacheKey, cachedEntry, resp, findings, scanTime)
	return findings, nil
}

func parseURLTarget(raw string) (urlTarget, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return urlTarget{}, fmt.Errorf("empty URL target")
	}
	parsed, err := url.Parse(cleaned)
	if err != nil {
		return urlTarget{}, fmt.Errorf("invalid URL target")
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return urlTarget{}, fmt.Errorf("invalid URL target: scheme and host required")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return urlTarget{}, fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
	}
	if parsed.User != nil {
		return urlTarget{}, fmt.Errorf("URL targets must not contain credentials")
	}
	if parsed.Fragment != "" {
		return urlTarget{}, fmt.Errorf("URL targets must not contain fragments")
	}

	normalized := normalizeURL(parsed)
	return urlTarget{Raw: cleaned, URL: parsed, Normalized: normalized}, nil
}

func effectiveURLConfig(cfg app.URLConfig) app.URLConfig {
	if cfg.TimeoutMS <= 0 {
		cfg.TimeoutMS = defaultTimeoutMS
	}
	if cfg.MaxTargetMS <= 0 {
		cfg.MaxTargetMS = defaultMaxTargetMS
	}
	if cfg.MaxBodyKB <= 0 {
		cfg.MaxBodyKB = defaultMaxBodyKB
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = defaultConcurrency
	}
	if cfg.MaxRedirects <= 0 {
		cfg.MaxRedirects = defaultMaxRedirects
	}
	if cfg.Retry.MaxAttempts <= 0 {
		cfg.Retry.MaxAttempts = defaultRetryAttempts
	}
	if cfg.Retry.BackoffMS < 0 {
		cfg.Retry.BackoffMS = defaultRetryBackoffMS
	}
	return cfg
}

func newHTTPClient(cfg app.URLConfig, safety app.SafetyConfig, pinnedSets ...map[string][]net.IPAddr) *http.Client {
	var pinned map[string][]net.IPAddr
	if len(pinnedSets) > 0 {
		pinned = pinnedSets[0]
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = safeDialContext(safety, time.Duration(cfg.TimeoutMS)*time.Millisecond, pinned)
	client := &http.Client{
		Timeout:   time.Duration(cfg.TimeoutMS) * time.Millisecond,
		Transport: transport,
	}
	if cfg.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("stopped after the configured maximum of %d redirects", cfg.MaxRedirects)
			}
			if len(via) > 0 && !sameURLOrigin(via[0].URL, req.URL) {
				return fmt.Errorf(
					"redirect to unverified origin %q blocked (original origin %q)",
					urlOrigin(req.URL),
					urlOrigin(via[0].URL),
				)
			}
			return nil
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

func sameURLOrigin(left, right *url.URL) bool {
	if left == nil || right == nil {
		return false
	}
	return urlOrigin(left) == urlOrigin(right)
}

func urlOrigin(value *url.URL) string {
	if value == nil {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(value.Scheme))
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value.Hostname())), ".")
	port := value.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func safeDialContext(safety app.SafetyConfig, timeout time.Duration, pinned map[string][]net.IPAddr) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("parse outbound address: %w", err)
		}
		normalizedHost := normalizedNetworkHost(host)
		addresses, pinnedHost := pinned[normalizedHost]
		if pinned != nil && !pinnedHost {
			return nil, fmt.Errorf("outbound host %s was not pinned during authorization preflight", host)
		}
		if !pinnedHost {
			addresses, err = resolveAllowedAddresses(ctx, host, safety)
			if err != nil {
				return nil, err
			}
		}
		var lastErr error
		for _, resolved := range addresses {
			connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(resolved.IP.String(), port))
			if err == nil {
				return connection, nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("connect to authorized host %s: %w", host, lastErr)
	}
}

func normalizedNetworkHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func resolveAllowedAddresses(ctx context.Context, host string, safety app.SafetyConfig) ([]net.IPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		if blockedOutboundIP(ip) && !literalPrivateTargetAllowed(host, safety) {
			return nil, fmt.Errorf("outbound connection to non-public IP %s is blocked", ip)
		}
		return []net.IPAddr{{IP: ip}}, nil
	}

	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve outbound host %s: %w", host, err)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("outbound host %s resolved to no addresses", host)
	}
	for _, address := range addresses {
		if !outboundIPAllowed(address.IP, host, safety) {
			return nil, fmt.Errorf("outbound host %s resolves to blocked IP %s", host, address.IP)
		}
	}
	return addresses, nil
}

func outboundIPAllowed(ip net.IP, host string, safety app.SafetyConfig) bool {
	if app.IsLocalhost(normalizedNetworkHost(host)) {
		return ip.IsLoopback() && safety.AllowLocalhostWithoutProof
	}
	if !blockedOutboundIP(ip) {
		return true
	}
	if ip.IsLoopback() {
		return app.IsLocalhost(host) && safety.AllowLocalhostWithoutProof
	}
	return ip.IsPrivate() && app.ResolvedPrivateHostAllowed(host, safety)
}

func literalPrivateTargetAllowed(host string, safety app.SafetyConfig) bool {
	if app.IsLocalhost(host) {
		return safety.AllowLocalhostWithoutProof
	}
	return app.IsPrivateIP(host) && safety.AllowPrivateIPsWithoutProof
}

func blockedOutboundIP(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return true
	}
	for _, prefix := range blockedOutboundPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func fetchTarget(ctx context.Context, client *http.Client, target urlTarget, cfg app.URLConfig, needsBody bool, headers http.Header) (responseData, error) {
	urlCfg := effectiveURLConfig(cfg)
	var resp *http.Response
	var method string
	var body []byte
	var err error

	if needsBody {
		resp, body, err = doRequest(ctx, client, http.MethodGet, target.URL, urlCfg.MaxBodyKB, headers, urlCfg.Retry)
		method = http.MethodGet
	} else {
		resp, method, body, err = doRequestPreferHead(ctx, client, target.URL, urlCfg.MaxBodyKB, headers, urlCfg.Retry)
	}
	if err != nil {
		return responseData{}, err
	}
	return responseData{
		URL:         resp.Request.URL,
		Headers:     resp.Header.Clone(),
		TLS:         resp.TLS,
		StatusCode:  resp.StatusCode,
		Method:      method,
		Body:        body,
		NotModified: resp.StatusCode == http.StatusNotModified,
	}, nil
}

func doRequestPreferHead(ctx context.Context, client *http.Client, target *url.URL, maxBodyKB int, headers http.Header, retry app.RetryConfig) (*http.Response, string, []byte, error) {
	resp, _, err := doRequest(ctx, client, http.MethodHead, target, 0, headers, retry)
	if err == nil {
		switch resp.StatusCode {
		case http.StatusMethodNotAllowed, http.StatusNotImplemented:
			// fallback to GET
		default:
			return resp, http.MethodHead, nil, nil
		}
	}

	resp, body, err := doRequest(ctx, client, http.MethodGet, target, maxBodyKB, headers, retry)
	if err != nil {
		return nil, "", nil, err
	}
	return resp, http.MethodGet, body, nil
}

func doRequest(ctx context.Context, client *http.Client, method string, target *url.URL, maxBodyKB int, headers http.Header, retry app.RetryConfig) (*http.Response, []byte, error) {
	attempts := retry.MaxAttempts
	if attempts <= 0 {
		attempts = 1
	}
	baseDelay := time.Duration(retry.BackoffMS) * time.Millisecond
	var lastErr error

	for attempt := 1; attempt <= attempts; attempt++ {
		resp, body, err := doRequestOnce(ctx, client, method, target, maxBodyKB, headers)
		if err == nil {
			return resp, body, nil
		}
		lastErr = err
		if attempt >= attempts || !shouldRetry(ctx, err) {
			break
		}
		if baseDelay > 0 {
			delay := baseDelay * time.Duration(1<<(attempt-1))
			if err := sleepWithContext(ctx, delay); err != nil {
				return nil, nil, err
			}
		}
	}
	return nil, nil, lastErr
}

func doRequestOnce(ctx context.Context, client *http.Client, method string, target *url.URL, maxBodyKB int, headers http.Header) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	if headers != nil {
		for key, values := range headers {
			for _, value := range values {
				req.Header.Add(key, value)
			}
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	var body []byte
	if method == http.MethodGet && maxBodyKB > 0 {
		body, err = readBodyLimited(resp.Body, maxBodyKB)
		if err != nil {
			return nil, nil, err
		}
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}

	return resp, body, nil
}

func shouldRetry(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout() || netErr.Temporary()
	}
	return false
}

func sleepWithContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func readBodyLimited(reader io.Reader, maxBodyKB int) ([]byte, error) {
	if maxBodyKB <= 0 {
		return nil, nil
	}
	limit := int64(maxBodyKB) * 1024
	return io.ReadAll(io.LimitReader(reader, limit))
}

func normalizeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port != "" && !isDefaultPort(scheme, port) {
		host = host + ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, path)
}

func isDefaultPort(scheme, port string) bool {
	switch scheme {
	case "http":
		return port == "80"
	case "https":
		return port == "443"
	default:
		return false
	}
}

func summarizeScanErrors(errs []scanError) error {
	if len(errs) == 1 {
		return fmt.Errorf("target %s: %v", errs[0].Target, errs[0].Err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d targets failed:\n", len(errs))
	limit := len(errs)
	if limit > 5 {
		limit = 5
	}
	for i := 0; i < limit; i++ {
		fmt.Fprintf(&b, "- %s: %v\n", errs[i].Target, errs[i].Err)
	}
	if len(errs) > limit {
		fmt.Fprintf(&b, "...and %d more", len(errs)-limit)
	}
	return errors.New(strings.TrimSpace(b.String()))
}

func fetchErrorFinding(target string, err error, scanTime time.Time) model.Finding {
	return makeFinding(
		"url.fetch.error",
		model.CategoryOther,
		model.SeverityInfo,
		model.ConfidenceLow,
		target,
		"Request failed",
		"Failed to fetch target with passive HTTP checks.",
		err.Error(),
		"Confirm the host is reachable and try again.",
		scanTime,
	)
}
