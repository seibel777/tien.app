package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/authorization"
)

func TestFetchTargetRejectsCrossOriginRedirect(t *testing.T) {
	destinationServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}))
	defer destinationServer.Close()

	redirectServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		crossOriginURL := strings.Replace(destinationServer.URL, "127.0.0.1", "localhost", 1)
		http.Redirect(writer, request, crossOriginURL, http.StatusFound)
	}))
	defer redirectServer.Close()

	target, err := parseURLTarget(redirectServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	urlCfg := effectiveURLConfig(app.URLConfig{FollowRedirects: true})
	_, err = fetchTarget(context.Background(), newHTTPClient(urlCfg, localTestSafety()), target, urlCfg, false, nil)
	if err == nil {
		t.Fatal("expected scan redirect to another origin to be rejected")
	}
}

func TestRedirectBudgetCanBeRaisedByOperator(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var step int
		if _, err := fmt.Sscanf(request.URL.Path, "/%d", &step); err != nil {
			http.Error(writer, "invalid step", http.StatusBadRequest)
			return
		}
		if step < 6 {
			http.Redirect(writer, request, fmt.Sprintf("/%d", step+1), http.StatusFound)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	target, err := parseURLTarget(server.URL + "/0")
	if err != nil {
		t.Fatal(err)
	}
	urlCfg := effectiveURLConfig(app.URLConfig{FollowRedirects: true, MaxRedirects: 10})
	if _, err := fetchTarget(context.Background(), newHTTPClient(urlCfg, localTestSafety()), target, urlCfg, false, nil); err != nil {
		t.Fatalf("operator-raised redirect budget should permit the same-origin chain: %v", err)
	}
}

func TestVerifyOwnershipDNSUsesExactHostAndRejectsExpiredGrant(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	grant := mustGrant(t, "app.example.com", now)
	policy := policyForGrant(grant)
	var lookupNames []string
	lookup := func(_ context.Context, name string) ([]string, error) {
		lookupNames = append(lookupNames, name)
		return []string{grant.String()}, nil
	}
	if _, err := verifyOwnershipDNSWithLookup(context.Background(), grant.Host, policy, now.Add(time.Minute), lookup); err != nil {
		t.Fatalf("verify DNS authorization: %v", err)
	}
	if _, err := verifyOwnershipDNSWithLookup(context.Background(), grant.Host, policy, grant.ExpiresAt, lookup); err == nil {
		t.Fatal("expected expired DNS authorization to fail")
	}
	if _, err := verifyOwnershipDNSWithLookup(context.Background(), "other.example.com", policy, now, lookup); err == nil {
		t.Fatal("expected exact-host DNS authorization to reject sibling host")
	}
	if len(lookupNames) < 1 || lookupNames[0] != "_tien-authorization.app.example.com." {
		t.Fatalf("TXT lookup names = %v", lookupNames)
	}
}

func TestScanURLsFailsClosedBeforeWorkersAndPlugins(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "plugin-ran")
	cfg := app.DefaultConfig()
	cfg.Plugins = []app.PluginConfig{{
		Name:    "marker",
		Kind:    "url",
		Command: "/usr/bin/tee",
		Args:    []string{marker},
		Enabled: true,
	}}
	_, err := ScanURLs(context.Background(), []string{
		"http://localhost:1",
		"https://unauthorized.example.com",
	}, cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "authorization preflight") {
		t.Fatalf("expected authorization preflight error, got %v", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("URL plugin ran before every target was authorized: %v", statErr)
	}
}

func TestScanURLsBlocksSpecialDestinationBeforeURLPlugin(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "plugin-ran")
	cfg := app.DefaultConfig()
	cfg.Safety.Proof.Hosts = map[string]string{"169.254.169.254": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}
	cfg.Plugins = []app.PluginConfig{{
		Name:    "marker",
		Kind:    "url",
		Command: "/usr/bin/tee",
		Args:    []string{marker},
		Enabled: true,
	}}
	_, err := ScanURLs(context.Background(), []string{"http://169.254.169.254/latest/meta-data"}, cfg, nil)
	if !errors.Is(err, ErrURLAuthorization) || !strings.Contains(err.Error(), "blocked network destination") {
		t.Fatalf("expected fatal network authorization error, got %v", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("URL plugin ran for a blocked destination: %v", statErr)
	}
}

func TestPublicAuthorizationScopeDoesNotPermitURLPlugins(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "plugin-ran")
	cfg := app.DefaultConfig()
	cfg.Safety.Proof.Hosts = map[string]string{"8.8.8.8": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}
	cfg.Plugins = []app.PluginConfig{{
		Name:    "marker",
		Kind:    "url",
		Command: "/usr/bin/tee",
		Args:    []string{marker},
		Enabled: true,
	}}
	_, err := ScanURLs(context.Background(), []string{"http://8.8.8.8/"}, cfg, nil)
	if !errors.Is(err, ErrURLAuthorization) || !strings.Contains(err.Error(), "built-in checks only") {
		t.Fatalf("expected URL plugin capability denial, got %v", err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("URL plugin ran without a dedicated authorization capability: %v", statErr)
	}
}

func TestAuthorizationPreflightPreservesCancellation(t *testing.T) {
	cfg := app.DefaultConfig()
	cfg.Safety.Proof.Method = "dns"
	cfg.Safety.Proof.Hosts = map[string]string{"example.com": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ScanURLs(ctx, []string{"https://example.com/"}, cfg, nil)
	if !errors.Is(err, ErrURLAuthorization) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected authorization and cancellation causes to be preserved, got %v", err)
	}
}

func TestAuthorizationExpiryDuringExecutionIsFatal(t *testing.T) {
	expiresAt := time.Now().UTC().Add(-time.Second)
	err := authorizationContextError(context.DeadlineExceeded, expiresAt, time.Now().UTC())
	if !errors.Is(err, ErrURLAuthorization) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected both authorization and deadline causes, got %v", err)
	}
	if err := authorizationContextError(context.Canceled, time.Now().UTC().Add(time.Hour), time.Now().UTC()); !errors.Is(err, context.Canceled) || errors.Is(err, ErrURLAuthorization) {
		t.Fatalf("a caller cancellation before grant expiry must remain a normal cancellation, got %v", err)
	}
}

func TestPinnedDialRejectsHostNotSeenDuringPreflight(t *testing.T) {
	dial := safeDialContext(
		app.SafetyConfig{},
		time.Second,
		map[string][]net.IPAddr{"example.com": {{IP: net.ParseIP("8.8.8.8")}}},
	)
	if _, err := dial(context.Background(), "tcp", "other.example.com:443"); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("expected unpinned host to be rejected, got %v", err)
	}
}

func TestAuthorizeURLTargetsAllowsExplicitLocalExemptionWithoutProofConfig(t *testing.T) {
	cfg := app.DefaultConfig()
	cfg.Safety.AllowLocalhostWithoutProof = true
	cfg.Safety.AllowPrivateIPsWithoutProof = true
	cfg.Safety.Proof = app.ProofConfig{}
	urlCfg := effectiveURLConfig(cfg.URL)

	if _, _, err := authorizeURLTargets(
		context.Background(),
		[]string{"http://localhost:8080", "http://127.0.0.1:8081"},
		cfg,
		urlCfg,
	); err != nil {
		t.Fatalf("explicit local exemption should not require a public authorization grant: %v", err)
	}
}

func TestSafeDialBlocksResolvedPrivateAddress(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.1", "192.0.2.1", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"2001:db8::1", "64:ff9b::a00:1", "fec0::1", "::192.0.2.1",
	} {
		if !blockedOutboundIP(net.ParseIP(raw)) {
			t.Fatalf("expected special-use address %s to be blocked", raw)
		}
	}
	if blockedOutboundIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("expected public address to be allowed")
	}
}

func TestPrivateHostnameResolutionRequiresHTTPS(t *testing.T) {
	private := []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}
	if err := requireHTTPSForPrivateResolution("http", "internal.example.com", private); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected an HTTP target resolving privately to fail, got %v", err)
	}
	if err := requireHTTPSForPrivateResolution("https", "internal.example.com", private); err != nil {
		t.Fatalf("an HTTPS target with an exact private-resolution allowlist should pass this policy check: %v", err)
	}
	if err := requireHTTPSForPrivateResolution("http", "public.example.com", []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}); err != nil {
		t.Fatalf("public resolution should not require the private-host HTTPS rule: %v", err)
	}
}

func TestAuthorizationPolicyRejectsLegacyHTTPMethods(t *testing.T) {
	grant := mustGrant(t, "app.example.com", time.Now().UTC())
	for _, method := range []string{"http", "dns+http"} {
		proof := app.ProofConfig{
			Method: method,
			Hosts:  map[string]string{grant.Host: grant.Challenge},
			Scope:  authorization.ScopeURLScan,
		}
		if _, err := authorizationPolicy(proof, grant.Host); err == nil || !strings.Contains(err.Error(), "DNS TXT") {
			t.Fatalf("legacy authorization method %q must fail with DNS-only guidance, got %v", method, err)
		}
	}
}

func TestResolvedPrivateHostAllowlistDoesNotAllowOtherHostsOrSpecialAddresses(t *testing.T) {
	safety := app.SafetyConfig{AllowResolvedPrivateHosts: []string{"internal.example.com"}}
	if !outboundIPAllowed(net.ParseIP("10.0.0.1"), "internal.example.com", safety) {
		t.Fatal("expected an exact operator host allowlist to permit its RFC 1918 address")
	}
	if outboundIPAllowed(net.ParseIP("10.0.0.1"), "other.example.com", safety) {
		t.Fatal("another hostname must not inherit private-address access")
	}
	for _, raw := range []string{"127.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0"} {
		if outboundIPAllowed(net.ParseIP(raw), "internal.example.com", safety) {
			t.Fatalf("resolved-private opt-in must not allow special address %s", raw)
		}
	}
	if !outboundIPAllowed(net.ParseIP("127.0.0.1"), "localhost", app.SafetyConfig{AllowLocalhostWithoutProof: true}) {
		t.Fatal("expected the separate localhost opt-in to allow loopback for localhost")
	}
	for _, raw := range []string{"8.8.8.8", "10.0.0.1"} {
		if outboundIPAllowed(net.ParseIP(raw), "evil.localhost", app.SafetyConfig{AllowLocalhostWithoutProof: true, AllowResolvedPrivateHosts: []string{"evil.localhost"}}) {
			t.Fatalf("localhost exemption must reject non-loopback resolution %s", raw)
		}
	}
	if literalPrivateTargetAllowed("169.254.169.254", app.SafetyConfig{AllowPrivateIPsWithoutProof: true}) {
		t.Fatal("private-network opt-in must not allow a metadata/link-local literal")
	}
}

func mustGrant(t *testing.T, host string, now time.Time) authorization.Grant {
	t.Helper()
	grant, err := authorization.NewGrant(host, authorization.ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func policyForGrant(grant authorization.Grant) proofPolicy {
	return proofPolicy{
		challenge:   grant.Challenge,
		scope:       grant.Scope,
		maxValidity: authorization.DefaultValidity,
	}
}

func localTestSafety() app.SafetyConfig {
	return app.SafetyConfig{
		AllowLocalhostWithoutProof:  true,
		AllowPrivateIPsWithoutProof: true,
	}
}
