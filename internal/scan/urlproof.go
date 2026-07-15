package scan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/authorization"
	"github.com/seibel777/tien.app/internal/plugins"
)

type txtLookupFunc func(context.Context, string) ([]string, error)

type proofPolicy struct {
	challenge   string
	scope       string
	maxValidity time.Duration
}

func authorizeURLTargets(ctx context.Context, targets []string, cfg app.Config, urlCfg app.URLConfig) (*http.Client, time.Time, error) {
	if err := app.ValidateURLTargets(targets, cfg.Safety); err != nil {
		return nil, time.Time{}, err
	}
	parsedTargets := make([]urlTarget, 0, len(targets))
	pinnedAddresses := make(map[string][]net.IPAddr)
	requiresPublicAuthorization := false
	for _, raw := range targets {
		target, err := parseURLTarget(raw)
		if err != nil {
			return nil, time.Time{}, err
		}
		parsedTargets = append(parsedTargets, target)
		host := normalizedNetworkHost(target.URL.Hostname())
		if !targetProofExempt(host, cfg.Safety) {
			requiresPublicAuthorization = true
		}
		if _, ok := pinnedAddresses[host]; ok {
			continue
		}
		networkCtx := ctx
		cancel := func() {}
		if urlCfg.MaxTargetMS > 0 {
			networkCtx, cancel = context.WithTimeout(ctx, time.Duration(urlCfg.MaxTargetMS)*time.Millisecond)
		}
		addresses, err := resolveAllowedAddresses(networkCtx, host, cfg.Safety)
		cancel()
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("target %s has a blocked network destination: %w", target.Normalized, err)
		}
		if err := requireHTTPSForPrivateResolution(target.URL.Scheme, host, addresses); err != nil {
			return nil, time.Time{}, fmt.Errorf("target %s has an unsafe private resolution: %w", target.Normalized, err)
		}
		pinnedAddresses[host] = append([]net.IPAddr(nil), addresses...)
	}
	if requiresPublicAuthorization && plugins.HasEnabled(cfg, "url") {
		return nil, time.Time{}, fmt.Errorf("public URL grants with scope %q authorize built-in checks only; disable URL plugins or use an explicitly exempt local environment", authorization.ScopeURLScan)
	}

	verified := make(map[string]struct{})
	var expiresAt time.Time
	for _, target := range parsedTargets {
		host := strings.ToLower(target.URL.Hostname())
		if targetProofExempt(host, cfg.Safety) {
			continue
		}
		if _, ok := verified[host]; ok {
			continue
		}
		proofCtx := ctx
		cancel := func() {}
		if urlCfg.MaxTargetMS > 0 {
			proofCtx, cancel = context.WithTimeout(ctx, time.Duration(urlCfg.MaxTargetMS)*time.Millisecond)
		}
		grantExpiry, err := verifyOwnershipDNS(proofCtx, host, cfg.Safety)
		cancel()
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("target %s is not authorized: %w", target.Normalized, err)
		}
		if expiresAt.IsZero() || grantExpiry.Before(expiresAt) {
			expiresAt = grantExpiry
		}
		verified[host] = struct{}{}
	}
	return newHTTPClient(urlCfg, cfg.Safety, pinnedAddresses), expiresAt, nil
}

func requireHTTPSForPrivateResolution(scheme, host string, addresses []net.IPAddr) error {
	if net.ParseIP(host) != nil {
		return nil
	}
	for _, address := range addresses {
		if address.IP.IsPrivate() && !strings.EqualFold(scheme, "https") {
			return fmt.Errorf("hostname %s resolves to private address space and requires an HTTPS target in addition to its exact operator allowlist", host)
		}
	}
	return nil
}

func targetProofExempt(host string, safety app.SafetyConfig) bool {
	return (app.IsLocalhost(host) && safety.AllowLocalhostWithoutProof) ||
		(app.IsPrivateIP(host) && safety.AllowPrivateIPsWithoutProof)
}

func verifyOwnershipDNS(ctx context.Context, host string, safety app.SafetyConfig) (time.Time, error) {
	policy, err := authorizationPolicy(safety.Proof, host)
	if err != nil {
		return time.Time{}, err
	}
	grant, err := verifyOwnershipDNSWithLookup(ctx, host, policy, time.Time{}, net.DefaultResolver.LookupTXT)
	return grant.ExpiresAt, err
}

func authorizationPolicy(proof app.ProofConfig, host string) (proofPolicy, error) {
	method := strings.ToLower(strings.TrimSpace(proof.Method))
	if method == "" {
		return proofPolicy{}, fmt.Errorf("authorization proof config is missing")
	}
	if method != "dns" {
		return proofPolicy{}, fmt.Errorf("unsupported authorization method %q; Tien accepts DNS TXT authorization only", proof.Method)
	}
	challenge, err := app.AuthorizationChallengeForHost(proof, host)
	if err != nil {
		return proofPolicy{}, err
	}
	if err := authorization.ValidateChallenge(challenge); err != nil {
		return proofPolicy{}, err
	}
	scope := strings.TrimSpace(proof.Scope)
	if scope == "" {
		scope = authorization.ScopeURLScan
	}
	if scope != authorization.ScopeURLScan {
		return proofPolicy{}, fmt.Errorf("authorization scope %q does not permit URL scanning", scope)
	}
	maxValidity := authorization.DefaultValidity
	if proof.MaxValidityMinutes > 0 {
		maxValidity = time.Duration(proof.MaxValidityMinutes) * time.Minute
	}
	return proofPolicy{challenge: challenge, scope: scope, maxValidity: maxValidity}, nil
}

func verifyOwnershipDNSWithLookup(ctx context.Context, host string, policy proofPolicy, now time.Time, lookup txtLookupFunc) (authorization.Grant, error) {
	records, err := lookupOwnershipDNSRecords(ctx, host, lookup)
	if err != nil {
		return authorization.Grant{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	grant, err := validateAuthorizationRecords(records, host, policy, now)
	if err != nil {
		recordName, _ := authorization.RecordName(host)
		return authorization.Grant{}, fmt.Errorf("TXT %s: %w", recordName, err)
	}
	return grant, nil
}

func lookupOwnershipDNSRecords(ctx context.Context, host string, lookup txtLookupFunc) ([]string, error) {
	recordName, err := authorization.RecordName(host)
	if err != nil {
		return nil, err
	}
	records, err := lookup(ctx, recordName)
	if err != nil {
		return nil, fmt.Errorf("lookup TXT %s: %w", recordName, err)
	}
	return records, nil
}

func validateAuthorizationRecords(records []string, host string, policy proofPolicy, now time.Time) (authorization.Grant, error) {
	grants, err := validAuthorizationGrants(records, host, policy, now)
	if err != nil {
		return authorization.Grant{}, err
	}
	keys := make([]string, 0, len(grants))
	for key := range grants {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return grants[keys[0]], nil
}

func validAuthorizationGrants(records []string, host string, policy proofPolicy, now time.Time) (map[string]authorization.Grant, error) {
	grants := make(map[string]authorization.Grant)
	var lastErr error
	for _, record := range records {
		record = strings.TrimSpace(strings.TrimSuffix(record, "\r"))
		if record == "" {
			continue
		}
		grant, err := authorization.Parse(record)
		if err != nil {
			lastErr = err
			continue
		}
		if err := authorization.Validate(grant, host, policy.scope, policy.challenge, now, policy.maxValidity); err != nil {
			lastErr = err
			continue
		}
		grants[grant.String()] = grant
	}
	if len(grants) > 0 {
		return grants, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("matching authorization record not found")
}
