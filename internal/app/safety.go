package app

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/seibel777/tien.app/internal/authorization"
)

func ValidateURLTargets(targets []string, cfg SafetyConfig) error {
	if len(targets) == 0 {
		return fmt.Errorf("no URL targets provided")
	}

	method := strings.ToLower(strings.TrimSpace(cfg.Proof.Method))
	if method != "" && method != "dns" {
		return fmt.Errorf("unsupported authorization method %q", cfg.Proof.Method)
	}

	for index, raw := range targets {
		parsed, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("invalid URL target %d", index+1)
		}
		if parsed.Scheme == "" || parsed.Host == "" {
			return fmt.Errorf("invalid URL target %d: scheme and host required", index+1)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
		}
		if parsed.User != nil {
			return fmt.Errorf("URL target %d must not contain credentials", index+1)
		}
		if parsed.Fragment != "" {
			return fmt.Errorf("URL target %d must not contain a fragment", index+1)
		}

		host := strings.ToLower(parsed.Hostname())
		if IsLocalhost(host) && cfg.AllowLocalhostWithoutProof {
			continue
		}
		if IsPrivateIP(host) && cfg.AllowPrivateIPsWithoutProof {
			continue
		}
		if method == "" {
			return fmt.Errorf("authorization required for %s but proof config is missing", host)
		}
		challenge, err := AuthorizationChallengeForHost(cfg.Proof, host)
		if err != nil {
			return err
		}
		if err := authorization.ValidateChallenge(challenge); err != nil {
			return fmt.Errorf("authorization proof for %s: %w", host, err)
		}
		scope := strings.TrimSpace(cfg.Proof.Scope)
		if scope == "" {
			scope = authorization.ScopeURLScan
		}
		if scope != authorization.ScopeURLScan {
			return fmt.Errorf("authorization scope %q does not permit URL scanning", scope)
		}
		if cfg.Proof.MaxValidityMinutes < 0 {
			return fmt.Errorf("authorization max_validity_minutes cannot be negative")
		}
	}

	return nil
}

func AuthorizationChallengeForHost(proof ProofConfig, host string) (string, error) {
	normalizedHost, err := authorization.NormalizeHost(host)
	if err != nil {
		return "", err
	}
	var matched string
	found := false
	for configuredHost, challenge := range proof.Hosts {
		normalizedConfigured, err := authorization.NormalizeHost(configuredHost)
		if err != nil {
			return "", fmt.Errorf("invalid authorization host %q in operator config: %w", configuredHost, err)
		}
		if normalizedConfigured != normalizedHost {
			continue
		}
		if found {
			return "", fmt.Errorf("authorization denied: operator config contains duplicate entries for exact host %s", normalizedHost)
		}
		challenge = strings.TrimSpace(challenge)
		if challenge == "" {
			return "", fmt.Errorf("authorization denied: challenge for %s is empty", normalizedHost)
		}
		matched = challenge
		found = true
	}
	if found {
		return matched, nil
	}
	return "", fmt.Errorf("authorization denied: exact host %s is not allowlisted by the operator", normalizedHost)
}

func IsLocalhost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func IsPrivateIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsPrivate()
}

func ResolvedPrivateHostAllowed(host string, cfg SafetyConfig) bool {
	normalizedHost, err := authorization.NormalizeHost(host)
	if err != nil || net.ParseIP(normalizedHost) != nil {
		return false
	}
	for _, configuredHost := range cfg.AllowResolvedPrivateHosts {
		normalizedConfigured, err := authorization.NormalizeHost(configuredHost)
		if err == nil && normalizedConfigured == normalizedHost {
			return true
		}
	}
	return false
}
