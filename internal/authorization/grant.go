package authorization

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	Version         = "tien1"
	ScopeURLScan    = "url-scan"
	DNSLabel        = "_tien-authorization"
	ChallengeBytes  = 32
	DefaultValidity = 24 * time.Hour
	ClockSkew       = 5 * time.Minute
)

type Grant struct {
	Version   string
	Host      string
	Scope     string
	Challenge string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func NewGrant(host, scope string, validFor time.Duration, now time.Time) (Grant, error) {
	challenge, err := NewChallenge()
	if err != nil {
		return Grant{}, err
	}
	return newGrantWithChallenge(host, scope, challenge, validFor, now)
}

func NewChallenge() (string, error) {
	random := make([]byte, ChallengeBytes)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate authorization challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

func newGrantWithChallenge(host, scope, challenge string, validFor time.Duration, now time.Time) (Grant, error) {
	host, err := NormalizeHost(host)
	if err != nil {
		return Grant{}, err
	}
	scope = strings.TrimSpace(scope)
	if !validScope(scope) {
		return Grant{}, fmt.Errorf("invalid authorization scope %q", scope)
	}
	if validFor <= 0 {
		return Grant{}, fmt.Errorf("authorization validity must be positive")
	}
	challenge = strings.TrimSpace(challenge)
	if err := ValidateChallenge(challenge); err != nil {
		return Grant{}, err
	}
	now = now.UTC().Truncate(time.Second)
	return Grant{
		Version:   Version,
		Host:      host,
		Scope:     scope,
		Challenge: challenge,
		IssuedAt:  now,
		ExpiresAt: now.Add(validFor),
	}, nil
}

func Parse(value string) (Grant, error) {
	fields := make(map[string]string, 6)
	for _, part := range strings.Split(strings.TrimSpace(value), ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		pair := strings.SplitN(part, "=", 2)
		if len(pair) != 2 {
			return Grant{}, fmt.Errorf("invalid authorization field %q", part)
		}
		key := strings.ToLower(strings.TrimSpace(pair[0]))
		fieldValue := strings.TrimSpace(pair[1])
		switch key {
		case "v", "host", "scope", "challenge", "issued", "expires":
		default:
			return Grant{}, fmt.Errorf("unknown authorization field %q", key)
		}
		if _, exists := fields[key]; exists {
			return Grant{}, fmt.Errorf("duplicate authorization field %q", key)
		}
		fields[key] = fieldValue
	}
	for _, key := range []string{"v", "host", "scope", "challenge", "issued", "expires"} {
		if fields[key] == "" {
			return Grant{}, fmt.Errorf("authorization field %q is required", key)
		}
	}

	host, err := NormalizeHost(fields["host"])
	if err != nil {
		return Grant{}, err
	}
	if !validScope(fields["scope"]) {
		return Grant{}, fmt.Errorf("invalid authorization scope %q", fields["scope"])
	}
	if err := ValidateChallenge(fields["challenge"]); err != nil {
		return Grant{}, err
	}
	issuedAt, err := time.Parse(time.RFC3339, fields["issued"])
	if err != nil {
		return Grant{}, fmt.Errorf("parse authorization issued timestamp: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, fields["expires"])
	if err != nil {
		return Grant{}, fmt.Errorf("parse authorization expiry timestamp: %w", err)
	}
	return Grant{
		Version:   fields["v"],
		Host:      host,
		Scope:     fields["scope"],
		Challenge: fields["challenge"],
		IssuedAt:  issuedAt.UTC(),
		ExpiresAt: expiresAt.UTC(),
	}, nil
}

func Validate(grant Grant, host, scope, challenge string, now time.Time, maxValidity time.Duration) error {
	if grant.Version != Version {
		return fmt.Errorf("unsupported authorization version %q", grant.Version)
	}
	normalizedHost, err := NormalizeHost(host)
	if err != nil {
		return err
	}
	if grant.Host != normalizedHost {
		return fmt.Errorf("authorization host %q does not match target host %q", grant.Host, normalizedHost)
	}
	if grant.Scope != strings.TrimSpace(scope) {
		return fmt.Errorf("authorization scope %q does not permit %q", grant.Scope, scope)
	}
	if err := ValidateChallenge(challenge); err != nil {
		return fmt.Errorf("configured authorization challenge: %w", err)
	}
	if len(grant.Challenge) != len(challenge) || subtle.ConstantTimeCompare([]byte(grant.Challenge), []byte(challenge)) != 1 {
		return fmt.Errorf("authorization challenge does not match")
	}
	if !grant.ExpiresAt.After(grant.IssuedAt) {
		return fmt.Errorf("authorization expiry must be after its issue time")
	}
	if maxValidity <= 0 {
		maxValidity = DefaultValidity
	}
	if grant.ExpiresAt.Sub(grant.IssuedAt) > maxValidity {
		return fmt.Errorf("authorization validity exceeds the configured maximum of %s", maxValidity)
	}
	now = now.UTC()
	if grant.IssuedAt.After(now.Add(ClockSkew)) {
		return fmt.Errorf("authorization is not valid yet")
	}
	if !grant.ExpiresAt.After(now) {
		return fmt.Errorf("authorization has expired")
	}
	return nil
}

func RecordName(host string) (string, error) {
	host, err := NormalizeHost(host)
	if err != nil {
		return "", err
	}
	if net.ParseIP(host) != nil {
		return "", fmt.Errorf("DNS authorization requires a domain name, not an IP address")
	}
	return DNSLabel + "." + host + ".", nil
}

func NormalizeHost(host string) (string, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", fmt.Errorf("authorization host is required")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if len(host) > 253 {
		return "", fmt.Errorf("authorization host is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid authorization host %q", host)
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", fmt.Errorf("invalid authorization host %q", host)
			}
		}
	}
	return host, nil
}

func (grant Grant) String() string {
	return fmt.Sprintf(
		"v=%s;host=%s;scope=%s;challenge=%s;issued=%s;expires=%s",
		grant.Version,
		grant.Host,
		grant.Scope,
		grant.Challenge,
		grant.IssuedAt.UTC().Format(time.RFC3339Nano),
		grant.ExpiresAt.UTC().Format(time.RFC3339Nano),
	)
}

func ValidateChallenge(challenge string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(challenge))
	if err != nil {
		return fmt.Errorf("authorization challenge must use unpadded base64url")
	}
	if len(decoded) != ChallengeBytes {
		return fmt.Errorf("authorization challenge must contain exactly %d bytes", ChallengeBytes)
	}
	return nil
}

func validScope(scope string) bool {
	if scope == "" {
		return false
	}
	for _, character := range scope {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' && character != ':' {
			return false
		}
	}
	return true
}
