package authorization

import (
	"strings"
	"testing"
	"time"
)

func TestGrantRoundTripAndValidation(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	grant, err := NewGrant("App.Example.com.", ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(grant.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "app.example.com" || parsed.Scope != ScopeURLScan {
		t.Fatalf("unexpected parsed grant: %+v", parsed)
	}
	if err := Validate(parsed, "app.example.com", ScopeURLScan, grant.Challenge, now.Add(time.Minute), DefaultValidity); err != nil {
		t.Fatalf("validate grant: %v", err)
	}
}

func TestGrantRejectsWrongScopeHostChallengeAndTime(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	grant, err := NewGrant("example.com", ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewGrant("example.com", ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		host      string
		scope     string
		challenge string
		when      time.Time
	}{
		{name: "host", host: "other.example.com", scope: ScopeURLScan, challenge: grant.Challenge, when: now},
		{name: "scope", host: grant.Host, scope: "url-active", challenge: grant.Challenge, when: now},
		{name: "challenge", host: grant.Host, scope: ScopeURLScan, challenge: other.Challenge, when: now},
		{name: "expired", host: grant.Host, scope: ScopeURLScan, challenge: grant.Challenge, when: grant.ExpiresAt},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := Validate(grant, test.host, test.scope, test.challenge, test.when, DefaultValidity); err == nil {
				t.Fatal("expected authorization validation error")
			}
		})
	}
}

func TestParseRejectsWeakOrAmbiguousRecords(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	grant, err := NewGrant("example.com", ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	valid := grant.String()
	for _, value := range []string{
		"tien=expected-token",
		strings.Replace(valid, "challenge="+grant.Challenge, "challenge=short", 1),
		valid + ";scope=url-active",
		valid + ";unknown=value",
	} {
		if _, err := Parse(value); err == nil {
			t.Fatalf("expected record %q to be rejected", value)
		}
	}
}

func TestValidateChallengeRequiresExactly256Bits(t *testing.T) {
	for _, challenge := range []string{
		"MDEyMzQ1Njc4OWFiY2RlZg",
		"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYx",
	} {
		if err := ValidateChallenge(challenge); err == nil {
			t.Fatalf("expected non-256-bit challenge %q to be rejected", challenge)
		}
	}
	if err := ValidateChallenge("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"); err != nil {
		t.Fatalf("expected a 256-bit challenge to pass: %v", err)
	}
}

func TestRecordNameIsExactHost(t *testing.T) {
	name, err := RecordName("www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if name != "_tien-authorization.www.example.com." {
		t.Fatalf("record name = %q", name)
	}
	if _, err := RecordName("127.0.0.1"); err == nil {
		t.Fatal("expected IP address to be rejected")
	}
}

func TestValidityIsControlledByOperatorPolicyNotCompiledCap(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	grant, err := NewGrant("example.com", ScopeURLScan, 48*time.Hour, now)
	if err != nil {
		t.Fatalf("create long authorization: %v", err)
	}
	if err := Validate(grant, grant.Host, grant.Scope, grant.Challenge, now, DefaultValidity); err == nil {
		t.Fatal("default operator policy should reject a 48h authorization")
	}
	if err := Validate(grant, grant.Host, grant.Scope, grant.Challenge, now, 72*time.Hour); err != nil {
		t.Fatalf("configured operator policy should accept a 48h authorization: %v", err)
	}
}

func TestGrantPreservesSubSecondExpiry(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	grant, err := NewGrant("example.com", ScopeURLScan, 500*time.Millisecond, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(grant.String())
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.ExpiresAt.Equal(grant.ExpiresAt) {
		t.Fatalf("expiry lost precision: got %s want %s", parsed.ExpiresAt, grant.ExpiresAt)
	}
}

func TestNewGrantUsesDistinctChallengesForDifferentHosts(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	appGrant, err := NewGrant("app.example.com", ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	apiGrant, err := NewGrant("api.example.com", ScopeURLScan, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if appGrant.Challenge == apiGrant.Challenge || appGrant.Host == apiGrant.Host {
		t.Fatalf("different exact hosts must use distinct challenges: app=%+v api=%+v", appGrant, apiGrant)
	}
}
