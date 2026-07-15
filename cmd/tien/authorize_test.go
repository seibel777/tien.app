package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/seibel777/tien.app/internal/authorization"
)

func TestValidityMinutesRoundsUpForOperatorPolicy(t *testing.T) {
	for _, test := range []struct {
		validFor time.Duration
		want     int
	}{
		{validFor: 500 * time.Millisecond, want: 1},
		{validFor: time.Minute, want: 1},
		{validFor: 61 * time.Second, want: 2},
		{validFor: 48 * time.Hour, want: 2880},
	} {
		if got := validityMinutes(test.validFor); got != test.want {
			t.Fatalf("validityMinutes(%s) = %d, want %d", test.validFor, got, test.want)
		}
	}
}

func TestCreateAuthorizationOutputUsesHostSpecificChallenges(t *testing.T) {
	output, err := createAuthorizationOutput(
		[]string{"app.example.com", "api.example.com", "app.example.com"},
		authorization.ScopeURLScan,
		48*time.Hour,
		time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Records) != 2 {
		t.Fatalf("records = %d, want two deduplicated hosts", len(output.Records))
	}
	if output.Method != "dns" {
		t.Fatalf("authorization method = %q, want dns", output.Method)
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(encoded)
	if !strings.Contains(serialized, `"method":"dns"`) || strings.Contains(serialized, "http_path") || strings.Contains(serialized, "strict_method") {
		t.Fatalf("authorization JSON must describe DNS-only output: %s", serialized)
	}
	challenges := make(map[string]struct{}, len(output.Records))
	for _, record := range output.Records {
		grant, err := authorization.Parse(record.RecordValue)
		if err != nil {
			t.Fatal(err)
		}
		if grant.Challenge != record.Challenge {
			t.Fatalf("host %s output challenge does not match its grant", record.Host)
		}
		challenges[grant.Challenge] = struct{}{}
	}
	if len(challenges) != len(output.Records) {
		t.Fatal("each exact host must receive a distinct challenge")
	}
}

func TestCreateAuthorizationOutputRejectsUnsupportedScope(t *testing.T) {
	if _, err := createAuthorizationOutput(
		[]string{"app.example.com"},
		"url-active",
		time.Hour,
		time.Now().UTC(),
	); err == nil {
		t.Fatal("expected unsupported authorization scope to fail")
	}
}
