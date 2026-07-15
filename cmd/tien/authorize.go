package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/authorization"
)

type authorizationRecordOutput struct {
	RecordName  string `json:"record_name"`
	RecordType  string `json:"record_type"`
	RecordValue string `json:"record_value"`
	Host        string `json:"host"`
	Challenge   string `json:"challenge"`
}

type authorizationOutput struct {
	Records         []authorizationRecordOutput `json:"records"`
	Method          string                      `json:"method"`
	Scope           string                      `json:"scope"`
	IssuedAt        string                      `json:"issued_at"`
	ExpiresAt       string                      `json:"expires_at"`
	MaxValidityMins int                         `json:"max_validity_minutes"`
}

type domainFlags []string

func (values *domainFlags) String() string {
	return strings.Join(*values, ",")
}

func (values *domainFlags) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("domain cannot be empty")
	}
	*values = append(*values, value)
	return nil
}

func runAuthorize(args []string) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printAuthorizeUsage(os.Stdout)
		return
	}
	if args[0] != "dns" {
		fmt.Fprintf(os.Stderr, "error: unknown authorize subcommand %q\n\n", args[0])
		printAuthorizeUsage(os.Stderr)
		os.Exit(2)
	}

	fs := flag.NewFlagSet("authorize dns", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var domains domainFlags
	var scope string
	var validFor time.Duration
	var outputFormat string
	var showHelp bool
	fs.Var(&domains, "domain", "exact domain to authorize; repeat for a multi-host batch")
	fs.StringVar(&scope, "scope", authorization.ScopeURLScan, "authorized function scope; currently url-scan only")
	fs.DurationVar(&validFor, "valid-for", authorization.DefaultValidity, "authorization lifetime; default 24h")
	fs.StringVar(&outputFormat, "format", "text", "output format: text or json")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printAuthorizeUsage(os.Stderr) }
	if err := fs.Parse(args[1:]); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}
	if fs.NArg() != 0 || len(domains) == 0 {
		fmt.Fprintln(os.Stderr, "error: --domain is required and positional arguments are not accepted")
		fs.Usage()
		os.Exit(2)
	}

	output, err := createAuthorizationOutput(domains, scope, validFor, time.Now().UTC())
	if err != nil {
		fatalf("create authorization: %v", err)
	}

	switch strings.ToLower(strings.TrimSpace(outputFormat)) {
	case "json":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(output); err != nil {
			fatalf("write authorization: %v", err)
		}
	case "text":
		for index, record := range output.Records {
			if index > 0 {
				fmt.Fprintln(os.Stdout)
			}
			fmt.Fprintf(os.Stdout, "Host: %s\n", record.Host)
			fmt.Fprintf(os.Stdout, "DNS name: %s\n", record.RecordName)
			fmt.Fprintf(os.Stdout, "DNS type: %s\n", record.RecordType)
			fmt.Fprintf(os.Stdout, "DNS value: %s\n", record.RecordValue)
		}
		fmt.Fprintf(os.Stdout, "Expires: %s\n", output.ExpiresAt)
		fmt.Fprintln(os.Stdout, "\nTien config:")
		fmt.Fprintln(os.Stdout, "safety:")
		fmt.Fprintln(os.Stdout, "  proof:")
		fmt.Fprintln(os.Stdout, "    method: dns")
		fmt.Fprintln(os.Stdout, "    hosts:")
		for _, record := range output.Records {
			fmt.Fprintf(os.Stdout, "      %s: %q\n", record.Host, record.Challenge)
		}
		fmt.Fprintf(os.Stdout, "    scope: %s\n", output.Scope)
		fmt.Fprintf(os.Stdout, "    max_validity_minutes: %d\n", output.MaxValidityMins)
	default:
		fatalf("unknown authorization output format %q", outputFormat)
	}
}

func createAuthorizationOutput(domains []string, scope string, validFor time.Duration, now time.Time) (authorizationOutput, error) {
	scope = strings.TrimSpace(scope)
	if scope != authorization.ScopeURLScan {
		return authorizationOutput{}, fmt.Errorf("unsupported authorization scope %q; Tien currently supports %q only", scope, authorization.ScopeURLScan)
	}
	seen := make(map[string]struct{}, len(domains))
	output := authorizationOutput{
		Method:          "dns",
		Scope:           scope,
		MaxValidityMins: validityMinutes(validFor),
	}
	for _, domain := range domains {
		grant, err := authorization.NewGrant(domain, scope, validFor, now)
		if err != nil {
			return authorizationOutput{}, err
		}
		if _, exists := seen[grant.Host]; exists {
			continue
		}
		seen[grant.Host] = struct{}{}
		recordName, err := authorization.RecordName(grant.Host)
		if err != nil {
			return authorizationOutput{}, err
		}
		output.Records = append(output.Records, authorizationRecordOutput{
			RecordName:  recordName,
			RecordType:  "TXT",
			RecordValue: grant.String(),
			Host:        grant.Host,
			Challenge:   grant.Challenge,
		})
		if output.IssuedAt == "" {
			output.IssuedAt = grant.IssuedAt.Format(time.RFC3339Nano)
			output.ExpiresAt = grant.ExpiresAt.Format(time.RFC3339Nano)
		}
	}
	return output, nil
}

func validityMinutes(validFor time.Duration) int {
	minutes := validFor / time.Minute
	if validFor%time.Minute != 0 {
		minutes++
	}
	return int(minutes)
}

func printAuthorizeUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien authorize dns --domain example.com [--domain api.example.com] [--scope url-scan] [--valid-for 24h] [--format text|json]")
	fmt.Fprintln(writer, "Creates exact-host, scoped and expiring DNS TXT grants with a separate 256-bit challenge per host.")
}
