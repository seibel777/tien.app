package app

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/authorization"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Repo    RepoConfig     `yaml:"repo"`
	URL     URLConfig      `yaml:"url"`
	Safety  SafetyConfig   `yaml:"safety"`
	Output  OutputConfig   `yaml:"output"`
	Cache   CacheConfig    `yaml:"cache"`
	Policy  PolicyConfig   `yaml:"policy"`
	Metrics MetricsConfig  `yaml:"metrics"`
	Plugins []PluginConfig `yaml:"plugins"`
}

type RepoConfig struct {
	EngineMode string      `yaml:"engine_mode"`
	Engines    RepoEngines `yaml:"engines"`
	Exclude    []string    `yaml:"exclude"`
	ExtraArgs  []string    `yaml:"extra_args"`
}

type RepoEngines struct {
	Semgrep  EngineConfig `yaml:"semgrep"`
	Gitleaks EngineConfig `yaml:"gitleaks"`
	OSV      EngineConfig `yaml:"osv"`
}

type EngineConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Config           string `yaml:"config"`
	MaxTargetBytes   int    `yaml:"max_target_bytes"`
	TimeoutSeconds   int    `yaml:"timeout_seconds"`
	TimeoutThreshold int    `yaml:"timeout_threshold"`
	Image            string `yaml:"image"`
}

type URLConfig struct {
	Concurrency     int         `yaml:"concurrency"`
	TimeoutMS       int         `yaml:"timeout_ms"`
	MaxTargetMS     int         `yaml:"max_target_ms"`
	MaxBodyKB       int         `yaml:"max_body_kb"`
	FollowRedirects bool        `yaml:"follow_redirects"`
	MaxRedirects    int         `yaml:"max_redirects"`
	Retry           RetryConfig `yaml:"retry"`
	Checks          URLChecks   `yaml:"checks"`
}

type URLChecks struct {
	TLS          bool `yaml:"tls"`
	Headers      bool `yaml:"headers"`
	Cookies      bool `yaml:"cookies"`
	CORS         bool `yaml:"cors"`
	SecurityTxt  bool `yaml:"securitytxt"`
	MixedContent bool `yaml:"mixed_content"`
}

type RetryConfig struct {
	MaxAttempts int `yaml:"max_attempts"`
	BackoffMS   int `yaml:"backoff_ms"`
}

type SafetyConfig struct {
	AllowLocalhostWithoutProof  bool        `yaml:"allow_localhost_without_proof"`
	AllowPrivateIPsWithoutProof bool        `yaml:"allow_private_ips_without_proof"`
	AllowResolvedPrivateHosts   []string    `yaml:"allow_resolved_private_hosts"`
	Proof                       ProofConfig `yaml:"proof"`
}

type ProofConfig struct {
	Method             string            `yaml:"method"`
	Hosts              map[string]string `yaml:"hosts"`
	Scope              string            `yaml:"scope"`
	MaxValidityMinutes int               `yaml:"max_validity_minutes"`
}

type OutputConfig struct {
	DefaultFormat           string `yaml:"default_format"`
	RedactSecretsInEvidence bool   `yaml:"redact_secrets_in_evidence"`
}

type CacheConfig struct {
	Dir     string             `yaml:"dir"`
	Repo    CacheRepoConfig    `yaml:"repo"`
	URL     CacheURLConfig     `yaml:"url"`
	History CacheHistoryConfig `yaml:"history"`
}

type CacheRepoConfig struct {
	Enabled bool `yaml:"enabled"`
}

type CacheURLConfig struct {
	Enabled bool `yaml:"enabled"`
}

type CacheHistoryConfig struct {
	Enabled bool `yaml:"enabled"`
}

type PolicyConfig struct {
	Enabled     bool   `yaml:"enabled"`
	MinSeverity string `yaml:"min_severity"`
}

type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

type PluginConfig struct {
	Name      string   `yaml:"name"`
	Kind      string   `yaml:"kind"`
	Command   string   `yaml:"command"`
	Args      []string `yaml:"args"`
	TimeoutMS int      `yaml:"timeout_ms"`
	Format    string   `yaml:"format"`
	Enabled   bool     `yaml:"enabled"`
}

func DefaultConfig() Config {
	return Config{
		Repo: RepoConfig{
			EngineMode: "hybrid",
			Engines: RepoEngines{
				Semgrep: EngineConfig{
					Enabled: true,
					Config:  "p/default",
					Image:   "semgrep/semgrep:latest",
				},
				Gitleaks: EngineConfig{
					Enabled: true,
					Image:   "ghcr.io/gitleaks/gitleaks:latest",
				},
				OSV: EngineConfig{
					Enabled: true,
					Image:   "ghcr.io/google/osv-scanner:latest",
				},
			},
			Exclude: []string{
				"node_modules/**",
				"dist/**",
				".next/**",
				"build/**",
				"**/*.min.js",
			},
		},
		URL: URLConfig{
			Concurrency:     20,
			TimeoutMS:       8000,
			MaxTargetMS:     15000,
			MaxBodyKB:       256,
			FollowRedirects: true,
			MaxRedirects:    5,
			Retry: RetryConfig{
				MaxAttempts: 2,
				BackoffMS:   200,
			},
			Checks: URLChecks{
				TLS:          true,
				Headers:      true,
				Cookies:      true,
				CORS:         true,
				SecurityTxt:  true,
				MixedContent: true,
			},
		},
		Safety: SafetyConfig{
			AllowLocalhostWithoutProof:  false,
			AllowPrivateIPsWithoutProof: false,
			Proof: ProofConfig{
				Method:             "dns",
				Scope:              authorization.ScopeURLScan,
				MaxValidityMinutes: int(authorization.DefaultValidity / time.Minute),
			},
		},
		Output: OutputConfig{
			DefaultFormat:           "gob",
			RedactSecretsInEvidence: true,
		},
		Cache: CacheConfig{
			Dir: DefaultCacheDir(),
			Repo: CacheRepoConfig{
				Enabled: true,
			},
			URL: CacheURLConfig{
				Enabled: false,
			},
			History: CacheHistoryConfig{
				Enabled: false,
			},
		},
		Policy: PolicyConfig{
			Enabled:     false,
			MinSeverity: "high",
		},
		Metrics: MetricsConfig{
			Enabled: false,
			Listen:  "127.0.0.1:9465",
		},
		Plugins: nil,
	}
}

func DefaultConfigPath() string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(homeDir, ".config", "tien", "config.yaml")
}

func DefaultCacheDir() string {
	cacheDir, err := os.UserCacheDir()
	if err == nil && cacheDir != "" {
		return filepath.Join(cacheDir, "tien")
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(homeDir, ".cache", "tien")
}

func LoadConfig(path string) (Config, error) {
	config := DefaultConfig()
	explicitPath := strings.TrimSpace(path) != ""
	if !explicitPath {
		path = DefaultConfigPath()
	}
	if path == "" {
		return config, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !explicitPath {
			return config, nil
		}
		return config, fmt.Errorf("read config %s: %w", path, err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateConfig(config); err != nil {
		return config, fmt.Errorf("validate config %s: %w", path, err)
	}
	return config, nil
}

func ValidateConfig(config Config) error {
	if config.URL.Concurrency < 0 || config.URL.TimeoutMS < 0 || config.URL.MaxTargetMS < 0 || config.URL.MaxBodyKB < 0 || config.URL.MaxRedirects < 0 {
		return fmt.Errorf("URL resource budgets cannot be negative")
	}
	if config.URL.Retry.MaxAttempts < 0 || config.URL.Retry.BackoffMS < 0 {
		return fmt.Errorf("URL retry budgets cannot be negative")
	}
	resolvedPrivateHosts := make(map[string]struct{}, len(config.Safety.AllowResolvedPrivateHosts))
	for _, host := range config.Safety.AllowResolvedPrivateHosts {
		normalized, err := authorization.NormalizeHost(host)
		if err != nil {
			return fmt.Errorf("invalid resolved-private authorization host %q: %w", host, err)
		}
		if net.ParseIP(normalized) != nil {
			return fmt.Errorf("resolved-private authorization host %q must be a hostname, not an IP address", host)
		}
		if _, duplicate := resolvedPrivateHosts[normalized]; duplicate {
			return fmt.Errorf("duplicate resolved-private authorization host %q", normalized)
		}
		resolvedPrivateHosts[normalized] = struct{}{}
	}
	semgrep := config.Repo.Engines.Semgrep
	if semgrep.MaxTargetBytes < 0 || semgrep.TimeoutSeconds < 0 || semgrep.TimeoutThreshold < 0 {
		return fmt.Errorf("Semgrep coverage budgets cannot be negative")
	}
	method := strings.ToLower(strings.TrimSpace(config.Safety.Proof.Method))
	if method != "" && method != "dns" {
		return fmt.Errorf("unsupported authorization method %q", config.Safety.Proof.Method)
	}
	scope := strings.TrimSpace(config.Safety.Proof.Scope)
	if scope != "" && scope != authorization.ScopeURLScan {
		return fmt.Errorf("unsupported authorization scope %q", scope)
	}
	if config.Safety.Proof.MaxValidityMinutes < 0 {
		return fmt.Errorf("authorization max_validity_minutes cannot be negative")
	}
	canonicalHosts := make(map[string]struct{}, len(config.Safety.Proof.Hosts))
	configuredChallenges := make(map[string]string, len(config.Safety.Proof.Hosts))
	for host, challenge := range config.Safety.Proof.Hosts {
		normalized, err := authorization.NormalizeHost(host)
		if err != nil {
			return fmt.Errorf("invalid authorization host %q: %w", host, err)
		}
		if _, duplicate := canonicalHosts[normalized]; duplicate {
			return fmt.Errorf("duplicate authorization host %q", normalized)
		}
		canonicalHosts[normalized] = struct{}{}
		challenge = strings.TrimSpace(challenge)
		if err := authorization.ValidateChallenge(challenge); err != nil {
			return fmt.Errorf("authorization challenge for %s: %w", normalized, err)
		}
		if otherHost, duplicate := configuredChallenges[challenge]; duplicate {
			return fmt.Errorf("authorization hosts %s and %s must not share a challenge", otherHost, normalized)
		}
		configuredChallenges[challenge] = normalized
	}
	return nil
}
