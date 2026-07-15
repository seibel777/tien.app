package repo

import (
	"context"
	"strings"

	"github.com/seibel777/tien.app/internal/app"
)

func EngineVersions(ctx context.Context, cfg app.Config) map[string]string {
	versions := make(map[string]string)
	mode, err := ParseEngineMode(cfg.Repo.EngineMode)
	if err != nil {
		return versions
	}

	if cfg.Repo.Engines.Gitleaks.Enabled {
		image := cfg.Repo.Engines.Gitleaks.Image
		if image == "" {
			image = defaultGitleaksImage
		}
		versions["gitleaks"] = resolveEngineVersion(ctx, mode, "gitleaks", image, []string{"--version"}, []string{"version"})
	}
	if cfg.Repo.Engines.OSV.Enabled {
		image := cfg.Repo.Engines.OSV.Image
		if image == "" {
			image = defaultOSVImage
		}
		versions["osv-scanner"] = resolveEngineVersion(ctx, mode, "osv-scanner", image, []string{"--version"})
	}
	if cfg.Repo.Engines.Semgrep.Enabled {
		image := cfg.Repo.Engines.Semgrep.Image
		if image == "" {
			image = defaultSemgrepImage
		}
		versions["semgrep"] = resolveEngineVersion(ctx, mode, "semgrep", image, []string{"--version"})
	}

	return versions
}

func resolveEngineVersion(ctx context.Context, mode EngineMode, binary, image string, args ...[]string) string {
	switch mode {
	case EngineModeCLI:
		path, ok := pathExists(binary)
		if !ok {
			return "missing"
		}
		return readCLIVersion(ctx, path, args...)
	case EngineModeDocker:
		if image == "" {
			return "docker:unknown"
		}
		return "docker:" + image
	case EngineModeHybrid:
		if path, ok := pathExists(binary); ok {
			return readCLIVersion(ctx, path, args...)
		}
		if image != "" {
			return "docker:" + image
		}
		return "missing"
	default:
		return "unknown"
	}
}

func readCLIVersion(ctx context.Context, path string, args ...[]string) string {
	for _, argSet := range args {
		result, err := runCommandCapture(ctx, path, argSet)
		if err != nil {
			continue
		}
		if version := firstNonEmptyLine(string(result.stdout)); version != "" {
			return version
		}
		if version := firstNonEmptyLine(result.stderr); version != "" {
			return version
		}
	}
	return "unknown"
}

func firstNonEmptyLine(value string) string {
	lines := strings.Split(value, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}
