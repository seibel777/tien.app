package scan

import (
	"context"
	"os/exec"
	"strings"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/cache"
	repoengine "github.com/seibel777/tien.app/internal/engines/repo"
)

type repoCacheConfig struct {
	Repo    app.RepoConfig     `json:"repo"`
	Redact  bool               `json:"redact_secrets_in_evidence"`
	Plugins []app.PluginConfig `json:"plugins"`
}

func repoCacheKey(ctx context.Context, repoPath string, cfg app.Config) (string, cache.RepoMeta, bool, error) {
	commit, err := gitHead(ctx, repoPath)
	if err != nil || commit == "" {
		return "", cache.RepoMeta{}, false, nil
	}

	configHash, err := cache.HashJSON(repoCacheConfig{
		Repo:    cfg.Repo,
		Redact:  cfg.Output.RedactSecretsInEvidence,
		Plugins: enabledPlugins(cfg.Plugins, "repo"),
	})
	if err != nil {
		return "", cache.RepoMeta{}, false, err
	}

	versions := repoengine.EngineVersions(ctx, cfg)
	versionsHash := cache.HashStringMap(versions)
	key := cache.HashStrings(commit, configHash, versionsHash)
	meta := cache.RepoMeta{
		Key:            key,
		Commit:         commit,
		ConfigHash:     configHash,
		EngineVersions: versions,
	}
	return key, meta, true, nil
}

func gitHead(ctx context.Context, repoPath string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", repoPath, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func enabledPlugins(plugins []app.PluginConfig, kind string) []app.PluginConfig {
	if len(plugins) == 0 {
		return nil
	}
	var filtered []app.PluginConfig
	for _, plugin := range plugins {
		if !plugin.Enabled {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(plugin.Kind), kind) {
			filtered = append(filtered, plugin)
		}
	}
	return filtered
}
