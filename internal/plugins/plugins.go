package plugins

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/store"
	"github.com/seibel777/tien.app/pkg/model"
)

const defaultPluginTimeoutMS = 20000

func RunRepoPlugins(ctx context.Context, repoPath string, cfg app.Config, scanTime time.Time) ([]model.Finding, error) {
	plugins := filterPlugins(cfg.Plugins, "repo")
	return runPlugins(ctx, plugins, repoPath, nil, scanTime, model.SourceRepo)
}

func RunURLPlugins(ctx context.Context, targets []string, cfg app.Config, scanTime time.Time) ([]model.Finding, error) {
	plugins := filterPlugins(cfg.Plugins, "url")
	if len(plugins) == 0 {
		return nil, nil
	}
	var input bytes.Buffer
	for _, target := range targets {
		input.WriteString(target)
		input.WriteByte('\n')
	}
	return runPlugins(ctx, plugins, "", input.Bytes(), scanTime, model.SourceURL)
}

func CountEnabled(cfg app.Config, kind string) int {
	count := 0
	for _, plugin := range cfg.Plugins {
		if !plugin.Enabled {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(plugin.Kind), kind) {
			count++
		}
	}
	return count
}

func HasEnabled(cfg app.Config, kind string) bool {
	return CountEnabled(cfg, kind) > 0
}

func runPlugins(ctx context.Context, plugins []app.PluginConfig, repoPath string, input []byte, scanTime time.Time, fallbackSource model.Source) ([]model.Finding, error) {
	if len(plugins) == 0 {
		return nil, nil
	}

	var findings []model.Finding
	var errs []error

	for _, plugin := range plugins {
		name := pluginName(plugin)
		if plugin.Command == "" {
			errs = append(errs, fmt.Errorf("plugin %s missing command", name))
			continue
		}

		timeout := plugin.TimeoutMS
		if timeout <= 0 {
			timeout = defaultPluginTimeoutMS
		}

		pluginCtx := ctx
		var cancel context.CancelFunc
		if timeout > 0 {
			pluginCtx, cancel = context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
		}

		stdout, stderr, err := runPluginCommand(pluginCtx, plugin, repoPath, input, scanTime)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			if stderr != "" {
				err = fmt.Errorf("%s: %s", err, stderr)
			}
			errs = append(errs, fmt.Errorf("plugin %s: %w", name, err))
			continue
		}

		pluginFindings, err := parsePluginOutput(stdout, plugin)
		if err != nil {
			errs = append(errs, fmt.Errorf("plugin %s: %w", name, err))
			continue
		}

		normalized := normalizeFindings(pluginFindings, name, fallbackSource, scanTime)
		findings = append(findings, normalized...)
	}

	model.SortFindings(findings)
	if len(errs) > 0 {
		return findings, errors.Join(errs...)
	}
	return findings, nil
}

func filterPlugins(plugins []app.PluginConfig, kind string) []app.PluginConfig {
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

func runPluginCommand(ctx context.Context, plugin app.PluginConfig, repoPath string, input []byte, scanTime time.Time) ([]byte, string, error) {
	path, err := exec.LookPath(plugin.Command)
	if err != nil {
		return nil, "", fmt.Errorf("command not found: %w", err)
	}

	cmd := exec.CommandContext(ctx, path, plugin.Args...)
	if repoPath != "" {
		cmd.Dir = repoPath
	}

	env := os.Environ()
	env = append(env, "TIEN_PLUGIN_NAME="+pluginName(plugin))
	env = append(env, "TIEN_PLUGIN_KIND="+strings.ToLower(strings.TrimSpace(plugin.Kind)))
	env = append(env, "TIEN_SCAN_TIME="+scanTime.Format(time.RFC3339))
	if repoPath != "" {
		env = append(env, "TIEN_REPO_PATH="+repoPath)
	}
	if len(input) > 0 {
		env = append(env, fmt.Sprintf("TIEN_TARGET_COUNT=%d", bytes.Count(input, []byte{'\n'})))
		env = append(env, "TIEN_TARGETS_FORMAT=lines")
	}
	cmd.Env = env

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if len(input) > 0 {
		cmd.Stdin = bytes.NewReader(input)
	}

	err = cmd.Run()
	return stdout.Bytes(), strings.TrimSpace(stderr.String()), err
}

func parsePluginOutput(stdout []byte, plugin app.PluginConfig) ([]model.Finding, error) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return nil, nil
	}
	format := strings.ToLower(strings.TrimSpace(plugin.Format))
	if format == "" {
		format = "jsonl"
	}

	switch format {
	case "jsonl":
		return store.ReadFindings(bytes.NewReader(trimmed), store.FormatJSONL)
	case "gob":
		return store.ReadFindings(bytes.NewReader(trimmed), store.FormatGob)
	default:
		return nil, fmt.Errorf("unsupported plugin format %q", format)
	}
}

func normalizeFindings(findings []model.Finding, pluginName string, fallbackSource model.Source, scanTime time.Time) []model.Finding {
	if len(findings) == 0 {
		return nil
	}
	nameTag := "plugin:" + pluginName
	for i := range findings {
		if findings[i].Source == "" {
			findings[i].Source = fallbackSource
		}
		if findings[i].Timestamp.IsZero() {
			findings[i].Timestamp = scanTime
		}
		if !hasTag(findings[i].Tags, nameTag) {
			findings[i].Tags = append(findings[i].Tags, nameTag)
		}
		findings[i].Normalize()
	}
	return findings
}

func pluginName(plugin app.PluginConfig) string {
	name := strings.TrimSpace(plugin.Name)
	if name != "" {
		return name
	}
	return filepath.Base(plugin.Command)
}

func hasTag(tags []string, tag string) bool {
	for _, value := range tags {
		if value == tag {
			return true
		}
	}
	return false
}
