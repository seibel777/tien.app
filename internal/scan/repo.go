package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/cache"
	repoengine "github.com/seibel777/tien.app/internal/engines/repo"
	"github.com/seibel777/tien.app/internal/metrics"
	"github.com/seibel777/tien.app/internal/plugins"
	"github.com/seibel777/tien.app/pkg/model"
)

func ScanRepo(ctx context.Context, repoPath string, cfg app.Config, collector *metrics.Collector) ([]model.Finding, error) {
	if repoPath == "" {
		repoPath = "."
	}

	absPath, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve repo path: %w", err)
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("repo path %s: %w", absPath, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("repo path %s is not a directory", absPath)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	cacheDir := cfg.Cache.Dir
	if cacheDir == "" {
		cacheDir = app.DefaultCacheDir()
	}
	cacheKey := ""
	var cacheMeta cache.RepoMeta
	cacheEnabled := cfg.Cache.Repo.Enabled && cacheDir != ""
	if cacheEnabled {
		key, meta, ok, err := repoCacheKey(ctx, absPath, cfg)
		if err == nil && ok {
			cacheKey = key
			cacheMeta = meta
			if cached, hit, err := cache.LoadRepo(cacheDir, cacheKey); err == nil && hit {
				if collector != nil {
					collector.Start(1)
					collector.AddFindings(cached)
					collector.MarkTargetDone()
					collector.MarkComplete()
				}
				return cached, nil
			}
		}
	}

	var findings []model.Finding
	var errs []error

	pluginCount := plugins.CountEnabled(cfg, "repo")
	if collector != nil {
		engineCount := 0
		if cfg.Repo.Engines.Gitleaks.Enabled {
			engineCount++
		}
		if cfg.Repo.Engines.OSV.Enabled {
			engineCount++
		}
		if cfg.Repo.Engines.Semgrep.Enabled {
			engineCount++
		}
		collector.Start(engineCount + pluginCount)
	}

	scanTime := time.Now().UTC()
	if cfg.Repo.Engines.Gitleaks.Enabled {
		if ctx.Err() != nil {
			if collector != nil {
				collector.MarkComplete()
			}
			return findings, ctx.Err()
		}
		leaks, err := repoengine.RunGitleaks(ctx, absPath, cfg, scanTime)
		if err != nil {
			errs = append(errs, fmt.Errorf("gitleaks: %w", err))
			if collector != nil {
				collector.IncErrors()
			}
		} else {
			findings = append(findings, leaks...)
			if collector != nil {
				collector.AddFindings(leaks)
			}
		}
		if collector != nil {
			collector.MarkTargetDone()
		}
	}
	if cfg.Repo.Engines.OSV.Enabled {
		if ctx.Err() != nil {
			if collector != nil {
				collector.MarkComplete()
			}
			return findings, ctx.Err()
		}
		vulns, err := repoengine.RunOSV(ctx, absPath, cfg, scanTime)
		if err != nil {
			errs = append(errs, fmt.Errorf("osv-scanner: %w", err))
			if collector != nil {
				collector.IncErrors()
			}
		} else {
			findings = append(findings, vulns...)
			if collector != nil {
				collector.AddFindings(vulns)
			}
		}
		if collector != nil {
			collector.MarkTargetDone()
		}
	}
	if cfg.Repo.Engines.Semgrep.Enabled {
		if ctx.Err() != nil {
			if collector != nil {
				collector.MarkComplete()
			}
			return findings, ctx.Err()
		}
		results, err := repoengine.RunSemgrep(ctx, absPath, cfg, scanTime)
		if err != nil {
			errs = append(errs, fmt.Errorf("semgrep: %w", err))
			if collector != nil {
				collector.IncErrors()
			}
		} else {
			findings = append(findings, results...)
			if collector != nil {
				collector.AddFindings(results)
			}
		}
		if collector != nil {
			collector.MarkTargetDone()
		}
	}

	if ctx.Err() != nil {
		if collector != nil {
			collector.MarkComplete()
		}
		return findings, ctx.Err()
	}

	pluginFindings, pluginErr := plugins.RunRepoPlugins(ctx, absPath, cfg, scanTime)
	if pluginErr != nil {
		errs = append(errs, fmt.Errorf("plugins: %w", pluginErr))
		if collector != nil {
			collector.IncErrors()
		}
	}
	if len(pluginFindings) > 0 {
		findings = append(findings, pluginFindings...)
		if collector != nil {
			collector.AddFindings(pluginFindings)
		}
	}
	if pluginCount > 0 && collector != nil {
		for i := 0; i < pluginCount; i++ {
			collector.MarkTargetDone()
		}
	}

	if len(findings) == 0 && len(errs) == 0 && pluginCount == 0 {
		errs = append(errs, errors.New("no repo engines enabled"))
	}

	model.SortFindings(findings)

	if cacheEnabled && cacheKey != "" && len(errs) == 0 {
		cacheMeta.CreatedAt = scanTime
		_ = cache.SaveRepo(cacheDir, cacheKey, findings, cacheMeta)
	}
	if collector != nil {
		collector.MarkComplete()
	}
	if len(errs) > 0 {
		return findings, errors.Join(errs...)
	}
	return findings, nil
}
