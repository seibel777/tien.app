package scan

import (
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/cache"
	"github.com/seibel777/tien.app/pkg/model"
)

type urlCacheState struct {
	enabled bool
	dirty   bool
	mu      sync.Mutex
	entries map[string]cache.URLEntry
}

func loadURLCache(cfg app.Config) (*urlCacheState, string) {
	if !cfg.Cache.URL.Enabled {
		return nil, ""
	}
	cacheDir := cfg.Cache.Dir
	if cacheDir == "" {
		cacheDir = app.DefaultCacheDir()
	}
	if cacheDir == "" {
		return nil, ""
	}
	path := filepath.Join(cacheDir, "url-cache.json")
	cached, err := cache.LoadURL(path)
	if err != nil {
		return nil, ""
	}
	state := &urlCacheState{
		enabled: true,
		entries: cached.Entries,
	}
	return state, path
}

func saveURLCache(path string, state *urlCacheState) error {
	if state == nil || !state.enabled || path == "" {
		return nil
	}
	state.mu.Lock()
	entries := make(map[string]cache.URLEntry, len(state.entries))
	for key, entry := range state.entries {
		entries[key] = entry
	}
	state.mu.Unlock()
	return cache.SaveURL(path, cache.URLCache{Entries: entries})
}

func cacheHeadersForTarget(target urlTarget, cacheState *urlCacheState) (http.Header, *cache.URLEntry, string) {
	if cacheState == nil || !cacheState.enabled {
		return nil, nil, ""
	}
	key := target.Normalized
	entry, ok := cacheState.get(key)
	if !ok {
		return nil, nil, key
	}
	headers := make(http.Header)
	if entry.ETag != "" {
		headers.Set("If-None-Match", entry.ETag)
	}
	if entry.LastModified != "" {
		headers.Set("If-Modified-Since", entry.LastModified)
	}
	return headers, &entry, key
}

func touchURLCache(cacheState *urlCacheState, key string, entry *cache.URLEntry, scanTime time.Time) {
	if cacheState == nil || !cacheState.enabled || key == "" || entry == nil {
		return
	}
	updated := *entry
	updated.UpdatedAt = scanTime
	cacheState.set(key, updated)
}

func updateURLCache(cacheState *urlCacheState, key string, existing *cache.URLEntry, resp responseData, findings []model.Finding, scanTime time.Time) {
	if cacheState == nil || !cacheState.enabled || key == "" {
		return
	}
	etag := strings.TrimSpace(resp.Headers.Get("ETag"))
	lastModified := strings.TrimSpace(resp.Headers.Get("Last-Modified"))
	if existing != nil {
		if etag == "" {
			etag = existing.ETag
		}
		if lastModified == "" {
			lastModified = existing.LastModified
		}
	}
	if etag == "" && lastModified == "" {
		return
	}
	entry := cache.URLEntry{
		ETag:         etag,
		LastModified: lastModified,
		Findings:     cloneFindings(findings),
		UpdatedAt:    scanTime,
	}
	cacheState.set(key, entry)
}

func (state *urlCacheState) get(key string) (cache.URLEntry, bool) {
	if state == nil {
		return cache.URLEntry{}, false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	entry, ok := state.entries[key]
	return entry, ok
}

func (state *urlCacheState) set(key string, entry cache.URLEntry) {
	if state == nil {
		return
	}
	state.mu.Lock()
	if state.entries == nil {
		state.entries = make(map[string]cache.URLEntry)
	}
	state.entries[key] = entry
	state.dirty = true
	state.mu.Unlock()
}

func cloneFindings(findings []model.Finding) []model.Finding {
	if len(findings) == 0 {
		return nil
	}
	out := make([]model.Finding, len(findings))
	for i, finding := range findings {
		out[i] = finding
		if len(finding.Tags) > 0 {
			out[i].Tags = append([]string(nil), finding.Tags...)
		}
		if len(finding.Metadata) > 0 {
			metadata := make(map[string]string, len(finding.Metadata))
			for key, value := range finding.Metadata {
				metadata[key] = value
			}
			out[i].Metadata = metadata
		}
	}
	return out
}

func applyTimestamp(findings []model.Finding, scanTime time.Time) {
	for i := range findings {
		findings[i].Timestamp = scanTime
	}
}
