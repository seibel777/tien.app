package cache

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

type URLCache struct {
	Entries map[string]URLEntry `json:"entries"`
}

type URLEntry struct {
	ETag         string          `json:"etag,omitempty"`
	LastModified string          `json:"last_modified,omitempty"`
	Findings     []model.Finding `json:"findings,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

func LoadURL(path string) (URLCache, error) {
	cache := URLCache{Entries: make(map[string]URLEntry)}
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cache, nil
		}
		return cache, err
	}
	defer file.Close()

	dec := json.NewDecoder(file)
	if err := dec.Decode(&cache); err != nil {
		return URLCache{Entries: make(map[string]URLEntry)}, err
	}
	if cache.Entries == nil {
		cache.Entries = make(map[string]URLEntry)
	}
	return cache, nil
}

func SaveURL(path string, cache URLCache) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, payload, 0o644)
}
