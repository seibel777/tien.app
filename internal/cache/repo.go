package cache

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/seibel777/tien.app/internal/store"
	"github.com/seibel777/tien.app/pkg/model"
)

type RepoMeta struct {
	Key            string            `json:"key"`
	Commit         string            `json:"commit"`
	ConfigHash     string            `json:"config_hash"`
	EngineVersions map[string]string `json:"engine_versions"`
	CreatedAt      time.Time         `json:"created_at"`
}

func LoadRepo(dir, key string) ([]model.Finding, bool, error) {
	path := repoCachePath(dir, key)
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer file.Close()

	findings, err := store.ReadFindings(file, store.FormatGob)
	if err != nil {
		return nil, false, err
	}
	return findings, true, nil
}

func SaveRepo(dir, key string, findings []model.Finding, meta RepoMeta) error {
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		return err
	}

	dataPath := repoCachePath(dir, key)
	dataFile, err := os.Create(dataPath)
	if err != nil {
		return err
	}
	if err := store.WriteFindings(dataFile, store.FormatGob, findings); err != nil {
		_ = dataFile.Close()
		return err
	}
	if err := dataFile.Close(); err != nil {
		return err
	}

	metaPath := repoCacheMetaPath(dir, key)
	payload, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(metaPath, payload, 0o644)
}

func repoCachePath(dir, key string) string {
	return filepath.Join(dir, "repo", key+".gob")
}

func repoCacheMetaPath(dir, key string) string {
	return filepath.Join(dir, "repo", key+".json")
}
