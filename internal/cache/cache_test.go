package cache

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

func TestHashHelpers(t *testing.T) {
	first := HashStringMap(map[string]string{"b": "2", "a": "1"})
	second := HashStringMap(map[string]string{"a": "1", "b": "2"})
	if first != second {
		t.Fatalf("HashStringMap should be order-independent")
	}

	expected := HashBytes([]byte("a|b"))
	if got := HashStrings("a", "b"); got != expected {
		t.Fatalf("HashStrings got=%q want=%q", got, expected)
	}

	hashA, err := HashJSON(map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("HashJSON error: %v", err)
	}
	hashB, err := HashJSON(map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("HashJSON error: %v", err)
	}
	if hashA != hashB {
		t.Fatalf("HashJSON should be deterministic")
	}
}

func TestURLCacheSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "url-cache.json")

	entry := URLEntry{
		ETag:      "abc",
		UpdatedAt: time.Unix(10, 0).UTC(),
		Findings: []model.Finding{
			{ID: "id", Title: "title", Target: "https://example.com", Severity: model.SeverityLow},
		},
	}
	cache := URLCache{Entries: map[string]URLEntry{"https://example.com": entry}}
	if err := SaveURL(path, cache); err != nil {
		t.Fatalf("SaveURL error: %v", err)
	}

	loaded, err := LoadURL(path)
	if err != nil {
		t.Fatalf("LoadURL error: %v", err)
	}
	if len(loaded.Entries) != 1 {
		t.Fatalf("LoadURL entries=%d", len(loaded.Entries))
	}
	got := loaded.Entries["https://example.com"]
	if got.ETag != "abc" || len(got.Findings) != 1 {
		t.Fatalf("LoadURL entry mismatch: %+v", got)
	}
}

func TestRepoCacheSaveLoad(t *testing.T) {
	dir := t.TempDir()
	key := "abc123"
	findings := []model.Finding{{ID: "id", Title: "title", Target: "./", Severity: model.SeverityHigh}}
	meta := RepoMeta{Key: key, Commit: "deadbeef", CreatedAt: time.Unix(1, 0).UTC()}

	if err := SaveRepo(dir, key, findings, meta); err != nil {
		t.Fatalf("SaveRepo error: %v", err)
	}

	loaded, ok, err := LoadRepo(dir, key)
	if err != nil {
		t.Fatalf("LoadRepo error: %v", err)
	}
	if !ok {
		t.Fatalf("LoadRepo expected cache hit")
	}
	if len(loaded) != 1 || loaded[0].ID != "id" {
		t.Fatalf("LoadRepo findings mismatch: %+v", loaded)
	}

	metaPath := filepath.Join(dir, "repo", key+".json")
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("expected meta file: %v", err)
	}

	// Ensure gob data was written.
	dataPath := filepath.Join(dir, "repo", key+".gob")
	data, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatalf("read data file: %v", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		t.Fatalf("data file empty")
	}
}
