package history

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

type RunEntry struct {
	ID         string         `json:"id"`
	Source     string         `json:"source"`
	Target     string         `json:"target,omitempty"`
	StartedAt  time.Time      `json:"started_at"`
	DurationMS int64          `json:"duration_ms"`
	Findings   int            `json:"findings"`
	Severity   map[string]int `json:"severity"`
	Error      string         `json:"error,omitempty"`
}

func NewRunID() string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	suffix := hex.EncodeToString(buf[:])
	return time.Now().UTC().Format("20060102T150405Z") + "-" + suffix
}

func SummarizeFindings(findings []model.Finding) map[string]int {
	if len(findings) == 0 {
		return map[string]int{}
	}
	counts := make(map[string]int)
	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		counts[string(severity)]++
	}
	return counts
}

func Append(path string, entry RunEntry) error {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()

	enc := json.NewEncoder(file)
	enc.SetEscapeHTML(false)
	return enc.Encode(entry)
}

func Load(path string) ([]RunEntry, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()

	var entries []RunEntry
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var entry RunEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}
