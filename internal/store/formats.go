package store

import (
	"fmt"
	"path/filepath"
	"strings"
)

type Format string

const (
	FormatGob   Format = "gob"
	FormatJSONL Format = "jsonl"
)

func ParseFormat(value string) (Format, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch Format(value) {
	case FormatGob, FormatJSONL:
		return Format(value), nil
	default:
		return "", fmt.Errorf("unknown format %q", value)
	}
}

func DetectFormat(path string) (Format, error) {
	if path == "" || path == "-" {
		return "", fmt.Errorf("cannot detect format without a file path")
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".jsonl":
		return FormatJSONL, nil
	case ".gob", ".tien":
		return FormatGob, nil
	default:
		return "", fmt.Errorf("unknown format for %q", path)
	}
}
