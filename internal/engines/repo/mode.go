package repo

import (
	"fmt"
	"strings"
)

type EngineMode string

const (
	EngineModeCLI    EngineMode = "cli"
	EngineModeDocker EngineMode = "docker"
	EngineModeHybrid EngineMode = "hybrid"
)

func ParseEngineMode(value string) (EngineMode, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return EngineModeHybrid, nil
	}

	switch EngineMode(value) {
	case EngineModeCLI, EngineModeDocker, EngineModeHybrid:
		return EngineMode(value), nil
	default:
		return "", fmt.Errorf("unknown engine mode %q", value)
	}
}
