package scan

import (
	"fmt"
	"hash/fnv"
	"strings"
)

func FilterShardTargets(targets []string, shard int, total int) ([]string, error) {
	if total <= 0 {
		return nil, fmt.Errorf("shard total must be > 0")
	}
	if shard <= 0 || shard > total {
		return nil, fmt.Errorf("shard index must be between 1 and %d", total)
	}
	if total == 1 {
		return targets, nil
	}

	filtered := make([]string, 0, len(targets))
	for _, raw := range targets {
		target, err := parseURLTarget(raw)
		if err != nil {
			return nil, err
		}
		if shardForTarget(target.Normalized, total) == shard {
			filtered = append(filtered, raw)
		}
	}
	return filtered, nil
}

func shardForTarget(value string, total int) int {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(strings.ToLower(strings.TrimSpace(value))))
	return int(hash.Sum32()%uint32(total)) + 1
}
