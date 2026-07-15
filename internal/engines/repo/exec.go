package repo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

const containerRepoPath = "/repo"

type commandResult struct {
	stdout []byte
	stderr string
}

func runCommandCapture(ctx context.Context, name string, args []string, allowExitCodes ...int) (commandResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	result := commandResult{stdout: stdout.Bytes(), stderr: strings.TrimSpace(stderr.String())}
	if err == nil {
		return result, nil
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exitCode := exitErr.ExitCode()
		for _, allowed := range allowExitCodes {
			if exitCode == allowed {
				return result, nil
			}
		}
	}

	if result.stderr != "" {
		return result, fmt.Errorf("%s: %w", result.stderr, err)
	}
	return result, err
}

func pathExists(cmd string) (string, bool) {
	path, err := exec.LookPath(cmd)
	if err != nil {
		return "", false
	}
	return path, true
}

func rewriteRepoPathsForContainer(repoPath string, args []string) []string {
	rewritten := make([]string, len(args))
	for index, arg := range args {
		rewritten[index] = rewriteRepoPathForContainer(repoPath, arg)
		if key, value, found := strings.Cut(arg, "="); found {
			rewritten[index] = key + "=" + rewriteRepoPathForContainer(repoPath, value)
		}
	}
	return rewritten
}

func rewriteRepoPathForContainer(repoPath, value string) string {
	if !filepath.IsAbs(value) {
		return value
	}
	relative, err := filepath.Rel(filepath.Clean(repoPath), filepath.Clean(value))
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return value
	}
	if relative == "." {
		return containerRepoPath
	}
	return containerRepoPath + "/" + filepath.ToSlash(relative)
}
