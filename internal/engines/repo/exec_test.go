package repo

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestRewriteRepoPathsForContainer(t *testing.T) {
	repoPath := filepath.Join(string(filepath.Separator), "Users", "operator", "app")
	rulesPath := filepath.Join(repoPath, "rules", "security.yml")
	outsidePath := filepath.Join(string(filepath.Separator), "operator", "shared.yml")

	args := rewriteRepoPathsForContainer(repoPath, []string{
		"--source", repoPath,
		"--config", rulesPath,
		"--baseline=" + filepath.Join(repoPath, "baseline.json"),
		"--outside", outsidePath,
		"p/default",
	})
	for _, expected := range []string{"/repo", "/repo/rules/security.yml", "--baseline=/repo/baseline.json", outsidePath, "p/default"} {
		if !slices.Contains(args, expected) {
			t.Fatalf("rewritten args %v do not contain %q", args, expected)
		}
	}
}

func TestDockerEngineArgsUseMountedRepositoryPath(t *testing.T) {
	repoPath := filepath.Join(string(filepath.Separator), "Users", "operator", "app")
	tests := map[string][]string{
		"gitleaks": gitleaksDockerArgs(repoPath, "gitleaks:test", []string{"dir", repoPath}),
		"osv":      osvDockerArgs(repoPath, "osv:test", osvScanArgs(repoPath)),
		"semgrep":  semgrepDockerArgs(repoPath, "semgrep:test", []string{"--json", repoPath}),
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			if !slices.Contains(args, containerRepoPath) {
				t.Fatalf("container args do not target %s: %v", containerRepoPath, args)
			}
			for _, arg := range args {
				if arg == repoPath {
					t.Fatalf("host repository path leaked into scanner arguments: %v", args)
				}
			}
		})
	}
}

func TestGitleaksUsesCurrentDirectoryCommandAndDistinctFindingExitCode(t *testing.T) {
	if gitleaksFindingExitCode == 0 || gitleaksFindingExitCode == 1 {
		t.Fatalf("finding exit code must remain distinct from success and generic errors: %d", gitleaksFindingExitCode)
	}
	args := gitleaksScanArgs("/repo", nil)
	if args[0] != "dir" || !slices.Contains(args, "10") || args[len(args)-1] != "/repo" {
		t.Fatalf("Gitleaks must use the current directory scan command: %v", args)
	}
}

func TestOSVUsesCurrentSourceScanCommand(t *testing.T) {
	args := osvScanArgs("/workspace/app")
	if len(args) < 2 || args[0] != "scan" || args[1] != "source" {
		t.Fatalf("OSV must use the current `scan source` command: %v", args)
	}
}
