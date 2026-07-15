package repo

import (
	"slices"
	"testing"

	"github.com/seibel777/tien.app/internal/app"
)

func TestSemgrepScanArgsDisableImplicitFileSizeFilter(t *testing.T) {
	args, err := semgrepScanArgs("/repo", app.EngineConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) == 0 || args[0] != "scan" {
		t.Fatalf("Semgrep must use the explicit scan subcommand: %v", args)
	}
	index := slices.Index(args, "--max-target-bytes")
	if index < 0 || index+1 >= len(args) || args[index+1] != "0" {
		t.Fatalf("default Semgrep args must explicitly disable its file-size filter: %v", args)
	}

	for _, option := range []string{"--timeout", "--timeout-threshold"} {
		index = slices.Index(args, option)
		if index < 0 || index+1 >= len(args) || args[index+1] != "0" {
			t.Fatalf("default Semgrep args must explicitly disable %s: %v", option, args)
		}
	}

	args, err = semgrepScanArgs("/repo", app.EngineConfig{MaxTargetBytes: 42, TimeoutSeconds: 60, TimeoutThreshold: 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	index = slices.Index(args, "--max-target-bytes")
	if index < 0 || index+1 >= len(args) || args[index+1] != "42" {
		t.Fatalf("operator Semgrep target-size budget was not preserved: %v", args)
	}
}

func TestSemgrepDockerArgsInvokeOfficialCLIEntrypoint(t *testing.T) {
	args := semgrepDockerArgs("/workspace/app", "semgrep/semgrep:test", []string{"scan", "--json", "/workspace/app"})
	imageIndex := slices.Index(args, "semgrep/semgrep:test")
	if imageIndex < 0 || imageIndex+2 >= len(args) || args[imageIndex+1] != "semgrep" || args[imageIndex+2] != "scan" {
		t.Fatalf("Docker invocation must call `semgrep scan` explicitly: %v", args)
	}
	if !slices.Contains(args, "/repo") {
		t.Fatalf("Docker Semgrep target must use mounted repository path: %v", args)
	}
}

func TestSemgrepScanArgsRejectNegativeBudgets(t *testing.T) {
	for _, cfg := range []app.EngineConfig{
		{MaxTargetBytes: -1},
		{TimeoutSeconds: -1},
		{TimeoutThreshold: -1},
	} {
		if _, err := semgrepScanArgs("/repo", cfg, nil); err == nil {
			t.Fatalf("expected negative Semgrep budget to fail: %+v", cfg)
		}
	}
}
