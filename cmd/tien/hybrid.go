package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const defaultGitleaksImage = "ghcr.io/gitleaks/gitleaks:latest"
const gitleaksFindingExitCode = 10

func runHybrid(args []string) {
	fs := flag.NewFlagSet("hybrid", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var path string
	var image string
	var showHelp bool
	fs.StringVar(&path, "path", ".", "repository path")
	fs.StringVar(&image, "image", defaultGitleaksImage, "docker image for gitleaks")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printHybridUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		fatalf("resolve path: %v", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		fatalf("path %s: %v", absPath, err)
	}
	if !info.IsDir() {
		fatalf("path %s is not a directory", absPath)
	}
	if image == "" {
		fatalf("docker image cannot be empty")
	}

	extraArgs := fs.Args()
	runner := gitleaksRunner{
		path:      absPath,
		image:     image,
		extraArgs: extraArgs,
	}
	if err := runner.Run(context.Background()); err != nil {
		fatalf("hybrid: %v", err)
	}
}

type gitleaksRunner struct {
	path      string
	image     string
	extraArgs []string
}

func (r gitleaksRunner) Run(ctx context.Context) error {
	if gitleaksPath, err := exec.LookPath("gitleaks"); err == nil {
		return runGitleaksCLI(ctx, gitleaksPath, r.path, r.extraArgs)
	}

	if _, err := exec.LookPath("docker"); err != nil {
		return errors.New("gitleaks not found and docker is not installed")
	}

	fmt.Fprintf(os.Stderr, "warning: gitleaks not found; running via docker image %s\n", r.image)
	return runGitleaksDocker(ctx, r.image, r.path, r.extraArgs)
}

func runGitleaksCLI(ctx context.Context, binPath, repoPath string, extraArgs []string) error {
	args := []string{"dir", "--report-format", "json", "--report-path", "-", "--exit-code", fmt.Sprintf("%d", gitleaksFindingExitCode)}
	args = append(args, extraArgs...)
	args = append(args, repoPath)
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return runCommandAllowFindings(cmd)
}

func runGitleaksDocker(ctx context.Context, image, repoPath string, extraArgs []string) error {
	volume := fmt.Sprintf("%s:/repo:ro", repoPath)
	args := []string{
		"run",
		"--rm",
		"-v",
		volume,
		"-w",
		"/repo",
		image,
		"dir",
		"--report-format",
		"json",
		"--report-path",
		"-",
		"--exit-code",
		fmt.Sprintf("%d", gitleaksFindingExitCode),
	}
	args = append(args, extraArgs...)
	args = append(args, "/repo")

	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return runCommandAllowFindings(cmd)
}

func runCommandAllowFindings(cmd *exec.Cmd) error {
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == gitleaksFindingExitCode {
			return nil
		}
		return err
	}
	return nil
}
