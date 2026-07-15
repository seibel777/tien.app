package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/seibel777/tien.app/internal/mcpserver"
)

func runMCP(args []string) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var root string
	var configPath string
	var showHelp bool
	fs.StringVar(&root, "root", ".", "repository root exposed to MCP tools")
	fs.StringVar(&configPath, "config", "", "operator-owned Tien config and URL authorization policy")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printMCPUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "error: mcp does not accept positional arguments")
		fs.Usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := mcpserver.Run(ctx, mcpserver.Options{
		Root:              root,
		DefaultConfigPath: configPath,
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		fatalf("MCP server: %v", err)
	}
}

func printMCPUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien mcp [--root dir] [--config path]")
	fmt.Fprintln(writer, "Runs a local Model Context Protocol server over stdin/stdout.")
	fmt.Fprintln(writer, "Repository paths cannot escape --root. URL scans use only the operator-owned authorization policy.")
}
