package main

import (
	"fmt"
	"io"
	"os"

	"github.com/seibel777/tien.app/pkg/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage(os.Stdout)
		os.Exit(2)
	}

	switch os.Args[1] {
	case "help", "--help", "-h":
		printUsage(os.Stdout)
	case "version", "--version", "-v":
		fmt.Fprintln(os.Stdout, version.String())
	case "authorize":
		runAuthorize(os.Args[2:])
	case "merge":
		runMerge(os.Args[2:])
	case "report":
		runReport(os.Args[2:])
	case "encode":
		runEncode(os.Args[2:])
	case "plot":
		runPlot(os.Args[2:])
	case "diff":
		runDiff(os.Args[2:])
	case "history":
		runHistory(os.Args[2:])
	case "hybrid":
		runHybrid(os.Args[2:])
	case "mcp":
		runMCP(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage(os.Stderr)
		os.Exit(2)
	}
}

func printUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien <command> [flags]")
	fmt.Fprintln(writer, "Commands:")
	fmt.Fprintln(writer, "  authorize      Create a scoped, expiring domain authorization")
	fmt.Fprintln(writer, "  scan url       Scan URLs")
	fmt.Fprintln(writer, "  scan repo      Scan repo")
	fmt.Fprintln(writer, "  merge          Merge findings")
	fmt.Fprintln(writer, "  report         Generate report")
	fmt.Fprintln(writer, "  encode         Convert formats")
	fmt.Fprintln(writer, "  plot           Generate HTML plot")
	fmt.Fprintln(writer, "  diff           Compare two scans")
	fmt.Fprintln(writer, "  history        Show scan history")
	fmt.Fprintln(writer, "  hybrid         Run gitleaks via local or Docker fallback")
	fmt.Fprintln(writer, "  mcp            Run the local MCP server for AI coding agents")
	fmt.Fprintln(writer, "  version        Show version")
	fmt.Fprintln(writer, "\nUse 'tien <command> --help' for command-specific flags.")
}
