package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seibel777/tien.app/internal/app"
	"github.com/seibel777/tien.app/internal/diff"
	"github.com/seibel777/tien.app/internal/history"
	"github.com/seibel777/tien.app/internal/metrics"
	"github.com/seibel777/tien.app/internal/plot"
	"github.com/seibel777/tien.app/internal/report"
	"github.com/seibel777/tien.app/internal/scan"
	"github.com/seibel777/tien.app/internal/store"
	"github.com/seibel777/tien.app/pkg/model"
)

func runMerge(args []string) {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var outputFormatFlag string
	var inputFormatFlag string
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&outputFormatFlag, "format", "", "output format: gob|jsonl")
	fs.StringVar(&inputFormatFlag, "input-format", "", "input format override: gob|jsonl")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printMergeUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	cfg := loadConfig(configPath)
	defaultFormat := mustDefaultFormat(cfg)
	outputFormat := mustParseOutputFormat(outputFormatFlag, cfg)
	inputFormat := mustParseInputFormat(inputFormatFlag)

	inputs := fs.Args()
	if len(inputs) == 0 {
		fatalf("merge requires at least one input file")
	}

	stdinCount := 0
	var batches [][]model.Finding
	for _, input := range inputs {
		if input == "-" {
			if stdinCount > 0 {
				fatalf("stdin can only be used once")
			}
			stdinCount++
		}
		findings, err := readFindingsFromPath(input, inputFormat, defaultFormat)
		if err != nil {
			fatalf("read %s: %v", input, err)
		}
		batches = append(batches, findings)
	}

	merged := store.MergeFindings(batches...)
	if err := store.WriteFindings(os.Stdout, outputFormat, merged); err != nil {
		fatalf("write output: %v", err)
	}
}

func runReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var inputFormatFlag string
	var reportType string
	var minSeverityFlag string
	var groupByFlag string
	var onlyTagsFlag string
	var topFlag int
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&inputFormatFlag, "input-format", "", "input format override: gob|jsonl")
	fs.StringVar(&reportType, "type", "text", "report type: text")
	fs.StringVar(&minSeverityFlag, "min-severity", string(model.SeverityInfo), "minimum severity")
	fs.StringVar(&groupByFlag, "group-by", "none", "group by: source|severity|target|none")
	fs.StringVar(&onlyTagsFlag, "only-tags", "", "comma-separated tags to include")
	fs.IntVar(&topFlag, "top", 5, "top issues to show in summary")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printReportUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	cfg := loadConfig(configPath)
	defaultFormat := mustDefaultFormat(cfg)
	inputFormat := mustParseInputFormat(inputFormatFlag)

	inputs := fs.Args()
	if len(inputs) > 1 {
		fatalf("report accepts at most one input file")
	}
	input := ""
	if len(inputs) == 1 {
		input = inputs[0]
	}

	findings, err := readFindingsFromPath(input, inputFormat, defaultFormat)
	if err != nil {
		fatalf("read input: %v", err)
	}

	reportType = strings.ToLower(strings.TrimSpace(reportType))
	minSeverity, ok := model.ParseSeverity(minSeverityFlag)
	if !ok {
		fatalf("invalid min severity %q", minSeverityFlag)
	}
	options := report.ReportOptions{
		MinSeverity: minSeverity,
		OnlyTags:    splitCSV(onlyTagsFlag),
		GroupBy:     groupByFlag,
		TopN:        topFlag,
	}

	switch reportType {
	case "text":
		if err := report.WriteTextReport(os.Stdout, findings, options); err != nil {
			fatalf("write report: %v", err)
		}
	case "md", "markdown":
		if err := report.WriteMarkdownReport(os.Stdout, findings, options); err != nil {
			fatalf("write report: %v", err)
		}
	case "sarif":
		if err := report.WriteSarifReport(os.Stdout, findings, options); err != nil {
			fatalf("write report: %v", err)
		}
	case "json":
		if err := report.WriteJSONReport(os.Stdout, findings, options); err != nil {
			fatalf("write report: %v", err)
		}
	default:
		fatalf("report type %q not implemented", reportType)
	}
}

func runEncode(args []string) {
	fs := flag.NewFlagSet("encode", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var inputFormatFlag string
	var outputFormatFlag string
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&inputFormatFlag, "input-format", "", "input format override: gob|jsonl")
	fs.StringVar(&outputFormatFlag, "to", "", "output format: gob|jsonl")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printEncodeUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}
	if outputFormatFlag == "" {
		fatalf("encode requires --to")
	}

	cfg := loadConfig(configPath)
	defaultFormat := mustDefaultFormat(cfg)
	inputFormat := mustParseInputFormat(inputFormatFlag)
	outputFormat := mustParseOutputFormat(outputFormatFlag, cfg)

	inputs := fs.Args()
	if len(inputs) > 1 {
		fatalf("encode accepts at most one input file")
	}
	input := ""
	if len(inputs) == 1 {
		input = inputs[0]
	}

	findings, err := readFindingsFromPath(input, inputFormat, defaultFormat)
	if err != nil {
		fatalf("read input: %v", err)
	}

	if err := store.WriteFindings(os.Stdout, outputFormat, findings); err != nil {
		fatalf("write output: %v", err)
	}
}

func runPlot(args []string) {
	fs := flag.NewFlagSet("plot", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var inputFormatFlag string
	var minSeverityFlag string
	var onlyTagsFlag string
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&inputFormatFlag, "input-format", "", "input format override: gob|jsonl")
	fs.StringVar(&minSeverityFlag, "min-severity", string(model.SeverityInfo), "minimum severity")
	fs.StringVar(&onlyTagsFlag, "only-tags", "", "comma-separated tags to include")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printPlotUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	cfg := loadConfig(configPath)
	defaultFormat := mustDefaultFormat(cfg)
	inputFormat := mustParseInputFormat(inputFormatFlag)

	inputs := fs.Args()
	if len(inputs) > 1 {
		fatalf("plot accepts at most one input file")
	}
	input := ""
	if len(inputs) == 1 {
		input = inputs[0]
	}

	findings, err := readFindingsFromPath(input, inputFormat, defaultFormat)
	if err != nil {
		fatalf("read input: %v", err)
	}

	minSeverity, ok := model.ParseSeverity(minSeverityFlag)
	if !ok {
		fatalf("invalid min severity %q", minSeverityFlag)
	}
	filtered := report.FilterFindings(findings, report.ReportOptions{
		MinSeverity: minSeverity,
		OnlyTags:    splitCSV(onlyTagsFlag),
	})

	if err := plot.WriteHTMLReport(os.Stdout, filtered); err != nil {
		fatalf("write plot: %v", err)
	}
}

func runDiff(args []string) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var inputFormatFlag string
	var showHelp bool
	fs.StringVar(&inputFormatFlag, "input-format", "", "input format override: gob|jsonl")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printDiffUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	paths := fs.Args()
	if len(paths) != 2 {
		fatalf("diff requires two input files")
	}
	if paths[0] == "-" && paths[1] == "-" {
		fatalf("stdin can only be used once")
	}

	inputFormat := mustParseInputFormat(inputFormatFlag)
	oldFindings, err := readFindingsFromPath(paths[0], inputFormat, store.FormatGob)
	if err != nil {
		fatalf("read old input: %v", err)
	}
	newFindings, err := readFindingsFromPath(paths[1], inputFormat, store.FormatGob)
	if err != nil {
		fatalf("read new input: %v", err)
	}

	result := diff.Compare(oldFindings, newFindings)
	if err := diff.WriteTextDiff(os.Stdout, result); err != nil {
		fatalf("write diff: %v", err)
	}
}

func runHistory(args []string) {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var formatFlag string
	var limitFlag int
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&formatFlag, "format", "text", "output format: text|json")
	fs.IntVar(&limitFlag, "limit", 20, "max entries to show (0 for all)")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printHistoryUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	cfg := loadConfig(configPath)
	path := historyPath(cfg)
	if path == "" {
		fatalf("history path not configured")
	}
	entries, err := history.Load(path)
	if err != nil {
		fatalf("read history: %v", err)
	}
	if limitFlag > 0 && len(entries) > limitFlag {
		entries = entries[len(entries)-limitFlag:]
	}

	switch strings.ToLower(strings.TrimSpace(formatFlag)) {
	case "text":
		if err := writeHistoryText(os.Stdout, entries); err != nil {
			fatalf("write history: %v", err)
		}
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			fatalf("write history: %v", err)
		}
	default:
		fatalf("unknown history format: %s", formatFlag)
	}
}

func runScan(args []string) {
	if len(args) == 0 {
		printScanUsage(os.Stderr)
		os.Exit(2)
	}
	if args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printScanUsage(os.Stdout)
		return
	}

	subcommand := args[0]
	switch subcommand {
	case "url":
		runScanURL(args[1:])
	case "repo":
		runScanRepo(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown scan subcommand: %s\n\n", subcommand)
		printScanUsage(os.Stderr)
		os.Exit(2)
	}
}

func runScanURL(args []string) {
	fs := flag.NewFlagSet("scan url", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var targetsPath string
	var outputFormatFlag string
	var summaryFlag bool
	var cacheFlag string
	var historyFlag string
	var shardFlag string
	var policyFlag string
	var metricsFlag string
	var metricsListenFlag string
	var tuiFlag bool
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&targetsPath, "targets", "", "targets file (stdin if empty)")
	fs.StringVar(&outputFormatFlag, "format", "", "output format: gob|jsonl")
	fs.BoolVar(&summaryFlag, "summary", true, "print host summary to stderr")
	fs.StringVar(&cacheFlag, "cache", "auto", "cache mode: auto|true|false")
	fs.StringVar(&historyFlag, "history", "auto", "record run history: auto|true|false")
	fs.StringVar(&shardFlag, "shard", "", "shard mode: N/M")
	fs.StringVar(&policyFlag, "policy", "", "fail if findings >= severity (info|low|med|high|crit|off)")
	fs.StringVar(&metricsFlag, "metrics", "auto", "prometheus metrics: auto|true|false")
	fs.StringVar(&metricsListenFlag, "metrics-listen", "", "metrics listen address")
	fs.BoolVar(&tuiFlag, "tui", false, "show live summary on stderr")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printScanURLUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	cfg := loadConfig(configPath)
	cacheEnabled, err := resolveTriState(cacheFlag, cfg.Cache.URL.Enabled)
	if err != nil {
		fatalf("invalid cache value: %v", err)
	}
	cfg.Cache.URL.Enabled = cacheEnabled
	historyEnabled, err := resolveTriState(historyFlag, cfg.Cache.History.Enabled)
	if err != nil {
		fatalf("invalid history value: %v", err)
	}
	policyEnabled, policySeverity, err := resolvePolicy(policyFlag, cfg.Policy)
	if err != nil {
		fatalf("invalid policy value: %v", err)
	}
	metricsEnabled, err := resolveTriState(metricsFlag, cfg.Metrics.Enabled)
	if err != nil {
		fatalf("invalid metrics value: %v", err)
	}
	cfg.Metrics.Enabled = metricsEnabled
	if metricsListenFlag != "" {
		cfg.Metrics.Listen = metricsListenFlag
	}
	targets, err := readTargets(targetsPath)
	if err != nil {
		fatalf("read targets: %v", err)
	}
	shardIndex, shardTotal, err := parseShardSpec(shardFlag)
	if err != nil {
		fatalf("invalid shard: %v", err)
	}
	if shardTotal > 0 {
		targets, err = scan.FilterShardTargets(targets, shardIndex, shardTotal)
		if err != nil {
			fatalf("apply shard: %v", err)
		}
		if len(targets) == 0 {
			fatalf("no targets for shard %d/%d", shardIndex, shardTotal)
		}
	}
	if err := app.ValidateURLTargets(targets, cfg.Safety); err != nil {
		fatalf("safety check failed: %v", err)
	}
	outputFormat := mustParseOutputFormat(outputFormatFlag, cfg)

	runID := history.NewRunID()
	start := time.Now()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var collector *metrics.Collector
	if metricsEnabled || tuiFlag {
		collector = metrics.NewCollector("url")
	}
	if metricsEnabled {
		listen := cfg.Metrics.Listen
		if listen == "" {
			listen = "127.0.0.1:9465"
		}
		addr, _, err := metrics.StartServer(ctx, listen, collector)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: metrics server: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "metrics: listening on %s\n", addr)
		}
	}
	stopTUI := startTUISummary(ctx, collector, tuiFlag)
	defer stopTUI()

	findings, err := scan.ScanURLs(ctx, targets, cfg, collector)
	exitCode := 0
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "warning: scan url canceled; writing partial results")
			exitCode = 130
		} else {
			fmt.Fprintf(os.Stderr, "warning: scan url: %v\n", err)
			exitCode = 1
		}
	}

	if summaryFlag {
		summary := scan.SummarizeFindingsByHost(findings)
		if err := scan.WriteHostSummary(os.Stderr, summary); err != nil {
			fatalf("write summary: %v", err)
		}
	}

	scan.AssignRunID(findings, runID)
	if err := store.WriteFindings(os.Stdout, outputFormat, findings); err != nil {
		fatalf("write output: %v", err)
	}
	if historyEnabled {
		targetLabel := historyTargetLabel(targetsPath)
		if shardTotal > 0 {
			targetLabel = fmt.Sprintf("%s (shard %d/%d)", targetLabel, shardIndex, shardTotal)
		}
		recordHistory(cfg, history.RunEntry{
			ID:         runID,
			Source:     "url",
			Target:     targetLabel,
			StartedAt:  start.UTC(),
			DurationMS: time.Since(start).Milliseconds(),
			Findings:   len(findings),
			Severity:   history.SummarizeFindings(findings),
			Error:      historyError(err),
		})
	}
	if exitCode == 0 && policyEnabled {
		violations := countPolicyViolations(findings, policySeverity)
		if violations > 0 {
			fmt.Fprintf(os.Stderr, "policy: %d findings at or above %s\n", violations, policySeverity)
			exitCode = 3
		}
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func runScanRepo(args []string) {
	fs := flag.NewFlagSet("scan repo", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var configPath string
	var path string
	var outputFormatFlag string
	var cacheFlag string
	var historyFlag string
	var policyFlag string
	var metricsFlag string
	var metricsListenFlag string
	var tuiFlag bool
	var showHelp bool
	fs.StringVar(&configPath, "config", "", "config path")
	fs.StringVar(&path, "path", ".", "repository path")
	fs.StringVar(&outputFormatFlag, "format", "", "output format: gob|jsonl")
	fs.StringVar(&cacheFlag, "cache", "auto", "cache mode: auto|true|false")
	fs.StringVar(&historyFlag, "history", "auto", "record run history: auto|true|false")
	fs.StringVar(&policyFlag, "policy", "", "fail if findings >= severity (info|low|med|high|crit|off)")
	fs.StringVar(&metricsFlag, "metrics", "auto", "prometheus metrics: auto|true|false")
	fs.StringVar(&metricsListenFlag, "metrics-listen", "", "metrics listen address")
	fs.BoolVar(&tuiFlag, "tui", false, "show live summary on stderr")
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelp, "h", false, "show help")
	fs.Usage = func() { printScanRepoUsage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(2)
	}
	if showHelp {
		fs.Usage()
		return
	}

	cfg := loadConfig(configPath)
	cacheEnabled, err := resolveTriState(cacheFlag, cfg.Cache.Repo.Enabled)
	if err != nil {
		fatalf("invalid cache value: %v", err)
	}
	cfg.Cache.Repo.Enabled = cacheEnabled
	historyEnabled, err := resolveTriState(historyFlag, cfg.Cache.History.Enabled)
	if err != nil {
		fatalf("invalid history value: %v", err)
	}
	policyEnabled, policySeverity, err := resolvePolicy(policyFlag, cfg.Policy)
	if err != nil {
		fatalf("invalid policy value: %v", err)
	}
	metricsEnabled, err := resolveTriState(metricsFlag, cfg.Metrics.Enabled)
	if err != nil {
		fatalf("invalid metrics value: %v", err)
	}
	cfg.Metrics.Enabled = metricsEnabled
	if metricsListenFlag != "" {
		cfg.Metrics.Listen = metricsListenFlag
	}
	outputFormat := mustParseOutputFormat(outputFormatFlag, cfg)

	runID := history.NewRunID()
	start := time.Now()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var collector *metrics.Collector
	if metricsEnabled || tuiFlag {
		collector = metrics.NewCollector("repo")
	}
	if metricsEnabled {
		listen := cfg.Metrics.Listen
		if listen == "" {
			listen = "127.0.0.1:9465"
		}
		addr, _, err := metrics.StartServer(ctx, listen, collector)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: metrics server: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "metrics: listening on %s\n", addr)
		}
	}
	stopTUI := startTUISummary(ctx, collector, tuiFlag)
	defer stopTUI()

	findings, err := scan.ScanRepo(ctx, path, cfg, collector)
	exitCode := 0
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "warning: scan repo canceled; writing partial results")
			exitCode = 130
		} else {
			fmt.Fprintf(os.Stderr, "warning: scan repo: %v\n", err)
			exitCode = 1
		}
	}

	scan.AssignRunID(findings, runID)
	if err := store.WriteFindings(os.Stdout, outputFormat, findings); err != nil {
		fatalf("write output: %v", err)
	}
	if historyEnabled {
		recordHistory(cfg, history.RunEntry{
			ID:         runID,
			Source:     "repo",
			Target:     path,
			StartedAt:  start.UTC(),
			DurationMS: time.Since(start).Milliseconds(),
			Findings:   len(findings),
			Severity:   history.SummarizeFindings(findings),
			Error:      historyError(err),
		})
	}
	if exitCode == 0 && policyEnabled {
		violations := countPolicyViolations(findings, policySeverity)
		if violations > 0 {
			fmt.Fprintf(os.Stderr, "policy: %d findings at or above %s\n", violations, policySeverity)
			exitCode = 3
		}
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func readFindingsFromPath(path string, inputFormat store.Format, defaultFormat store.Format) ([]model.Finding, error) {
	format := inputFormat
	if format == "" {
		if path == "" || path == "-" {
			format = defaultFormat
		} else {
			detected, err := store.DetectFormat(path)
			if err != nil {
				return nil, err
			}
			format = detected
		}
	}

	var reader io.Reader
	if path == "" || path == "-" {
		reader = os.Stdin
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		reader = file
	}

	return store.ReadFindings(reader, format)
}

func readTargets(path string) ([]string, error) {
	var reader io.Reader
	if path == "" {
		reader = os.Stdin
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		reader = file
	}

	scanner := bufio.NewScanner(reader)
	var targets []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets found")
	}
	return targets, nil
}

func loadConfig(path string) app.Config {
	cfg, err := app.LoadConfig(path)
	if err != nil {
		fatalf("load config: %v", err)
	}
	return cfg
}

func mustDefaultFormat(cfg app.Config) store.Format {
	if cfg.Output.DefaultFormat == "" {
		return store.FormatGob
	}
	format, err := store.ParseFormat(cfg.Output.DefaultFormat)
	if err != nil {
		fatalf("invalid default format in config: %v", err)
	}
	return format
}

func mustParseInputFormat(value string) store.Format {
	if value == "" {
		return ""
	}
	format, err := store.ParseFormat(value)
	if err != nil {
		fatalf("invalid input format: %v", err)
	}
	return format
}

func mustParseOutputFormat(value string, cfg app.Config) store.Format {
	if value == "" {
		return mustDefaultFormat(cfg)
	}
	format, err := store.ParseFormat(value)
	if err != nil {
		fatalf("invalid output format: %v", err)
	}
	return format
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func printMergeUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien merge [--format gob|jsonl] [--input-format gob|jsonl] <file...>")
	fmt.Fprintln(writer, "Use '-' to read from stdin.")
}

func printReportUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien report [--type text|md|sarif|json] [--input-format gob|jsonl] [--min-severity info|low|med|high|crit] [--group-by source|severity|target|none] [--only-tags tag1,tag2] [--top N] [file]")
}

func splitCSV(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	var items []string
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			items = append(items, trimmed)
		}
	}
	return items
}

func resolveTriState(value string, fallback bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return fallback, nil
	case "true", "yes", "1":
		return true, nil
	case "false", "no", "0":
		return false, nil
	default:
		return false, fmt.Errorf("expected auto|true|false, got %q", value)
	}
}

func resolvePolicy(value string, cfg app.PolicyConfig) (bool, model.Severity, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "auto" {
		if !cfg.Enabled {
			return false, model.SeverityHigh, nil
		}
		if cfg.MinSeverity == "" {
			return true, model.SeverityHigh, nil
		}
		sev, ok := model.ParseSeverity(cfg.MinSeverity)
		if !ok {
			return false, "", fmt.Errorf("invalid policy min_severity %q", cfg.MinSeverity)
		}
		return true, sev, nil
	}
	if value == "off" || value == "false" || value == "0" {
		return false, model.SeverityHigh, nil
	}
	if value == "on" || value == "true" || value == "1" {
		sev := cfg.MinSeverity
		if sev == "" {
			sev = string(model.SeverityHigh)
		}
		parsed, ok := model.ParseSeverity(sev)
		if !ok {
			return false, "", fmt.Errorf("invalid policy min_severity %q", sev)
		}
		return true, parsed, nil
	}
	parsed, ok := model.ParseSeverity(value)
	if !ok {
		return false, "", fmt.Errorf("invalid policy severity %q", value)
	}
	return true, parsed, nil
}

func countPolicyViolations(findings []model.Finding, minSeverity model.Severity) int {
	threshold := model.SeverityRank(minSeverity)
	if threshold == 0 {
		return 0
	}
	count := 0
	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		if model.SeverityRank(severity) >= threshold {
			count++
		}
	}
	return count
}

func startTUISummary(ctx context.Context, collector *metrics.Collector, enabled bool) func() {
	if !enabled || collector == nil {
		return func() {}
	}
	done := make(chan struct{})
	ticker := time.NewTicker(500 * time.Millisecond)
	var lastLen int

	go func() {
		for {
			select {
			case <-ticker.C:
				line := formatTUISummary(collector.Snapshot())
				if line == "" {
					continue
				}
				if len(line) < lastLen {
					line = line + strings.Repeat(" ", lastLen-len(line))
				}
				lastLen = len(line)
				fmt.Fprintf(os.Stderr, "\r%s", line)
			case <-ctx.Done():
				return
			case <-done:
				return
			}
		}
	}()

	return func() {
		close(done)
		ticker.Stop()
		if lastLen > 0 {
			fmt.Fprint(os.Stderr, "\n")
		}
	}
}

func formatTUISummary(snapshot metrics.Snapshot) string {
	if snapshot.Source == "" {
		return ""
	}
	parts := []string{snapshot.Source}
	if snapshot.TargetsTotal > 0 {
		parts = append(parts, fmt.Sprintf("%d/%d targets", snapshot.TargetsDone, snapshot.TargetsTotal))
	}
	if snapshot.Findings > 0 {
		parts = append(parts, fmt.Sprintf("findings=%d", snapshot.Findings))
	}
	sevSummary := formatSeveritySummaryCounts(snapshot.Severity)
	if sevSummary != "" {
		parts = append(parts, sevSummary)
	}
	if snapshot.Errors > 0 {
		parts = append(parts, fmt.Sprintf("errors=%d", snapshot.Errors))
	}
	if !snapshot.StartedAt.IsZero() {
		elapsed := time.Since(snapshot.StartedAt).Round(time.Second)
		parts = append(parts, "elapsed="+elapsed.String())
	}
	return strings.Join(parts, " | ")
}

func formatSeveritySummaryCounts(counts map[string]int64) string {
	if len(counts) == 0 {
		return ""
	}
	var parts []string
	for _, severity := range model.SeverityOrderDesc() {
		count := counts[string(severity)]
		if count > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", severity, count))
		}
	}
	return strings.Join(parts, " ")
}

func parseShardSpec(value string) (int, int, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, 0, nil
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("expected N/M, got %q", value)
	}
	index, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid shard index: %w", err)
	}
	total, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid shard total: %w", err)
	}
	if total <= 0 {
		return 0, 0, fmt.Errorf("shard total must be > 0")
	}
	if index <= 0 || index > total {
		return 0, 0, fmt.Errorf("shard index must be between 1 and %d", total)
	}
	return index, total, nil
}

func historyPath(cfg app.Config) string {
	cacheDir := cfg.Cache.Dir
	if cacheDir == "" {
		cacheDir = app.DefaultCacheDir()
	}
	if cacheDir == "" {
		return ""
	}
	return filepath.Join(cacheDir, "history.jsonl")
}

func recordHistory(cfg app.Config, entry history.RunEntry) {
	path := historyPath(cfg)
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "warning: create history dir: %v\n", err)
		return
	}
	if err := history.Append(path, entry); err != nil {
		fmt.Fprintf(os.Stderr, "warning: record history: %v\n", err)
	}
}

func historyTargetLabel(targetsPath string) string {
	if targetsPath == "" {
		return "stdin"
	}
	return targetsPath
}

func historyError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeHistoryText(writer io.Writer, entries []history.RunEntry) error {
	if _, err := fmt.Fprintf(writer, "Tien History (%d runs)\n", len(entries)); err != nil {
		return err
	}
	for _, entry := range entries {
		joined := formatSeveritySummary(entry.Severity)
		if joined == "" {
			joined = "no findings"
		}
		duration := time.Duration(entry.DurationMS) * time.Millisecond
		target := entry.Target
		if target == "" {
			target = "-"
		}
		line := fmt.Sprintf("- %s %s (%s) findings=%d %s duration=%s id=%s", entry.StartedAt.Format(time.RFC3339), entry.Source, target, entry.Findings, joined, duration, entry.ID)
		if entry.Error != "" {
			line = line + " error=" + entry.Error
		}
		if _, err := fmt.Fprintln(writer, line); err != nil {
			return err
		}
	}
	return nil
}

func formatSeveritySummary(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	var parts []string
	for _, severity := range model.SeverityOrderDesc() {
		count := counts[string(severity)]
		if count > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", severity, count))
		}
	}
	return strings.Join(parts, " ")
}

func printEncodeUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien encode --to gob|jsonl [--input-format gob|jsonl] [file]")
}

func printPlotUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien plot [--input-format gob|jsonl] [--min-severity info|low|med|high|crit] [--only-tags tag1,tag2] [file]")
}

func printDiffUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien diff [--input-format gob|jsonl] <old> <new>")
	fmt.Fprintln(writer, "Use '-' to read from stdin for one of the inputs.")
}

func printHistoryUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien history [--format text|json] [--limit N] [--config path]")
}

func printScanUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien scan <url|repo> [flags]")
}

func printScanURLUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien scan url [--targets file] [--format gob|jsonl] [--summary=true|false] [--cache auto|true|false] [--history auto|true|false] [--shard N/M] [--policy <severity|off>] [--metrics auto|true|false] [--metrics-listen addr] [--tui]")
}

func printScanRepoUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien scan repo [--path dir] [--format gob|jsonl] [--cache auto|true|false] [--history auto|true|false] [--policy <severity|off>] [--metrics auto|true|false] [--metrics-listen addr] [--tui]")
}

func printHybridUsage(writer io.Writer) {
	fmt.Fprintln(writer, "Usage:\n  tien hybrid [--path dir] [--image <docker-image>] [-- <gitleaks-args>]")
	fmt.Fprintln(writer, "Behavior:")
	fmt.Fprintln(writer, "  - Uses local gitleaks if available.")
	fmt.Fprintln(writer, "  - Falls back to Docker if gitleaks is missing.")
	fmt.Fprintln(writer, "\nExamples:")
	fmt.Fprintln(writer, "  tien hybrid --path .")
	fmt.Fprintln(writer, "  tien hybrid --image ghcr.io/gitleaks/gitleaks:latest -- --redact")
}
