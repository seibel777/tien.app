package plot

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

const (
	maxTopFingerprints = 10
	svgWidth           = 600
	svgHeight          = 120
)

type PlotData struct {
	GeneratedAt      string
	Total            int
	SeverityStats    []SeverityStat
	TimelineStats    []TimelineStat
	TimelinePolyline string
	TimelineWidth    int
	TimelineHeight   int
	TopFingerprints  []FingerprintStat
}

type SeverityStat struct {
	Severity string
	Count    int
	Percent  int
}

type TimelineStat struct {
	Date  string
	Count int
}

type FingerprintStat struct {
	Fingerprint string
	Short       string
	Count       int
}

func WriteHTMLReport(writer io.Writer, findings []model.Finding) error {
	data := buildPlotData(findings)
	tmpl, err := template.New("plot").Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return tmpl.Execute(writer, data)
}

func buildPlotData(findings []model.Finding) PlotData {
	data := PlotData{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		Total:          len(findings),
		TimelineWidth:  svgWidth,
		TimelineHeight: svgHeight,
	}

	data.SeverityStats = buildSeverityStats(findings)
	data.TimelineStats = buildTimelineStats(findings)
	data.TimelinePolyline = buildTimelinePolyline(data.TimelineStats)
	data.TopFingerprints = buildTopFingerprints(findings)

	return data
}

func buildSeverityStats(findings []model.Finding) []SeverityStat {
	counts := make(map[model.Severity]int)
	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		counts[severity]++
	}
	stats := make([]SeverityStat, 0, len(counts))
	total := len(findings)
	for _, severity := range model.SeverityOrderDesc() {
		count := counts[severity]
		percent := 0
		if total > 0 {
			percent = int(float64(count) / float64(total) * 100)
		}
		stats = append(stats, SeverityStat{
			Severity: string(severity),
			Count:    count,
			Percent:  percent,
		})
	}
	return stats
}

func buildTimelineStats(findings []model.Finding) []TimelineStat {
	counts := make(map[string]int)
	for _, finding := range findings {
		if finding.Timestamp.IsZero() {
			continue
		}
		day := finding.Timestamp.UTC().Format("2006-01-02")
		counts[day]++
	}
	if len(counts) == 0 {
		return nil
	}

	dates := make([]string, 0, len(counts))
	for date := range counts {
		dates = append(dates, date)
	}
	sort.Strings(dates)

	stats := make([]TimelineStat, 0, len(dates))
	for _, date := range dates {
		stats = append(stats, TimelineStat{Date: date, Count: counts[date]})
	}
	return stats
}

func buildTimelinePolyline(stats []TimelineStat) string {
	if len(stats) == 0 {
		return ""
	}

	maxCount := 0
	for _, stat := range stats {
		if stat.Count > maxCount {
			maxCount = stat.Count
		}
	}
	if maxCount == 0 {
		return ""
	}

	points := make([]string, 0, len(stats))
	stepX := float64(svgWidth-20) / float64(len(stats)-1)
	for idx, stat := range stats {
		x := 10 + float64(idx)*stepX
		y := float64(svgHeight-10) - (float64(stat.Count)/float64(maxCount))*float64(svgHeight-20)
		points = append(points, fmt.Sprintf("%.2f,%.2f", x, y))
	}
	return strings.Join(points, " ")
}

func buildTopFingerprints(findings []model.Finding) []FingerprintStat {
	counts := make(map[string]int)
	for _, finding := range findings {
		fingerprint := finding.Fingerprint
		if fingerprint == "" {
			fingerprint = model.ComputeFingerprint(finding)
		}
		counts[fingerprint]++
	}

	stats := make([]FingerprintStat, 0, len(counts))
	for fp, count := range counts {
		stats = append(stats, FingerprintStat{
			Fingerprint: fp,
			Short:       shorten(fp, 12),
			Count:       count,
		})
	}

	sort.SliceStable(stats, func(i, j int) bool {
		if stats[i].Count != stats[j].Count {
			return stats[i].Count > stats[j].Count
		}
		return stats[i].Fingerprint < stats[j].Fingerprint
	})

	if len(stats) > maxTopFingerprints {
		stats = stats[:maxTopFingerprints]
	}
	return stats
}

func shorten(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 || len(value) <= max {
		return value
	}
	return value[:max]
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tien Report</title>
<style>
:root {
  --bg: #f4f1ea;
  --ink: #1e1b16;
  --accent: #b85c38;
  --muted: #8b7d6b;
  --card: #ffffff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: "IBM Plex Mono", "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  background: linear-gradient(120deg, #f4f1ea 0%, #f1e4d6 100%);
  color: var(--ink);
}
main {
  max-width: 980px;
  margin: 32px auto;
  padding: 0 24px 40px;
}
header {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  border-bottom: 2px solid var(--ink);
  padding-bottom: 16px;
}
header h1 {
  font-size: 28px;
  margin: 0;
  letter-spacing: 1px;
}
header .meta {
  color: var(--muted);
  font-size: 12px;
}
section {
  margin-top: 28px;
  padding: 20px;
  background: var(--card);
  border: 1px solid #e0d7c7;
  box-shadow: 6px 6px 0 rgba(0,0,0,0.08);
}
section h2 {
  margin-top: 0;
  font-size: 18px;
  text-transform: uppercase;
  letter-spacing: 1px;
}
.bar {
  height: 10px;
  background: var(--accent);
}
.sev-row {
  display: grid;
  grid-template-columns: 120px 1fr 60px;
  align-items: center;
  gap: 12px;
  margin: 8px 0;
}
.sev-label {
  font-weight: 600;
}
.totals {
  font-size: 14px;
  color: var(--muted);
}
.table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.table th, .table td {
  border-bottom: 1px solid #eee;
  padding: 8px 6px;
  text-align: left;
}
.table th {
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--muted);
}
.timeline {
  width: 100%;
  overflow-x: auto;
}
.timeline svg {
  width: 100%;
  height: 140px;
}
.timeline-labels {
  display: flex;
  gap: 12px;
  font-size: 11px;
  color: var(--muted);
  margin-top: 6px;
  flex-wrap: wrap;
}
</style>
</head>
<body>
<main>
  <header>
    <h1>Tien Report</h1>
    <div class="meta">generated {{.GeneratedAt}} · total {{.Total}}</div>
  </header>

  <section>
    <h2>Severity Distribution</h2>
    {{range .SeverityStats}}
      <div class="sev-row">
        <div class="sev-label">{{.Severity}}</div>
        <div class="bar" style="width: {{.Percent}}%;"></div>
        <div class="totals">{{.Count}}</div>
      </div>
    {{end}}
  </section>

  <section>
    <h2>Findings Over Time</h2>
    <div class="timeline">
      <svg viewBox="0 0 {{.TimelineWidth}} {{.TimelineHeight}}" preserveAspectRatio="none">
        <polyline fill="none" stroke="#b85c38" stroke-width="2" points="{{.TimelinePolyline}}"></polyline>
      </svg>
    </div>
    <div class="timeline-labels">
      {{range .TimelineStats}}
        <span>{{.Date}}: {{.Count}}</span>
      {{end}}
    </div>
  </section>

  <section>
    <h2>Top Recurring Fingerprints</h2>
    <table class="table">
      <thead>
        <tr>
          <th>Fingerprint</th>
          <th>Count</th>
        </tr>
      </thead>
      <tbody>
        {{range .TopFingerprints}}
        <tr>
          <td title="{{.Fingerprint}}">{{.Short}}</td>
          <td>{{.Count}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>
</main>
</body>
</html>`
