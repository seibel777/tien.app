package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seibel777/tien.app/pkg/model"
)

type Collector struct {
	source string

	targetsTotal  atomic.Int64
	targetsDone   atomic.Int64
	findingsTotal atomic.Int64
	errorsTotal   atomic.Int64

	mu            sync.Mutex
	severityCount map[model.Severity]int64
	startedAt     time.Time
	finishedAt    time.Time
}

type Snapshot struct {
	Source       string
	TargetsTotal int64
	TargetsDone  int64
	Findings     int64
	Errors       int64
	Severity     map[string]int64
	StartedAt    time.Time
	FinishedAt   time.Time
}

func NewCollector(source string) *Collector {
	return &Collector{
		source:        source,
		severityCount: make(map[model.Severity]int64),
	}
}

func (c *Collector) Start(totalTargets int) {
	if c == nil {
		return
	}
	c.targetsTotal.Store(int64(totalTargets))
	c.mu.Lock()
	c.startedAt = time.Now().UTC()
	c.mu.Unlock()
}

func (c *Collector) SetTargetsTotal(totalTargets int) {
	if c == nil {
		return
	}
	c.targetsTotal.Store(int64(totalTargets))
}

func (c *Collector) MarkTargetDone() {
	if c == nil {
		return
	}
	c.targetsDone.Add(1)
}

func (c *Collector) AddFindings(findings []model.Finding) {
	if c == nil || len(findings) == 0 {
		return
	}
	c.findingsTotal.Add(int64(len(findings)))
	c.mu.Lock()
	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = model.SeverityInfo
		}
		c.severityCount[severity]++
	}
	c.mu.Unlock()
}

func (c *Collector) IncErrors() {
	if c == nil {
		return
	}
	c.errorsTotal.Add(1)
}

func (c *Collector) MarkComplete() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.finishedAt = time.Now().UTC()
	c.mu.Unlock()
}

func (c *Collector) Snapshot() Snapshot {
	if c == nil {
		return Snapshot{}
	}
	c.mu.Lock()
	severity := make(map[string]int64, len(c.severityCount))
	for key, value := range c.severityCount {
		severity[string(key)] = value
	}
	started := c.startedAt
	finished := c.finishedAt
	c.mu.Unlock()

	return Snapshot{
		Source:       c.source,
		TargetsTotal: c.targetsTotal.Load(),
		TargetsDone:  c.targetsDone.Load(),
		Findings:     c.findingsTotal.Load(),
		Errors:       c.errorsTotal.Load(),
		Severity:     severity,
		StartedAt:    started,
		FinishedAt:   finished,
	}
}

func (c *Collector) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", "text/plain; version=0.0.4")
	snap := c.Snapshot()

	writeMetric(writer, "tien_scan_started_timestamp_seconds", "gauge", map[string]string{"source": snap.Source}, float64(snap.StartedAt.Unix()))
	if !snap.FinishedAt.IsZero() {
		duration := snap.FinishedAt.Sub(snap.StartedAt).Seconds()
		writeMetric(writer, "tien_scan_duration_seconds", "gauge", map[string]string{"source": snap.Source}, duration)
	}
	writeMetric(writer, "tien_targets_total", "gauge", map[string]string{"source": snap.Source}, float64(snap.TargetsTotal))
	writeMetric(writer, "tien_targets_done", "gauge", map[string]string{"source": snap.Source}, float64(snap.TargetsDone))
	writeMetric(writer, "tien_findings_total", "counter", map[string]string{"source": snap.Source}, float64(snap.Findings))
	writeMetric(writer, "tien_scan_errors_total", "counter", map[string]string{"source": snap.Source}, float64(snap.Errors))

	severityKeys := make([]string, 0, len(snap.Severity))
	for key := range snap.Severity {
		severityKeys = append(severityKeys, key)
	}
	sort.Strings(severityKeys)
	for _, key := range severityKeys {
		labels := map[string]string{"source": snap.Source, "severity": key}
		writeMetric(writer, "tien_findings_severity_total", "counter", labels, float64(snap.Severity[key]))
	}
}

func writeMetric(writer http.ResponseWriter, name string, metricType string, labels map[string]string, value float64) {
	if labels == nil {
		labels = map[string]string{}
	}
	var labelPairs []string
	for key, val := range labels {
		labelPairs = append(labelPairs, fmt.Sprintf("%s=\"%s\"", key, escapeLabel(val)))
	}
	sort.Strings(labelPairs)
	labelStr := ""
	if len(labelPairs) > 0 {
		labelStr = "{" + strings.Join(labelPairs, ",") + "}"
	}
	fmt.Fprintf(writer, "# TYPE %s %s\n", name, metricType)
	fmt.Fprintf(writer, "%s%s %v\n", name, labelStr, value)
}

func escapeLabel(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\n", "\\n")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	return value
}
