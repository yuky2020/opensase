package main

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DeviceReport summarizes simulated device enrollment and connection outcomes.
type DeviceReport struct {
	Requested int `json:"requested"`
	Enrolled  int `json:"enrolled"`
	Connected int `json:"connected"`
	Failed    int `json:"failed"`
}

// ConnectTimeReport summarizes device connect durations (TunnelConfig + StartDevice).
type ConnectTimeReport struct {
	P50   time.Duration `json:"-"`
	P95   time.Duration `json:"-"`
	Max   time.Duration `json:"-"`
	P50Ms float64       `json:"p50Ms"`
	P95Ms float64       `json:"p95Ms"`
	MaxMs float64       `json:"maxMs"`
}

// RequestReport summarizes HTTP request counts, latencies and throughput.
type RequestReport struct {
	OK             int64         `json:"ok"`
	Failed         int64         `json:"failed"`
	Bytes          int64         `json:"bytes"`
	P50            time.Duration `json:"-"`
	P95            time.Duration `json:"-"`
	P99            time.Duration `json:"-"`
	P50Ms          float64       `json:"p50Ms"`
	P95Ms          float64       `json:"p95Ms"`
	P99Ms          float64       `json:"p99Ms"`
	ThroughputMbps float64       `json:"throughputMbps"`
}

// Report is the aggregated result of a load test run.
type Report struct {
	Mode              string            `json:"mode"`
	Target            string            `json:"target"`
	Concurrency       int               `json:"concurrency"`
	Duration          time.Duration     `json:"-"`
	DurationSeconds   float64           `json:"durationSeconds"`
	Devices           DeviceReport      `json:"devices"`
	ConnectTime       ConnectTimeReport `json:"connectTime"`
	Requests          RequestReport     `json:"requests"`
	EngineErrorEvents int64             `json:"engineErrorEvents"`
}

// ReportInput holds the raw measurements collected during a load test run.
type ReportInput struct {
	Mode              string
	Target            string
	Concurrency       int
	Duration          time.Duration
	DevicesRequested  int
	DevicesEnrolled   int
	DevicesConnected  int
	DevicesFailed     int
	ConnectDurations  []time.Duration
	RequestsOK        int64
	RequestsFailed    int64
	BytesMoved        int64
	RequestLatencies  []time.Duration
	EngineErrorEvents int64
}

// percentile returns the p-th nearest-rank percentile (0..100) of values without
// mutating the input slice. Empty input returns 0.
func percentile(values []time.Duration, p float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	return percentileSorted(sortedCopy(values), p)
}

func sortedCopy(values []time.Duration) []time.Duration {
	if len(values) == 0 {
		return nil
	}
	cp := make([]time.Duration, len(values))
	copy(cp, values)
	slices.Sort(cp)
	return cp
}

func percentileSorted(sorted []time.Duration, p float64) time.Duration {
	n := len(sorted)
	if n == 0 || math.IsNaN(p) {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[n-1]
	}
	idx := int(math.Ceil(p*float64(n)/100.0)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
}

func maxSorted(sorted []time.Duration) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[len(sorted)-1]
}

// throughputMbps computes aggregate throughput in megabits per second (decimal Mbit/s).
func throughputMbps(bytes int64, d time.Duration) float64 {
	if bytes <= 0 || d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / d.Seconds() / 1e6
}

func durationMs(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func formatDuration(d time.Duration) string {
	if d == 0 {
		return "0ms"
	}
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%.2fms", durationMs(d))
}

// BuildReport aggregates raw load test measurements into a Report. It does not mutate
// any slices in in.
func BuildReport(in ReportInput) Report {
	connSorted := sortedCopy(in.ConnectDurations)
	cP50 := percentileSorted(connSorted, 50)
	cP95 := percentileSorted(connSorted, 95)
	cMax := maxSorted(connSorted)

	latSorted := sortedCopy(in.RequestLatencies)
	rP50 := percentileSorted(latSorted, 50)
	rP95 := percentileSorted(latSorted, 95)
	rP99 := percentileSorted(latSorted, 99)

	dur := in.Duration
	if dur < 0 {
		dur = 0
	}

	return Report{
		Mode:            in.Mode,
		Target:          in.Target,
		Concurrency:     in.Concurrency,
		Duration:        dur,
		DurationSeconds: dur.Seconds(),
		Devices: DeviceReport{
			Requested: in.DevicesRequested,
			Enrolled:  in.DevicesEnrolled,
			Connected: in.DevicesConnected,
			Failed:    in.DevicesFailed,
		},
		ConnectTime: ConnectTimeReport{
			P50:   cP50,
			P95:   cP95,
			Max:   cMax,
			P50Ms: durationMs(cP50),
			P95Ms: durationMs(cP95),
			MaxMs: durationMs(cMax),
		},
		Requests: RequestReport{
			OK:             in.RequestsOK,
			Failed:         in.RequestsFailed,
			Bytes:          in.BytesMoved,
			P50:            rP50,
			P95:            rP95,
			P99:            rP99,
			P50Ms:          durationMs(rP50),
			P95Ms:          durationMs(rP95),
			P99Ms:          durationMs(rP99),
			ThroughputMbps: throughputMbps(in.BytesMoved, dur),
		},
		EngineErrorEvents: in.EngineErrorEvents,
	}
}

// FormatReportText renders a human-readable summary of r.
func FormatReportText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "OpenSASE loadgen report\n")
	fmt.Fprintf(&b, "  mode:            %s (target: %s, concurrency: %d/device)\n", r.Mode, r.Target, r.Concurrency)
	fmt.Fprintf(&b, "  duration:        %.2fs\n", r.DurationSeconds)
	fmt.Fprintf(&b, "  devices:         requested=%d enrolled=%d connected=%d failed=%d\n",
		r.Devices.Requested, r.Devices.Enrolled, r.Devices.Connected, r.Devices.Failed)
	fmt.Fprintf(&b, "  connect time:    p50=%s p95=%s max=%s\n",
		formatDuration(r.ConnectTime.P50), formatDuration(r.ConnectTime.P95), formatDuration(r.ConnectTime.Max))
	fmt.Fprintf(&b, "  requests:        ok=%d failed=%d\n", r.Requests.OK, r.Requests.Failed)
	fmt.Fprintf(&b, "  request latency: p50=%s p95=%s p99=%s\n",
		formatDuration(r.Requests.P50), formatDuration(r.Requests.P95), formatDuration(r.Requests.P99))
	fmt.Fprintf(&b, "  throughput:      %.2f Mbit/s (%d bytes)\n", r.Requests.ThroughputMbps, r.Requests.Bytes)
	fmt.Fprintf(&b, "  engine errors:   %d\n", r.EngineErrorEvents)
	return b.String()
}

// FormatReportJSON encodes r as indented JSON with a trailing newline.
func FormatReportJSON(r Report) ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

type progressSnapshot struct {
	requested int
	connected int64
	reqOK     int64
	reqFailed int64
	bytes     int64
}

type collector struct {
	requested int

	enrolled      atomic.Int64
	connected     atomic.Int64
	failedDevices atomic.Int64
	reqOK         atomic.Int64
	reqFailed     atomic.Int64
	bytes         atomic.Int64
	engineErrors  atomic.Int64

	mu               sync.Mutex
	connectDurations []time.Duration
	requestLatencies []time.Duration
}

func newCollector(requested int) *collector {
	return &collector{
		requested:        requested,
		connectDurations: make([]time.Duration, 0, requested),
	}
}

func (c *collector) recordEnrolled() {
	c.enrolled.Add(1)
}

func (c *collector) recordConnected(d time.Duration) {
	c.connected.Add(1)
	c.mu.Lock()
	c.connectDurations = append(c.connectDurations, d)
	c.mu.Unlock()
}

func (c *collector) recordDeviceFailed() {
	c.failedDevices.Add(1)
}

func (c *collector) recordRequestOK(bytes int64) {
	c.reqOK.Add(1)
	if bytes > 0 {
		c.bytes.Add(bytes)
	}
}

func (c *collector) recordRequestFailed() {
	c.reqFailed.Add(1)
}

func (c *collector) addLatencies(latencies []time.Duration) {
	if len(latencies) == 0 {
		return
	}
	c.mu.Lock()
	c.requestLatencies = append(c.requestLatencies, latencies...)
	c.mu.Unlock()
}

func (c *collector) snapshotProgress() progressSnapshot {
	return progressSnapshot{
		requested: c.requested,
		connected: c.connected.Load(),
		reqOK:     c.reqOK.Load(),
		reqFailed: c.reqFailed.Load(),
		bytes:     c.bytes.Load(),
	}
}

func (c *collector) report(mode, target string, concurrency int, dur time.Duration) Report {
	c.mu.Lock()
	conns := append([]time.Duration(nil), c.connectDurations...)
	lats := append([]time.Duration(nil), c.requestLatencies...)
	c.mu.Unlock()

	return BuildReport(ReportInput{
		Mode:              mode,
		Target:            target,
		Concurrency:       concurrency,
		Duration:          dur,
		DevicesRequested:  c.requested,
		DevicesEnrolled:   int(c.enrolled.Load()),
		DevicesConnected:  int(c.connected.Load()),
		DevicesFailed:     int(c.failedDevices.Load()),
		ConnectDurations:  conns,
		RequestsOK:        c.reqOK.Load(),
		RequestsFailed:    c.reqFailed.Load(),
		BytesMoved:        c.bytes.Load(),
		RequestLatencies:  lats,
		EngineErrorEvents: c.engineErrors.Load(),
	})
}
