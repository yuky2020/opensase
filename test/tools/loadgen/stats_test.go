package main

import (
	"encoding/json"
	"math"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	oneToHundred := make([]time.Duration, 100)
	for i := range 100 {
		// Store reversed so sorting is exercised on every lookup.
		oneToHundred[i] = time.Duration(100-i) * time.Millisecond
	}

	tests := []struct {
		name   string
		values []time.Duration
		p      float64
		want   time.Duration
	}{
		{
			name:   "nil input p50",
			values: nil,
			p:      50,
			want:   0,
		},
		{
			name:   "empty input p95",
			values: []time.Duration{},
			p:      95,
			want:   0,
		},
		{
			name:   "one value p50",
			values: []time.Duration{42 * time.Millisecond},
			p:      50,
			want:   42 * time.Millisecond,
		},
		{
			name:   "one value p95",
			values: []time.Duration{42 * time.Millisecond},
			p:      95,
			want:   42 * time.Millisecond,
		},
		{
			name:   "one value p99",
			values: []time.Duration{42 * time.Millisecond},
			p:      99,
			want:   42 * time.Millisecond,
		},
		{
			name:   "even count p50",
			values: []time.Duration{40 * time.Millisecond, 10 * time.Millisecond, 30 * time.Millisecond, 20 * time.Millisecond},
			p:      50,
			want:   20 * time.Millisecond,
		},
		{
			name:   "even count p95",
			values: []time.Duration{40 * time.Millisecond, 10 * time.Millisecond, 30 * time.Millisecond, 20 * time.Millisecond},
			p:      95,
			want:   40 * time.Millisecond,
		},
		{
			name:   "odd count p50",
			values: []time.Duration{50 * time.Millisecond, 10 * time.Millisecond, 40 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond},
			p:      50,
			want:   30 * time.Millisecond,
		},
		{
			name:   "odd count p95",
			values: []time.Duration{50 * time.Millisecond, 10 * time.Millisecond, 40 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond},
			p:      95,
			want:   50 * time.Millisecond,
		},
		{
			name:   "1..100 p50",
			values: oneToHundred,
			p:      50,
			want:   50 * time.Millisecond,
		},
		{
			name:   "1..100 p95",
			values: oneToHundred,
			p:      95,
			want:   95 * time.Millisecond,
		},
		{
			name:   "1..100 p99",
			values: oneToHundred,
			p:      99,
			want:   99 * time.Millisecond,
		},
		{
			name:   "1..100 p100",
			values: oneToHundred,
			p:      100,
			want:   100 * time.Millisecond,
		},
		{
			name:   "1..100 p0",
			values: oneToHundred,
			p:      0,
			want:   1 * time.Millisecond,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := append([]time.Duration(nil), tt.values...)
			got := percentile(tt.values, tt.p)
			if got != tt.want {
				t.Fatalf("percentile(%v, %v) = %v, want %v", tt.values, tt.p, got, tt.want)
			}
			if !slices.Equal(tt.values, orig) {
				t.Fatalf("percentile mutated input slice")
			}
		})
	}
}

func TestThroughputMbps(t *testing.T) {
	tests := []struct {
		name  string
		bytes int64
		dur   time.Duration
		want  float64
	}{
		{name: "zero bytes", bytes: 0, dur: time.Second, want: 0},
		{name: "negative bytes", bytes: -100, dur: time.Second, want: 0},
		{name: "zero duration", bytes: 1000, dur: 0, want: 0},
		{name: "negative duration", bytes: 1000, dur: -time.Second, want: 0},
		{name: "1 Gbit/s", bytes: 125_000_000, dur: time.Second, want: 1000.0},
		{name: "300 Mbit/s", bytes: 37_500_000, dur: time.Second, want: 300.0},
		{name: "10 MiB over 10s", bytes: 10 << 20, dur: 10 * time.Second, want: 8.388608},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := throughputMbps(tt.bytes, tt.dur)
			if math.Abs(got-tt.want) > 1e-6 {
				t.Fatalf("throughputMbps(%d, %v) = %v, want %v", tt.bytes, tt.dur, got, tt.want)
			}
		})
	}
}

func TestBuildReport(t *testing.T) {
	lat100 := make([]time.Duration, 100)
	for i := range 100 {
		lat100[i] = time.Duration(i+1) * time.Millisecond
	}

	tests := []struct {
		name         string
		in           ReportInput
		wantConnP50  time.Duration
		wantConnP95  time.Duration
		wantConnMax  time.Duration
		wantReqP50   time.Duration
		wantReqP95   time.Duration
		wantReqP99   time.Duration
		wantMbps     float64
		wantTextSubs []string
	}{
		{
			name: "empty run",
			in: ReportInput{
				Mode:             modeLatency,
				Target:           defaultTarget,
				Concurrency:      1,
				DevicesRequested: 10,
			},
			wantConnP50: 0,
			wantConnP95: 0,
			wantConnMax: 0,
			wantReqP50:  0,
			wantReqP95:  0,
			wantReqP99:  0,
			wantMbps:    0,
			wantTextSubs: []string{
				"requested=10 enrolled=0 connected=0 failed=0",
				"ok=0 failed=0",
				"0.00 Mbit/s",
				"engine errors:   0",
			},
		},
		{
			name: "populated run",
			in: ReportInput{
				Mode:             modeDownload,
				Target:           "https://198.51.100.10/bytes?n=1048576",
				Concurrency:      2,
				Duration:         10 * time.Second,
				DevicesRequested: 20,
				DevicesEnrolled:  19,
				DevicesConnected: 18,
				DevicesFailed:    2,
				ConnectDurations: []time.Duration{
					300 * time.Millisecond,
					100 * time.Millisecond,
					200 * time.Millisecond,
					400 * time.Millisecond,
				},
				RequestsOK:        100,
				RequestsFailed:    3,
				BytesMoved:        125_000_000,
				RequestLatencies:  lat100,
				EngineErrorEvents: 4,
			},
			wantConnP50: 200 * time.Millisecond,
			wantConnP95: 400 * time.Millisecond,
			wantConnMax: 400 * time.Millisecond,
			wantReqP50:  50 * time.Millisecond,
			wantReqP95:  95 * time.Millisecond,
			wantReqP99:  99 * time.Millisecond,
			wantMbps:    100.0,
			wantTextSubs: []string{
				"requested=20 enrolled=19 connected=18 failed=2",
				"p50=200.00ms p95=400.00ms max=400.00ms",
				"ok=100 failed=3",
				"p50=50.00ms p95=95.00ms p99=99.00ms",
				"100.00 Mbit/s (125000000 bytes)",
				"engine errors:   4",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := BuildReport(tt.in)
			if rep.ConnectTime.P50 != tt.wantConnP50 || rep.ConnectTime.P95 != tt.wantConnP95 || rep.ConnectTime.Max != tt.wantConnMax {
				t.Fatalf("connect time = %+v, want p50=%v p95=%v max=%v", rep.ConnectTime, tt.wantConnP50, tt.wantConnP95, tt.wantConnMax)
			}
			if rep.Requests.P50 != tt.wantReqP50 || rep.Requests.P95 != tt.wantReqP95 || rep.Requests.P99 != tt.wantReqP99 {
				t.Fatalf("request latency = %+v, want p50=%v p95=%v p99=%v", rep.Requests, tt.wantReqP50, tt.wantReqP95, tt.wantReqP99)
			}
			if math.Abs(rep.Requests.ThroughputMbps-tt.wantMbps) > 1e-6 {
				t.Fatalf("throughput = %v, want %v", rep.Requests.ThroughputMbps, tt.wantMbps)
			}
			if rep.EngineErrorEvents != tt.in.EngineErrorEvents {
				t.Fatalf("engine errors = %d, want %d", rep.EngineErrorEvents, tt.in.EngineErrorEvents)
			}

			text := FormatReportText(rep)
			for _, sub := range tt.wantTextSubs {
				if !strings.Contains(text, sub) {
					t.Fatalf("FormatReportText missing %q in:\n%s", sub, text)
				}
			}

			rawJSON, err := FormatReportJSON(rep)
			if err != nil {
				t.Fatalf("FormatReportJSON: %v", err)
			}
			var decoded Report
			if err := json.Unmarshal(rawJSON, &decoded); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			if decoded.Devices != rep.Devices ||
				decoded.Requests.OK != rep.Requests.OK ||
				decoded.ConnectTime.P50Ms != rep.ConnectTime.P50Ms ||
				decoded.Requests.P95Ms != rep.Requests.P95Ms ||
				decoded.EngineErrorEvents != rep.EngineErrorEvents {
				t.Fatalf("JSON round-trip mismatch: got %+v, want %+v", decoded, rep)
			}
		})
	}
}

func TestParseTunnelConfig(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		wantAddrs int
		wantDNS   int
		wantMTU   int
		wantErr   bool
	}{
		{
			name:      "dual stack CIDR",
			raw:       `{"ipv4":"100.64.0.7/32","ipv6":"fd7a:5a5e::7/128","dns":["100.64.0.1"],"mtu":1280}`,
			wantAddrs: 2,
			wantDNS:   1,
			wantMTU:   1280,
		},
		{
			name:      "default MTU when zero",
			raw:       `{"ipv4":"100.64.0.7","dns":["100.64.0.1"],"mtu":0}`,
			wantAddrs: 1,
			wantDNS:   1,
			wantMTU:   1280,
		},
		{
			name:    "no addresses",
			raw:     `{"dns":["100.64.0.1"],"mtu":1280}`,
			wantErr: true,
		},
		{
			name:    "invalid json",
			raw:     `{`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addrs, dns, mtu, err := parseTunnelConfig(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if len(addrs) != tt.wantAddrs || len(dns) != tt.wantDNS || mtu != tt.wantMTU {
				t.Fatalf("got addrs=%d dns=%d mtu=%d, want %d/%d/%d", len(addrs), len(dns), mtu, tt.wantAddrs, tt.wantDNS, tt.wantMTU)
			}
		})
	}
}

func TestBuildRequestURL(t *testing.T) {
	tests := []struct {
		name   string
		target string
		mode   string
		size   int64
		want   string
	}{
		{
			name:   "latency preserves URL",
			target: "https://198.51.100.10/",
			mode:   modeLatency,
			size:   1048576,
			want:   "https://198.51.100.10/",
		},
		{
			name:   "download appends bytes with trailing slash",
			target: "https://198.51.100.10/",
			mode:   modeDownload,
			size:   1048576,
			want:   "https://198.51.100.10/bytes?n=1048576",
		},
		{
			name:   "download appends bytes without trailing slash",
			target: "https://198.51.100.10",
			mode:   modeDownload,
			size:   4096,
			want:   "https://198.51.100.10/bytes?n=4096",
		},
		{
			name:   "upload preserves URL",
			target: "https://198.51.100.10/",
			mode:   modeUpload,
			size:   2097152,
			want:   "https://198.51.100.10/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.target)
			if err != nil {
				t.Fatal(err)
			}
			if got := buildRequestURL(u, tt.mode, tt.size); got != tt.want {
				t.Fatalf("buildRequestURL(%q, %q, %d) = %q, want %q", tt.target, tt.mode, tt.size, got, tt.want)
			}
		})
	}
}
