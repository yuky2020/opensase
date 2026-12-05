package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseFlags(t *testing.T) {
	base := []string{"-control", "https://controlplane:8443", "-key-file", "/tmp/loadgen.key"}
	noEnv := func(string) string { return "" }

	t.Run("defaults", func(t *testing.T) {
		cfg, err := parseFlags(base, noEnv)
		if err != nil {
			t.Fatalf("parseFlags returned error: %v", err)
		}
		if cfg.rate != 0 {
			t.Fatalf("default rate = %v, want 0", cfg.rate)
		}
		if cfg.first != 1 {
			t.Fatalf("default first = %d, want 1", cfg.first)
		}
	})

	t.Run("explicit rate and first", func(t *testing.T) {
		args := append(append([]string(nil), base...), "-rate", "12.5", "-first", "201", "-devices", "10")
		cfg, err := parseFlags(args, noEnv)
		if err != nil {
			t.Fatalf("parseFlags returned error: %v", err)
		}
		if cfg.rate != 12.5 {
			t.Fatalf("rate = %v, want 12.5", cfg.rate)
		}
		if cfg.first != 201 {
			t.Fatalf("first = %d, want 201", cfg.first)
		}
		if cfg.devices != 10 {
			t.Fatalf("devices = %d, want 10", cfg.devices)
		}
	})

	invalid := []struct {
		name string
		args []string
	}{
		{name: "negative rate", args: []string{"-rate", "-1"}},
		{name: "negative fractional rate", args: []string{"-rate", "-0.5"}},
		{name: "NaN rate", args: []string{"-rate", "NaN"}},
		{name: "Inf rate", args: []string{"-rate", "Inf"}},
		{name: "first zero", args: []string{"-first", "0"}},
		{name: "negative first", args: []string{"-first", "-3"}},
	}

	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			args := append(append([]string(nil), base...), tt.args...)
			if _, err := parseFlags(args, noEnv); err == nil {
				t.Fatalf("parseFlags(%v) succeeded, want error", tt.args)
			}
		})
	}
}

func TestNextPacedSlot(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		now          time.Time
		rate         float64
		slot         int64
		wantStartAt  time.Time
		wantNextSlot int64
		wantSkipped  int64
	}{
		{
			name:         "rate zero means no waiting",
			now:          t0.Add(50 * time.Millisecond),
			rate:         0,
			slot:         0,
			wantStartAt:  t0.Add(50 * time.Millisecond),
			wantNextSlot: 1,
			wantSkipped:  0,
		},
		{
			name:         "on time before slot 0",
			now:          t0.Add(-30 * time.Millisecond),
			rate:         10,
			slot:         0,
			wantStartAt:  t0,
			wantNextSlot: 1,
			wantSkipped:  0,
		},
		{
			name:         "on time before slot 1",
			now:          t0.Add(25 * time.Millisecond),
			rate:         10,
			slot:         1,
			wantStartAt:  t0.Add(100 * time.Millisecond),
			wantNextSlot: 2,
			wantSkipped:  0,
		},
		{
			name:         "exact slot boundary",
			now:          t0.Add(100 * time.Millisecond),
			rate:         10,
			slot:         1,
			wantStartAt:  t0.Add(100 * time.Millisecond),
			wantNextSlot: 2,
			wantSkipped:  0,
		},
		{
			name:         "late by half interval skips none",
			now:          t0.Add(150 * time.Millisecond),
			rate:         10,
			slot:         1,
			wantStartAt:  t0.Add(150 * time.Millisecond),
			wantNextSlot: 2,
			wantSkipped:  0,
		},
		{
			name:         "late by 2.5 intervals gives 2 skipped slots",
			now:          t0.Add(350 * time.Millisecond),
			rate:         10,
			slot:         1,
			wantStartAt:  t0.Add(350 * time.Millisecond),
			wantNextSlot: 4,
			wantSkipped:  2,
		},
		{
			name:         "late by 2.5 intervals from slot 0 gives 2 skipped slots",
			now:          t0.Add(250 * time.Millisecond),
			rate:         10,
			slot:         0,
			wantStartAt:  t0.Add(250 * time.Millisecond),
			wantNextSlot: 3,
			wantSkipped:  2,
		},
		{
			name:         "late by exact 2 intervals gives 2 skipped slots",
			now:          t0.Add(300 * time.Millisecond),
			rate:         10,
			slot:         1,
			wantStartAt:  t0.Add(300 * time.Millisecond),
			wantNextSlot: 4,
			wantSkipped:  2,
		},
		{
			name:         "non-integer interval late by 2.5 intervals",
			now:          t0.Add(1166 * time.Millisecond),
			rate:         3,
			slot:         1,
			wantStartAt:  t0.Add(1166 * time.Millisecond),
			wantNextSlot: 4,
			wantSkipped:  2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotStart, gotNext, gotSkipped := nextPacedSlot(t0, tt.now, tt.rate, tt.slot)
			if !gotStart.Equal(tt.wantStartAt) {
				t.Fatalf("startAt = %v, want %v", gotStart, tt.wantStartAt)
			}
			if gotNext != tt.wantNextSlot {
				t.Fatalf("nextSlot = %d, want %d", gotNext, tt.wantNextSlot)
			}
			if gotSkipped != tt.wantSkipped {
				t.Fatalf("skipped = %d, want %d", gotSkipped, tt.wantSkipped)
			}
		})
	}
}

func TestDeviceName(t *testing.T) {
	tests := []struct {
		num  int
		want string
	}{
		{num: 1, want: "dev-0001"},
		{num: 125, want: "dev-0125"},
		{num: 201, want: "dev-0201"},
	}

	for _, tt := range tests {
		if got := deviceName(tt.num); got != tt.want {
			t.Fatalf("deviceName(%d) = %q, want %q", tt.num, got, tt.want)
		}
	}
}

func TestRunReportSkippedSlots(t *testing.T) {
	col := newRunCollector(10)
	col.recordSkippedSlots(7)

	rep := col.runReport(modeLatency, defaultTarget, 1, 10*time.Second)
	if rep.SkippedSlots != 7 {
		t.Fatalf("SkippedSlots = %d, want 7", rep.SkippedSlots)
	}

	text := formatRunReportText(rep)
	if !strings.Contains(text, "skipped slots:   7") {
		t.Fatalf("formatRunReportText missing skipped slots line:\n%s", text)
	}

	raw, err := formatRunReportJSON(rep)
	if err != nil {
		t.Fatalf("formatRunReportJSON: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("json.Unmarshal map: %v", err)
	}
	got, ok := fields["skipped_slots"].(float64)
	if !ok || int64(got) != 7 {
		t.Fatalf("JSON skipped_slots = %v (present=%v), want 7", fields["skipped_slots"], ok)
	}
}
