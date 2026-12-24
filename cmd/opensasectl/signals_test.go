package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestWriteSignalEvents(t *testing.T) {
	received := time.Date(2026, 12, 24, 12, 30, 0, 0, time.UTC)
	eventAt := time.Date(2026, 12, 24, 12, 29, 45, 0, time.UTC)

	tests := []struct {
		name      string
		events    []api.SignalEvent
		wantLines int
		wantRow   []string
	}{
		{
			name:      "no events",
			events:    nil,
			wantLines: 1,
		},
		{
			name: "event without users",
			events: []api.SignalEvent{
				{
					ID:         7,
					ReceivedAt: received,
					EventAt:    eventAt,
					Type:       "verification",
					Result:     "ignored",
				},
			},
			wantLines: 2,
			wantRow: []string{
				"7",
				"2026-12-24T12:30:00Z",
				"2026-12-24T12:29:45Z",
				"verification",
				"-",
				"ignored",
			},
		},
		{
			name: "event with two users",
			events: []api.SignalEvent{
				{
					ID:         42,
					ReceivedAt: received,
					EventAt:    eventAt,
					Type:       "session-revoked",
					Detail:     "admin",
					Result:     "recorded",
					Users: []api.AdminUser{
						{ID: "u1", Email: "alice@example.com"},
						{ID: "u2", Email: "bob@example.com"},
					},
				},
			},
			wantLines: 2,
			wantRow: []string{
				"42",
				"2026-12-24T12:30:00Z",
				"2026-12-24T12:29:45Z",
				"session-revoked",
				"admin",
				"recorded",
				"alice@example.com, bob@example.com",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := writeSignalEvents(&buf, tc.events); err != nil {
				t.Fatalf("writeSignalEvents: %v", err)
			}
			out := buf.String()
			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			if len(lines) != tc.wantLines {
				t.Fatalf("got %d lines, want %d:\n%s", len(lines), tc.wantLines, out)
			}
			for _, col := range []string{"ID", "RECEIVED", "EVENT TIME", "TYPE", "DETAIL", "RESULT", "USERS"} {
				if !strings.Contains(lines[0], col) {
					t.Errorf("header %q missing column %q", lines[0], col)
				}
			}
			if len(tc.wantRow) > 0 {
				row := lines[1]
				for _, want := range tc.wantRow {
					if !strings.Contains(row, want) {
						t.Errorf("row %q missing %q", row, want)
					}
				}
				if tc.name == "event without users" && !strings.HasSuffix(row, "-") {
					t.Errorf("row %q should end with '-' when there are no users", row)
				}
			}
		})
	}
}
