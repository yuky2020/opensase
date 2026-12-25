package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestDeviceReturnCmd(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		resp       api.DeviceReturnSettings
		wantMethod string
		wantPath   string
		wantDays   *int
		wantOut    string
		wantErr    string
	}{
		{
			name:       "get default window",
			args:       []string{"get", "-tenant", "acme"},
			resp:       api.DeviceReturnSettings{WindowDays: 30},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/acme/device-return",
			wantOut:    "window 30 days\n",
		},
		{
			name:       "get zero window",
			args:       []string{"get", "-tenant", "acme"},
			resp:       api.DeviceReturnSettings{WindowDays: 0},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/acme/device-return",
			wantOut:    "window 0 days (every return needs a sign-in or a readmission)\n",
		},
		{
			name:       "get escapes tenant",
			args:       []string{"get", "-tenant", "a/b"},
			resp:       api.DeviceReturnSettings{WindowDays: 7},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/a%2Fb/device-return",
			wantOut:    "window 7 days\n",
		},
		{
			name:       "set zero explicitly",
			args:       []string{"set", "-tenant", "acme", "-days", "0"},
			resp:       api.DeviceReturnSettings{WindowDays: 0},
			wantMethod: http.MethodPut,
			wantPath:   "/v1/admin/tenants/acme/device-return",
			wantDays:   intPtr(0),
			wantOut:    "window 0 days (every return needs a sign-in or a readmission)\n",
		},
		{
			name:       "set max window",
			args:       []string{"set", "-tenant", "acme", "-days", "90"},
			resp:       api.DeviceReturnSettings{WindowDays: 90},
			wantMethod: http.MethodPut,
			wantPath:   "/v1/admin/tenants/acme/device-return",
			wantDays:   intPtr(90),
			wantOut:    "window 90 days\n",
		},
		{
			name:    "missing subcommand",
			args:    nil,
			wantErr: "device-return get|set",
		},
		{
			name:    "unknown subcommand",
			args:    []string{"nope"},
			wantErr: "unknown device-return command",
		},
		{
			name:    "set without days",
			args:    []string{"set", "-tenant", "acme"},
			wantErr: "-days is required",
		},
		{
			name:    "set negative days",
			args:    []string{"set", "-tenant", "acme", "-days", "-1"},
			wantErr: "between 0 and 90",
		},
		{
			name:    "set above max days",
			args:    []string{"set", "-tenant", "acme", "-days", "91"},
			wantErr: "between 0 and 90",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeSiteDoer{handler: func(_, _ string, _ any) (any, error) {
				return tt.resp, nil
			}}
			var out, errOut bytes.Buffer
			err := runDeviceReturnCmd(context.Background(), f, tt.args, &out, &errOut)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if len(f.calls) != 0 {
					t.Fatalf("unexpected calls %+v", f.calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(f.calls) != 1 || f.calls[0].method != tt.wantMethod || f.calls[0].path != tt.wantPath {
				t.Fatalf("calls = %+v, want %s %s", f.calls, tt.wantMethod, tt.wantPath)
			}
			if tt.wantDays != nil {
				var body api.DeviceReturnSettings
				if err := json.Unmarshal(f.calls[0].body, &body); err != nil {
					t.Fatal(err)
				}
				if body.WindowDays != *tt.wantDays {
					t.Fatalf("body = %+v, want windowDays=%d", body, *tt.wantDays)
				}
			}
			if out.String() != tt.wantOut {
				t.Fatalf("output = %q, want %q", out.String(), tt.wantOut)
			}
		})
	}
}

func TestReadmitCmd(t *testing.T) {
	until := time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC)
	wantLine := "readmitted until " + until.Local().Format(time.DateTime) + "; it can return once\n"

	tests := []struct {
		name     string
		args     []string
		wantPath string
		wantErr  string
	}{
		{
			name:     "device",
			args:     []string{"-tenant", "acme", "-device", "dev-1"},
			wantPath: "/v1/admin/tenants/acme/devices/dev-1/readmit",
		},
		{
			name:     "connector",
			args:     []string{"-tenant", "acme", "-connector", "conn-1"},
			wantPath: "/v1/admin/tenants/acme/connectors/conn-1/readmit",
		},
		{
			name:     "isolation node ignores tenant",
			args:     []string{"-tenant", "acme", "-isolation-node", "node-1"},
			wantPath: "/v1/admin/isolation-nodes/node-1/readmit",
		},
		{
			name:     "escapes tenant and device",
			args:     []string{"-tenant", "a/b", "-device", "d/1?x"},
			wantPath: "/v1/admin/tenants/a%2Fb/devices/d%2F1%3Fx/readmit",
		},
		{
			name:     "escapes tenant and connector",
			args:     []string{"-tenant", "a/b", "-connector", "c/1"},
			wantPath: "/v1/admin/tenants/a%2Fb/connectors/c%2F1/readmit",
		},
		{
			name:     "escapes isolation node",
			args:     []string{"-isolation-node", "n/1"},
			wantPath: "/v1/admin/isolation-nodes/n%2F1/readmit",
		},
		{
			name:    "none given",
			args:    []string{"-tenant", "acme"},
			wantErr: "exactly one of -device, -connector or -isolation-node is required",
		},
		{
			name:    "device and connector",
			args:    []string{"-tenant", "acme", "-device", "d1", "-connector", "c1"},
			wantErr: "exactly one of -device, -connector or -isolation-node is required",
		},
		{
			name:    "device and isolation node",
			args:    []string{"-device", "d1", "-isolation-node", "n1"},
			wantErr: "exactly one of -device, -connector or -isolation-node is required",
		},
		{
			name:    "all three",
			args:    []string{"-device", "d1", "-connector", "c1", "-isolation-node", "n1"},
			wantErr: "exactly one of -device, -connector or -isolation-node is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeSiteDoer{handler: func(_, _ string, _ any) (any, error) {
				return api.Readmission{Until: until}, nil
			}}
			var out, errOut bytes.Buffer
			err := runReadmitCmd(context.Background(), f, tt.args, &out, &errOut)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if len(f.calls) != 0 {
					t.Fatalf("unexpected calls %+v", f.calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(f.calls) != 1 || f.calls[0].method != http.MethodPost || f.calls[0].path != tt.wantPath {
				t.Fatalf("calls = %+v, want POST %s", f.calls, tt.wantPath)
			}
			if out.String() != wantLine {
				t.Fatalf("output = %q, want %q", out.String(), wantLine)
			}
		})
	}
}

func TestReturnState(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		info api.ReturnInfo
		want string
	}{
		{name: "none", info: api.ReturnInfo{}, want: "-"},
		{name: "waiting", info: api.ReturnInfo{ReturnAskedAt: now}, want: "waiting"},
		{name: "readmitted only", info: api.ReturnInfo{ReadmittedUntil: now.Add(time.Hour)}, want: "readmitted"},
		{name: "readmitted beats waiting", info: api.ReturnInfo{ReturnAskedAt: now, ReadmittedUntil: now.Add(time.Hour)}, want: "readmitted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := returnState(tt.info); got != tt.want {
				t.Fatalf("returnState() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIsolationNodesListReturnColumn(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	f := &fakeSiteDoer{handler: func(_, _ string, _ any) (any, error) {
		return []api.AdminIsolationNode{
			{ID: "n-1", Name: "ok", Edges: []string{"edge-1"}, Enrolled: true},
			{ID: "n-2", Name: "wait", Edges: []string{"edge-1"}, Enrolled: true, ReturnInfo: api.ReturnInfo{ReturnAskedAt: now}},
			{ID: "n-3", Name: "admit", Edges: []string{"edge-1"}, Enrolled: true, ReturnInfo: api.ReturnInfo{ReturnAskedAt: now, ReadmittedUntil: now.Add(time.Hour)}},
		}, nil
	}}
	var out, errOut bytes.Buffer
	if err := runIsolationNodesCmd(context.Background(), f, []string{"list"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines = %d:\n%s", len(lines), out.String())
	}
	if !strings.HasSuffix(lines[0], "RETURN") {
		t.Errorf("header = %q", lines[0])
	}
	if !strings.HasSuffix(lines[1], "-") {
		t.Errorf("row 1 = %q", lines[1])
	}
	if !strings.HasSuffix(lines[2], "waiting") {
		t.Errorf("row 2 = %q", lines[2])
	}
	if !strings.HasSuffix(lines[3], "readmitted") {
		t.Errorf("row 3 = %q", lines[3])
	}
}

func intPtr(v int) *int { return &v }
