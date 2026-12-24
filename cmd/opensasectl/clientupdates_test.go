package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestClientUpdateText(t *testing.T) {
	deadline := time.Date(2026, 12, 25, 15, 10, 0, 0, time.UTC)

	tests := []struct {
		name string
		dev  api.ClientUpdateDevice
		want string
	}{
		{
			name: "up to date with nil status",
			dev:  api.ClientUpdateDevice{UpToDate: true},
			want: "up to date",
		},
		{
			name: "up to date overrides canInstall false",
			dev: api.ClientUpdateDevice{
				UpToDate: true,
				Status:   &api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle, CanInstall: false},
			},
			want: "up to date",
		},
		{
			name: "nil status not up to date",
			dev:  api.ClientUpdateDevice{},
			want: "by hand",
		},
		{
			name: "nil status with open request",
			dev: api.ClientUpdateDevice{
				Request: &api.PendingClientUpdate{ID: "r-1", Version: "1.4.0"},
			},
			want: "by hand (requested 1.4.0)",
		},
		{
			name: "canInstall false not up to date",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle, CanInstall: false},
			},
			want: "by hand",
		},
		{
			name: "canInstall false with open request",
			dev: api.ClientUpdateDevice{
				Request: &api.PendingClientUpdate{ID: "r-1", Version: "1.4.0"},
				Status:  &api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle, CanInstall: false},
			},
			want: "by hand (requested 1.4.0)",
		},
		{
			name: "phase failed with error",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{
					Phase:      api.UpdatePhaseFailed,
					Error:      "package manager busy",
					CanInstall: true,
				},
			},
			want: `failed: "package manager busy"`,
		},
		{
			name: "phase failed escapes control sequences",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{
					Phase:      api.UpdatePhaseFailed,
					Error:      "boom\x1b[31m\n\t",
					CanInstall: true,
				},
			},
			want: `failed: "boom\x1b[31m\n\t"`,
		},
		{
			name: "phase failed with empty error",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{
					Phase:      api.UpdatePhaseFailed,
					CanInstall: true,
				},
			},
			want: "failed",
		},
		{
			name: "phase waiting with installBy",
			dev: api.ClientUpdateDevice{
				Request: &api.PendingClientUpdate{ID: "r-1", Version: "1.4.0"},
				Status: &api.ClientUpdateStatus{
					Phase:      api.UpdatePhaseWaiting,
					CanInstall: true,
					InstallBy:  deadline,
				},
			},
			want: "installs by 2026-12-25T15:10:00Z",
		},
		{
			name: "phase waiting without installBy falls back to request",
			dev: api.ClientUpdateDevice{
				Request: &api.PendingClientUpdate{ID: "r-1", Version: "1.4.0"},
				Status: &api.ClientUpdateStatus{
					Phase:      api.UpdatePhaseWaiting,
					CanInstall: true,
				},
			},
			want: "requested 1.4.0",
		},
		{
			name: "phase waiting without installBy or request",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{
					Phase:      api.UpdatePhaseWaiting,
					CanInstall: true,
				},
			},
			want: "-",
		},
		{
			name: "phase downloading",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{Phase: api.UpdatePhaseDownloading, CanInstall: true},
			},
			want: "downloading",
		},
		{
			name: "phase verifying",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{Phase: api.UpdatePhaseVerifying, CanInstall: true},
			},
			want: "verifying",
		},
		{
			name: "phase installing",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{Phase: api.UpdatePhaseInstalling, CanInstall: true},
			},
			want: "installing",
		},
		{
			name: "phase idle with open request",
			dev: api.ClientUpdateDevice{
				Request: &api.PendingClientUpdate{ID: "r-1", Version: "1.4.0"},
				Status:  &api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle, CanInstall: true},
			},
			want: "requested 1.4.0",
		},
		{
			name: "phase idle without request",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{Phase: api.UpdatePhaseIdle, CanInstall: true},
			},
			want: "-",
		},
		{
			name: "phase done not up to date without request",
			dev: api.ClientUpdateDevice{
				Status: &api.ClientUpdateStatus{Phase: api.UpdatePhaseDone, CanInstall: true},
			},
			want: "-",
		},
		{
			name: "phase done not up to date with open request",
			dev: api.ClientUpdateDevice{
				Request: &api.PendingClientUpdate{ID: "r-2", Version: "1.5.0"},
				Status:  &api.ClientUpdateStatus{Phase: api.UpdatePhaseDone, CanInstall: true},
			},
			want: "requested 1.5.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clientUpdateText(tt.dev); got != tt.want {
				t.Fatalf("clientUpdateText() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClientUpdatesCmdDevices(t *testing.T) {
	deadline := time.Date(2026, 12, 25, 15, 10, 0, 0, time.UTC)
	sample := []api.ClientUpdateDevice{
		{
			DeviceID:      "dev-1",
			ClientVersion: "1.4.1",
			UpToDate:      true,
			Status:        &api.ClientUpdateStatus{Phase: api.UpdatePhaseDone, CanInstall: true},
		},
		{
			DeviceID:      "dev-2",
			ClientVersion: "1.4.0",
			Status:        &api.ClientUpdateStatus{Phase: api.UpdatePhaseWaiting, CanInstall: true, InstallBy: deadline},
		},
		{
			DeviceID:      "dev-3",
			ClientVersion: "",
			Request:       &api.PendingClientUpdate{ID: "req-1", Version: "1.4.1"},
		},
		{
			DeviceID:      "dev-4",
			ClientVersion: "1.4.0",
			Status:        &api.ClientUpdateStatus{Phase: api.UpdatePhaseFailed, Error: "err\x1b[31m", CanInstall: true},
		},
	}

	t.Run("table", func(t *testing.T) {
		d := &fakeSiteDoer{
			handler: func(_, _ string, _ any) (any, error) {
				return sample, nil
			},
		}
		var stdout, stderr bytes.Buffer
		if err := runClientUpdatesCmd(context.Background(), d, []string{"devices", "-tenant", "acme"}, &stdout, &stderr); err != nil {
			t.Fatalf("devices: %v", err)
		}
		if len(d.calls) != 1 || d.calls[0].method != http.MethodGet || d.calls[0].path != "/v1/admin/tenants/acme/client-updates/devices" {
			t.Fatalf("calls = %+v", d.calls)
		}
		got := stdout.String()
		for _, want := range []string{
			"DEVICE", "VERSION", "UPDATE",
			"dev-1", "1.4.1", "up to date",
			"dev-2", "1.4.0", "installs by 2026-12-25T15:10:00Z",
			"dev-3", "by hand (requested 1.4.1)",
			"dev-4", `failed: "err\x1b[31m"`,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("table missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "\x1b") {
			t.Errorf("table contains raw escape sequence:\n%q", got)
		}
	})

	t.Run("json", func(t *testing.T) {
		d := &fakeSiteDoer{
			handler: func(_, _ string, _ any) (any, error) {
				return sample, nil
			},
		}
		var stdout, stderr bytes.Buffer
		if err := runClientUpdatesCmd(context.Background(), d, []string{"devices", "-tenant", "acme", "-json"}, &stdout, &stderr); err != nil {
			t.Fatalf("devices -json: %v", err)
		}
		var out []api.ClientUpdateDevice
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, stdout.String())
		}
		if len(out) != 4 || out[0].DeviceID != "dev-1" || out[3].DeviceID != "dev-4" {
			t.Fatalf("out = %+v", out)
		}
	})

	t.Run("json empty list", func(t *testing.T) {
		d := &fakeSiteDoer{}
		var stdout, stderr bytes.Buffer
		if err := runClientUpdatesCmd(context.Background(), d, []string{"devices", "-tenant", "acme", "-json"}, &stdout, &stderr); err != nil {
			t.Fatalf("devices -json empty: %v", err)
		}
		if strings.TrimSpace(stdout.String()) != "[]" {
			t.Fatalf("stdout = %q, want []", stdout.String())
		}
	})
}

func TestClientUpdatesCmdRequestAndCancel(t *testing.T) {
	t.Run("request with version", func(t *testing.T) {
		var sent api.ClientUpdateRequestCreate
		d := &fakeSiteDoer{
			handler: func(_, _ string, in any) (any, error) {
				sent = in.(api.ClientUpdateRequestCreate)
				return api.ClientUpdateRequestResult{
					Version:   "1.4.0",
					Requested: []string{"dev-1", "dev-2"},
					UpToDate:  []string{"dev-3"},
				}, nil
			},
		}
		var stdout, stderr bytes.Buffer
		err := runClientUpdatesCmd(context.Background(), d, []string{
			"request", "-tenant", "acme", "-device", "dev-1, dev-2,dev-3", "-version", "1.4.0",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if len(d.calls) != 1 || d.calls[0].method != http.MethodPost || d.calls[0].path != "/v1/admin/tenants/acme/client-updates/requests" {
			t.Fatalf("calls = %+v", d.calls)
		}
		if !slices.Equal(sent.DeviceIDs, []string{"dev-1", "dev-2", "dev-3"}) || sent.Version != "1.4.0" {
			t.Fatalf("sent = %+v", sent)
		}
		got := stdout.String()
		for _, want := range []string{
			"Version:    1.4.0",
			"Requested:  dev-1, dev-2",
			"Up to date: dev-3",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("stdout missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("request default version and none up to date", func(t *testing.T) {
		var sent api.ClientUpdateRequestCreate
		d := &fakeSiteDoer{
			handler: func(_, _ string, in any) (any, error) {
				sent = in.(api.ClientUpdateRequestCreate)
				return api.ClientUpdateRequestResult{
					Version:   "1.4.1",
					Requested: []string{"dev-1"},
				}, nil
			},
		}
		var stdout, stderr bytes.Buffer
		err := runClientUpdatesCmd(context.Background(), d, []string{
			"request", "-tenant", "acme", "-device", "dev-1",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if !slices.Equal(sent.DeviceIDs, []string{"dev-1"}) || sent.Version != "" {
			t.Fatalf("sent = %+v", sent)
		}
		got := stdout.String()
		for _, want := range []string{
			"Version:    1.4.1",
			"Requested:  dev-1",
			"Up to date: -",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("stdout missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("cancel escapes tenant and id", func(t *testing.T) {
		d := &fakeSiteDoer{}
		var stdout, stderr bytes.Buffer
		err := runClientUpdatesCmd(context.Background(), d, []string{
			"cancel", "-tenant", "acme/1", "-id", "req/2?x",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("cancel: %v", err)
		}
		wantPath := "/v1/admin/tenants/acme%2F1/client-updates/requests/req%2F2%3Fx"
		if len(d.calls) != 1 || d.calls[0].method != http.MethodDelete || d.calls[0].path != wantPath {
			t.Fatalf("calls = %+v, want DELETE %s", d.calls, wantPath)
		}
		if !strings.Contains(stderr.String(), "update request req/2?x cancelled") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})
}

func TestClientUpdatesCmdErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no subcommand", args: nil, wantErr: "client-updates get|set|devices|request|cancel"},
		{name: "unknown subcommand", args: []string{"bogus"}, wantErr: "unknown client-updates command"},
		{name: "request missing device", args: []string{"request", "-tenant", "acme"}, wantErr: "-device is required"},
		{name: "request empty csv device", args: []string{"request", "-tenant", "acme", "-device", " , "}, wantErr: "-device is required"},
		{name: "cancel missing id", args: []string{"cancel", "-tenant", "acme"}, wantErr: "-id is required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeSiteDoer{}
			var stdout, stderr bytes.Buffer
			err := runClientUpdatesCmd(context.Background(), d, tt.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if len(d.calls) != 0 {
				t.Fatalf("unexpected API calls: %+v", d.calls)
			}
		})
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"1.4.0":        "1.4.0",
		"1.4.0\x1b[2J": `"1.4.0\x1b[2J"`,
		"a\tb":         `"a\tb"`,
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %s, want %s", in, got, want)
		}
	}
}
