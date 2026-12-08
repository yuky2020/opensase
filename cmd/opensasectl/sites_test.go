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

type fakeSiteCall struct {
	method string
	path   string
	body   json.RawMessage
}

type fakeSiteDoer struct {
	calls   []fakeSiteCall
	handler func(method, path string, in any) (any, error)
}

func (f *fakeSiteDoer) do(_ context.Context, method, path string, in, out any) error {
	var raw json.RawMessage
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		raw = b
	}
	f.calls = append(f.calls, fakeSiteCall{method: method, path: path, body: raw})
	if f.handler == nil {
		return nil
	}
	resp, err := f.handler(method, path, in)
	if err != nil {
		return err
	}
	if resp != nil && out != nil {
		b, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, out)
	}
	return nil
}

func TestSiteCmdListAndGet(t *testing.T) {
	seen := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	sample := api.Site{
		ID:         "site-1",
		Name:       "milan",
		Mode:       api.SiteModeRouted,
		Subnets:    []string{"10.40.0.0/24", "10.41.0.0/24"},
		Connectors: []string{"dev-1", "dev-2"},
		Active:     "dev-1",
		Epoch:      3,
		Status: []api.SiteConnectorStatus{
			{DeviceID: "dev-1", Name: "gw-primary", Online: true, Active: true, EdgeID: "edge-1", LastSeen: seen, Version: "1.1.0"},
			{DeviceID: "dev-2", Name: "gw-backup", Online: false, Active: false, EdgeID: "edge-1"},
		},
	}

	tests := []struct {
		name       string
		args       []string
		wantMethod string
		wantPath   string
		wantOut    []string
	}{
		{
			name:       "list table",
			args:       []string{"list", "-tenant", "acme"},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/acme/sites",
			wantOut:    []string{"site-1", "milan", "routed", "10.40.0.0/24,10.41.0.0/24", "gw-primary(online,active)"},
		},
		{
			name:       "list json",
			args:       []string{"list", "-tenant", "acme", "-json"},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/acme/sites",
			wantOut:    []string{`"id": "site-1"`, `"name": "milan"`, `"mode": "routed"`},
		},
		{
			name:       "get table",
			args:       []string{"get", "-tenant", "acme", "-id", "site-1"},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/acme/sites/site-1",
			wantOut:    []string{"Name:    milan", "Epoch:   3", "gw-primary", "online", "active", "gw-backup", "standby", "edge-1", "1.1.0"},
		},
		{
			name:       "get json",
			args:       []string{"get", "-tenant", "acme", "-id", "site-1", "-json"},
			wantMethod: http.MethodGet,
			wantPath:   "/v1/admin/tenants/acme/sites/site-1",
			wantOut:    []string{`"id": "site-1"`, `"active": "dev-1"`, `"epoch": 3`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeSiteDoer{
				handler: func(_, path string, _ any) (any, error) {
					if path == "/v1/admin/tenants/acme/sites" {
						return []api.Site{sample}, nil
					}
					return sample, nil
				},
			}
			var stdout, stderr bytes.Buffer
			if err := runSiteCmd(context.Background(), d, tt.args, &stdout, &stderr); err != nil {
				t.Fatalf("runSiteCmd: %v", err)
			}
			if len(d.calls) != 1 || d.calls[0].method != tt.wantMethod || d.calls[0].path != tt.wantPath {
				t.Fatalf("calls = %+v", d.calls)
			}
			got := stdout.String()
			for _, sub := range tt.wantOut {
				if !strings.Contains(got, sub) {
					t.Errorf("output missing %q:\n%s", sub, got)
				}
			}
		})
	}
}

func TestSiteCmdAddSetRm(t *testing.T) {
	t.Run("add", func(t *testing.T) {
		var sent api.Site
		d := &fakeSiteDoer{
			handler: func(_, _ string, in any) (any, error) {
				sent = in.(api.Site)
				sent.ID = "site-new"
				return sent, nil
			},
		}
		var stdout, stderr bytes.Buffer
		err := runSiteCmd(context.Background(), d, []string{
			"add", "-tenant", "acme", "-name", "rome", "-subnets", "10.50.0.0/24, 10.51.0.0/24", "-mode", "routed",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		if len(d.calls) != 1 || d.calls[0].method != http.MethodPost || d.calls[0].path != "/v1/admin/tenants/acme/sites" {
			t.Fatalf("calls = %+v", d.calls)
		}
		if sent.Name != "rome" || sent.Mode != api.SiteModeRouted || len(sent.Subnets) != 2 {
			t.Fatalf("sent = %+v", sent)
		}
		if !strings.Contains(stdout.String(), "site site-new (rome, routed) created") {
			t.Fatalf("stdout = %q", stdout.String())
		}
	})

	t.Run("set partial update", func(t *testing.T) {
		cur := api.Site{
			ID:         "site-1",
			Name:       "milan",
			Mode:       api.SiteModeNAT,
			Subnets:    []string{"10.40.0.0/24"},
			Connectors: []string{"dev-1"},
		}
		var put api.Site
		d := &fakeSiteDoer{
			handler: func(method, _ string, in any) (any, error) {
				if method == http.MethodGet {
					return cur, nil
				}
				put = in.(api.Site)
				put.ID = cur.ID
				return put, nil
			},
		}
		var stdout, stderr bytes.Buffer
		err := runSiteCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "site-1", "-mode", "routed", "-connectors", "dev-1,dev-2",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		if len(d.calls) != 2 || d.calls[0].method != http.MethodGet || d.calls[1].method != http.MethodPut {
			t.Fatalf("calls = %+v", d.calls)
		}
		if put.Name != "milan" || put.Mode != api.SiteModeRouted || len(put.Subnets) != 1 || len(put.Connectors) != 2 {
			t.Fatalf("put = %+v", put)
		}
	})

	t.Run("rm", func(t *testing.T) {
		d := &fakeSiteDoer{}
		var stdout, stderr bytes.Buffer
		err := runSiteCmd(context.Background(), d, []string{"rm", "-tenant", "acme", "-id", "site-1"}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("rm: %v", err)
		}
		if len(d.calls) != 1 || d.calls[0].method != http.MethodDelete || d.calls[0].path != "/v1/admin/tenants/acme/sites/site-1" {
			t.Fatalf("calls = %+v", d.calls)
		}
		if !strings.Contains(stderr.String(), "site site-1 removed") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})
}

func TestSiteCmdErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no subcommand", args: nil, wantErr: "site list|add|get|set|rm"},
		{name: "unknown subcommand", args: []string{"bogus"}, wantErr: "unknown site command"},
		{name: "add missing name", args: []string{"add", "-subnets", "10.40.0.0/24", "-mode", "nat"}, wantErr: "-name is required"},
		{name: "add missing subnets", args: []string{"add", "-name", "milan", "-mode", "nat"}, wantErr: "-subnets is required"},
		{name: "add invalid mode", args: []string{"add", "-name", "milan", "-subnets", "10.40.0.0/24", "-mode", "bridge"}, wantErr: "-mode must be nat or routed"},
		{name: "add too many connectors", args: []string{"add", "-name", "milan", "-subnets", "10.40.0.0/24", "-mode", "nat", "-connectors", "a,b,c"}, wantErr: "at most 2 connectors"},
		{name: "get missing id", args: []string{"get"}, wantErr: "-id is required"},
		{name: "set missing id", args: []string{"set", "-name", "x"}, wantErr: "-id is required"},
		{name: "set no fields", args: []string{"set", "-id", "s1"}, wantErr: "at least one of"},
		{name: "set invalid mode", args: []string{"set", "-id", "s1", "-mode", "bad"}, wantErr: "-mode must be nat or routed"},
		{name: "rm missing id", args: []string{"rm"}, wantErr: "-id is required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeSiteDoer{}
			var stdout, stderr bytes.Buffer
			err := runSiteCmd(context.Background(), d, tt.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if len(d.calls) != 0 {
				t.Fatalf("unexpected API calls: %+v", d.calls)
			}
		})
	}
}
