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
			wantOut:    []string{"Name:    milan", "Mappings: -", "Epoch:   3", "gw-primary", "online", "active", "gw-backup", "standby", "edge-1", "1.1.0"},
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

	t.Run("list and get with mappings", func(t *testing.T) {
		mapped := api.Site{
			ID:       "site-2",
			Name:     "branch-a",
			Mode:     api.SiteModeRouted,
			Subnets:  []string{"192.168.1.0/24", "10.50.0.0/24"},
			Mappings: []api.SiteMapping{{Subnet: "192.168.1.0/24", MappedTo: "10.201.1.0/24"}},
		}
		d := &fakeSiteDoer{
			handler: func(_, path string, _ any) (any, error) {
				if path == "/v1/admin/tenants/acme/sites" {
					return []api.Site{mapped}, nil
				}
				return mapped, nil
			},
		}
		var stdout, stderr bytes.Buffer
		if err := runSiteCmd(context.Background(), d, []string{"list", "-tenant", "acme"}, &stdout, &stderr); err != nil {
			t.Fatalf("list: %v", err)
		}
		if !strings.Contains(stdout.String(), "192.168.1.0/24->10.201.1.0/24,10.50.0.0/24") {
			t.Fatalf("list output missing mapped subnet:\n%s", stdout.String())
		}
		stdout.Reset()
		if err := runSiteCmd(context.Background(), d, []string{"get", "-tenant", "acme", "-id", "site-2"}, &stdout, &stderr); err != nil {
			t.Fatalf("get: %v", err)
		}
		if !strings.Contains(stdout.String(), "Mappings: 192.168.1.0/24->10.201.1.0/24") {
			t.Fatalf("get output missing Mappings line:\n%s", stdout.String())
		}
	})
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

	t.Run("add with map", func(t *testing.T) {
		var sent api.Site
		d := &fakeSiteDoer{
			handler: func(_, _ string, in any) (any, error) {
				sent = in.(api.Site)
				sent.ID = "site-mapped"
				return sent, nil
			},
		}
		var stdout, stderr bytes.Buffer
		err := runSiteCmd(context.Background(), d, []string{
			"add", "-tenant", "acme", "-name", "branch", "-subnets", "192.168.1.0/24,192.168.2.0/24",
			"-mode", "routed", "-map", "192.168.1.0/24=10.201.1.0/24, 192.168.2.0/24=10.201.2.0/24",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("add with map: %v", err)
		}
		want := []api.SiteMapping{
			{Subnet: "192.168.1.0/24", MappedTo: "10.201.1.0/24"},
			{Subnet: "192.168.2.0/24", MappedTo: "10.201.2.0/24"},
		}
		if !slices.Equal(sent.Mappings, want) {
			t.Fatalf("sent mappings = %+v, want %+v", sent.Mappings, want)
		}
	})

	t.Run("set partial update", func(t *testing.T) {
		cur := api.Site{
			ID:         "site-1",
			Name:       "milan",
			Mode:       api.SiteModeRouted,
			Subnets:    []string{"10.40.0.0/24"},
			Connectors: []string{"dev-1"},
			Mappings:   []api.SiteMapping{{Subnet: "10.40.0.0/24", MappedTo: "10.201.1.0/24"}},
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
		if !slices.Equal(put.Mappings, cur.Mappings) {
			t.Fatalf("set without -map altered mappings: %+v", put.Mappings)
		}

		// Replace mappings with -map.
		err = runSiteCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "site-1", "-map", "10.40.0.0/24=10.201.2.0/24",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set -map: %v", err)
		}
		if want := []api.SiteMapping{{Subnet: "10.40.0.0/24", MappedTo: "10.201.2.0/24"}}; !slices.Equal(put.Mappings, want) {
			t.Fatalf("put mappings = %+v, want %+v", put.Mappings, want)
		}

		// Clear mappings with -map "".
		err = runSiteCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "site-1", "-map", "",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set -map clear: %v", err)
		}
		if len(put.Mappings) != 0 {
			t.Fatalf("put mappings not cleared: %+v", put.Mappings)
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
		{name: "add bad map", args: []string{"add", "-name", "milan", "-subnets", "10.40.0.0/24", "-mode", "routed", "-map", "10.40.0.0/24"}, wantErr: "invalid -map entry"},
		{name: "get missing id", args: []string{"get"}, wantErr: "-id is required"},
		{name: "set missing id", args: []string{"set", "-name", "x"}, wantErr: "-id is required"},
		{name: "set no fields", args: []string{"set", "-id", "s1"}, wantErr: "at least one of"},
		{name: "set invalid mode", args: []string{"set", "-id", "s1", "-mode", "bad"}, wantErr: "-mode must be nat or routed"},
		{name: "set bad map", args: []string{"set", "-id", "s1", "-map", "10.40.0.0/24="}, wantErr: "invalid -map entry"},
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

func TestSiteCmdEgress(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		cur        api.Site
		wantMethod string
		wantPath   string
		wantName   string
		wantEgress bool
	}{
		{
			name:       "add with egress",
			args:       []string{"add", "-tenant", "acme", "-name", "milan", "-subnets", "10.40.0.0/24", "-mode", "routed", "-egress"},
			wantMethod: http.MethodPost,
			wantPath:   "/v1/admin/tenants/acme/sites",
			wantName:   "milan",
			wantEgress: true,
		},
		{
			name:       "set egress false",
			args:       []string{"set", "-tenant", "acme", "-id", "X", "-egress=false"},
			cur:        api.Site{ID: "X", Name: "milan", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Egress: true},
			wantMethod: http.MethodPut,
			wantPath:   "/v1/admin/tenants/acme/sites/X",
			wantName:   "milan",
			wantEgress: false,
		},
		{
			name:       "set name keeps egress true",
			args:       []string{"set", "-tenant", "acme", "-id", "X", "-name", "N"},
			cur:        api.Site{ID: "X", Name: "milan", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Egress: true},
			wantMethod: http.MethodPut,
			wantPath:   "/v1/admin/tenants/acme/sites/X",
			wantName:   "N",
			wantEgress: true,
		},
		{
			name:       "set name keeps egress false",
			args:       []string{"set", "-tenant", "acme", "-id", "X", "-name", "N"},
			cur:        api.Site{ID: "X", Name: "milan", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Egress: false},
			wantMethod: http.MethodPut,
			wantPath:   "/v1/admin/tenants/acme/sites/X",
			wantName:   "N",
			wantEgress: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sent api.Site
			d := &fakeSiteDoer{
				handler: func(method, _ string, in any) (any, error) {
					if method == http.MethodGet {
						return tt.cur, nil
					}
					sent = in.(api.Site)
					sent.ID = tt.cur.ID
					if sent.ID == "" {
						sent.ID = "site-new"
					}
					return sent, nil
				},
			}
			var stdout, stderr bytes.Buffer
			if err := runSiteCmd(context.Background(), d, tt.args, &stdout, &stderr); err != nil {
				t.Fatalf("runSiteCmd: %v", err)
			}
			wantCalls := 1
			if tt.wantMethod == http.MethodPut {
				wantCalls = 2
			}
			if len(d.calls) != wantCalls {
				t.Fatalf("calls = %+v, want %d", d.calls, wantCalls)
			}
			last := d.calls[len(d.calls)-1]
			if last.method != tt.wantMethod || last.path != tt.wantPath {
				t.Fatalf("last call = %s %s, want %s %s", last.method, last.path, tt.wantMethod, tt.wantPath)
			}
			if sent.Name != tt.wantName || sent.Egress != tt.wantEgress {
				t.Fatalf("sent = %+v, want name=%q egress=%v", sent, tt.wantName, tt.wantEgress)
			}
		})
	}
}
