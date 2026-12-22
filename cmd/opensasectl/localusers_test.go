package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

type httpTestDoer struct {
	baseURL string
	client  *http.Client
}

func newHTTPTestDoer(t *testing.T, h http.Handler) *httpTestDoer {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &httpTestDoer{baseURL: srv.URL, client: srv.Client()}
}

func (d *httpTestDoer) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.baseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &apiError{status: resp.StatusCode, msg: strings.TrimSpace(string(raw))}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func TestLocalUserCmdAdd(t *testing.T) {
	expires := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	t.Run("devices false by default", func(t *testing.T) {
		var gotMethod, gotPath string
		var gotReq api.LocalUserRequest
		var gotRaw map[string]any

		d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod, gotPath = r.Method, r.URL.Path
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.Unmarshal(b, &gotReq)
			_ = json.Unmarshal(b, &gotRaw)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.LocalUserSetup{
				User: api.LocalUser{
					ID:         "u-1",
					Email:      gotReq.Email,
					Name:       gotReq.Name,
					PortalRole: gotReq.PortalRole,
					State:      api.LocalUserSetupPending,
				},
				SetupURL:  "https://cp.example/admin/#/setup#tok-add",
				ExpiresAt: expires,
			})
		}))

		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{
			"add", "-tenant", "acme", "-email", "alice@example.com", "-name", "Alice",
			"-role", "admin", "-cidrs", "10.0.0.0/8, 192.0.2.0/24", "-countries", "IT,FR",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		if gotMethod != http.MethodPost || gotPath != "/v1/admin/tenants/acme/local-users" {
			t.Fatalf("request = %s %s", gotMethod, gotPath)
		}
		if gotReq.Email != "alice@example.com" || gotReq.Name != "Alice" || gotReq.PortalRole != api.TenantRoleAdmin || gotReq.Devices {
			t.Fatalf("req = %+v", gotReq)
		}
		if dev, ok := gotRaw["devices"].(bool); !ok || dev {
			t.Fatalf("raw devices = %#v, want false", gotRaw["devices"])
		}
		if !slices.Equal(gotReq.AllowedCIDRs, []string{"10.0.0.0/8", "192.0.2.0/24"}) {
			t.Fatalf("cidrs = %+v", gotReq.AllowedCIDRs)
		}
		if !slices.Equal(gotReq.AllowedCountries, []string{"IT", "FR"}) {
			t.Fatalf("countries = %+v", gotReq.AllowedCountries)
		}
		lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("stdout lines = %q, want 3 lines", stdout.String())
		}
		if !strings.Contains(lines[0], "u-1") {
			t.Fatalf("line 0 = %q, want user id u-1", lines[0])
		}
		if lines[1] != "https://cp.example/admin/#/setup#tok-add" {
			t.Fatalf("line 1 = %q, want setup link on its own line", lines[1])
		}
		wantNote := "Send this link to the user; it works once and expires at " + expires.Format(time.RFC3339)
		if lines[2] != wantNote {
			t.Fatalf("line 2 = %q, want %q", lines[2], wantNote)
		}
	})

	t.Run("devices true when flag set", func(t *testing.T) {
		var gotReq api.LocalUserRequest

		d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&gotReq)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.LocalUserSetup{
				User:      api.LocalUser{ID: "u-2", Email: gotReq.Email, Devices: gotReq.Devices},
				SetupURL:  "https://cp.example/admin/#/setup#tok-dev",
				ExpiresAt: expires,
			})
		}))

		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{
			"add", "-tenant", "acme", "-email", "bob@example.com", "-devices",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("add -devices: %v", err)
		}
		if gotReq.Email != "bob@example.com" || gotReq.PortalRole != "" || !gotReq.Devices {
			t.Fatalf("req = %+v", gotReq)
		}
	})
}

func TestLocalUserCmdList(t *testing.T) {
	sample := []api.LocalUser{
		{
			ID:               "u-1",
			Email:            "alice@example.com",
			PortalRole:       api.TenantRoleAdmin,
			Devices:          true,
			State:            api.LocalUserActive,
			AllowedCIDRs:     []string{"10.0.0.0/8", "192.0.2.0/24"},
			AllowedCountries: []string{"IT", "FR"},
		},
		{
			ID:      "u-2",
			Email:   "bob@example.com",
			Devices: false,
			State:   api.LocalUserSetupPending,
		},
	}

	var gotMethod, gotPath string
	d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		_ = json.NewEncoder(w).Encode(sample)
	}))

	t.Run("table", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if err := runLocalUserCmd(context.Background(), d, []string{"list", "-tenant", "acme"}, &stdout, &stderr); err != nil {
			t.Fatalf("list: %v", err)
		}
		if gotMethod != http.MethodGet || gotPath != "/v1/admin/tenants/acme/local-users" {
			t.Fatalf("request = %s %s", gotMethod, gotPath)
		}
		got := stdout.String()
		for _, want := range []string{
			"ID", "EMAIL", "ROLE", "DEVICES", "STATE", "NETWORKS", "COUNTRIES",
			"u-1", "alice@example.com", "admin", "true", "active", "10.0.0.0/8,192.0.2.0/24", "IT,FR",
			"u-2", "bob@example.com", "false", "setup-pending",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("table missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("json", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if err := runLocalUserCmd(context.Background(), d, []string{"list", "-tenant", "acme", "-json"}, &stdout, &stderr); err != nil {
			t.Fatalf("list -json: %v", err)
		}
		var out []api.LocalUser
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal json: %v\n%s", err, stdout.String())
		}
		if len(out) != 2 || out[0].ID != "u-1" || out[1].ID != "u-2" {
			t.Fatalf("out = %+v", out)
		}
	})
}

func TestLocalUserCmdSet(t *testing.T) {
	cur := api.LocalUser{
		ID:               "u-1",
		Email:            "alice@example.com",
		Name:             "Alice",
		PortalRole:       api.TenantRoleAdmin,
		Devices:          true,
		AllowedCIDRs:     []string{"10.0.0.0/8"},
		AllowedCountries: []string{"IT", "FR"},
		Disabled:         false,
		State:            api.LocalUserActive,
	}

	newServer := func(t *testing.T) (*httpTestDoer, *[]string, *api.LocalUserRequest, *map[string]any) {
		t.Helper()
		var calls []string
		var put api.LocalUserRequest
		var raw map[string]any
		d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, r.Method+" "+r.URL.Path)
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(cur)
				return
			}
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.Unmarshal(b, &put)
			_ = json.Unmarshal(b, &raw)
			_ = json.NewEncoder(w).Encode(api.LocalUser{
				ID:               cur.ID,
				Email:            cur.Email,
				Name:             cur.Name,
				PortalRole:       put.PortalRole,
				Devices:          put.Devices,
				AllowedCIDRs:     put.AllowedCIDRs,
				AllowedCountries: put.AllowedCountries,
				Disabled:         put.Disabled,
				State:            cur.State,
			})
		}))
		return d, &calls, &put, &raw
	}

	t.Run("keeps unspecified values", func(t *testing.T) {
		d, calls, put, _ := newServer(t)
		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "u-1", "-disabled=true",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		wantCalls := []string{
			"GET /v1/admin/tenants/acme/local-users/u-1",
			"PUT /v1/admin/tenants/acme/local-users/u-1",
		}
		if !slices.Equal(*calls, wantCalls) {
			t.Fatalf("calls = %+v, want %+v", *calls, wantCalls)
		}
		if put.PortalRole != api.TenantRoleAdmin || !put.Devices || !put.Disabled {
			t.Fatalf("put = %+v", *put)
		}
		if !slices.Equal(put.AllowedCIDRs, cur.AllowedCIDRs) {
			t.Fatalf("cidrs changed: %+v", put.AllowedCIDRs)
		}
		if !slices.Equal(put.AllowedCountries, cur.AllowedCountries) {
			t.Fatalf("countries changed: %+v", put.AllowedCountries)
		}
	})

	t.Run("role none sends empty string", func(t *testing.T) {
		d, _, put, raw := newServer(t)
		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "u-1", "-role", "none",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set -role none: %v", err)
		}
		roleVal, ok := (*raw)["portalRole"]
		if !ok || roleVal != "" {
			t.Fatalf("raw portalRole = %#v (present=%v), want empty string", roleVal, ok)
		}
		if put.PortalRole != "" || !put.Devices || put.Disabled {
			t.Fatalf("put = %+v", *put)
		}
		if !slices.Equal(put.AllowedCIDRs, cur.AllowedCIDRs) || !slices.Equal(put.AllowedCountries, cur.AllowedCountries) {
			t.Fatalf("lists altered: cidrs=%+v countries=%+v", put.AllowedCIDRs, put.AllowedCountries)
		}
	})

	t.Run("clear cidrs and countries", func(t *testing.T) {
		d, _, put, _ := newServer(t)
		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "u-1", "-cidrs", "", "-countries", "",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set clear lists: %v", err)
		}
		if len(put.AllowedCIDRs) != 0 || len(put.AllowedCountries) != 0 {
			t.Fatalf("lists not cleared: cidrs=%+v countries=%+v", put.AllowedCIDRs, put.AllowedCountries)
		}
		if put.PortalRole != api.TenantRoleAdmin || !put.Devices {
			t.Fatalf("unspecified fields altered: %+v", *put)
		}
	})

	t.Run("devices false", func(t *testing.T) {
		d, _, put, _ := newServer(t)
		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{
			"set", "-tenant", "acme", "-id", "u-1", "-devices=false",
		}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("set -devices=false: %v", err)
		}
		if put.Devices || put.PortalRole != api.TenantRoleAdmin {
			t.Fatalf("put = %+v", *put)
		}
	})
}

func TestLocalUserCmdResetAndRm(t *testing.T) {
	t.Run("reset", func(t *testing.T) {
		expires := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
		var gotMethod, gotPath string

		d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod, gotPath = r.Method, r.URL.Path
			_ = json.NewEncoder(w).Encode(api.LocalUserSetup{
				User:      api.LocalUser{ID: "u-1", Email: "alice@example.com"},
				SetupURL:  "https://cp.example/admin/#/setup#tok-reset",
				ExpiresAt: expires,
			})
		}))

		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{"reset", "-tenant", "acme", "-id", "u-1"}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("reset: %v", err)
		}
		if gotMethod != http.MethodPost || gotPath != "/v1/admin/tenants/acme/local-users/u-1/reset" {
			t.Fatalf("request = %s %s", gotMethod, gotPath)
		}
		lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("stdout lines = %q, want 3 lines", stdout.String())
		}
		if !strings.Contains(lines[0], "u-1") {
			t.Fatalf("line 0 = %q, want user id u-1", lines[0])
		}
		if lines[1] != "https://cp.example/admin/#/setup#tok-reset" {
			t.Fatalf("line 1 = %q, want setup link on its own line", lines[1])
		}
		wantNote := "Send this link to the user; it works once and expires at " + expires.Format(time.RFC3339)
		if lines[2] != wantNote {
			t.Fatalf("line 2 = %q, want %q", lines[2], wantNote)
		}
	})

	t.Run("rm", func(t *testing.T) {
		var gotMethod, gotPath string

		d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod, gotPath = r.Method, r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		}))

		var stdout, stderr bytes.Buffer
		err := runLocalUserCmd(context.Background(), d, []string{"rm", "-tenant", "acme", "-id", "u-1"}, &stdout, &stderr)
		if err != nil {
			t.Fatalf("rm: %v", err)
		}
		if gotMethod != http.MethodDelete || gotPath != "/v1/admin/tenants/acme/local-users/u-1" {
			t.Fatalf("request = %s %s", gotMethod, gotPath)
		}
		if !strings.Contains(stderr.String(), "local user u-1 removed") {
			t.Fatalf("stderr = %q", stderr.String())
		}
	})
}

func TestLocalUserCmdErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no subcommand", args: nil, wantErr: "local-user add|list|set|reset|rm"},
		{name: "unknown subcommand", args: []string{"bogus"}, wantErr: "unknown local-user command"},
		{name: "add missing email", args: []string{"add", "-role", "admin"}, wantErr: "-email is required"},
		{name: "add invalid role", args: []string{"add", "-email", "a@example.com", "-role", "super"}, wantErr: "invalid -role"},
		{name: "set missing id", args: []string{"set", "-role", "viewer"}, wantErr: "-id is required"},
		{name: "set no fields", args: []string{"set", "-id", "u-1"}, wantErr: "at least one of"},
		{name: "set invalid role", args: []string{"set", "-id", "u-1", "-role", "super"}, wantErr: "invalid -role"},
		{name: "reset missing id", args: []string{"reset"}, wantErr: "-id is required"},
		{name: "rm missing id", args: []string{"rm"}, wantErr: "-id is required"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			d := newHTTPTestDoer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusInternalServerError)
			}))
			var stdout, stderr bytes.Buffer
			err := runLocalUserCmd(context.Background(), d, tt.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if calls != 0 {
				t.Fatalf("unexpected API calls: %d", calls)
			}
		})
	}
}
