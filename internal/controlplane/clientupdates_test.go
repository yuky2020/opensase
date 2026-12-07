package controlplane

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestValidateAutoUpdate(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "off", in: "off", want: true},
		{name: "morning window", in: "02:00-04:00", want: true},
		{name: "overnight window", in: "22:30-06:15", want: true},
		{name: "full bounds", in: "00:00-23:59", want: true},
		{name: "empty", in: "", want: false},
		{name: "on", in: "on", want: false},
		{name: "same start and end", in: "02:00-02:00", want: false},
		{name: "start hour 24", in: "24:00-02:00", want: false},
		{name: "end hour 24", in: "02:00-24:00", want: false},
		{name: "start minute 60", in: "02:60-03:00", want: false},
		{name: "end minute 60", in: "02:00-03:60", want: false},
		{name: "single digit hour", in: "2:00-04:00", want: false},
		{name: "missing end", in: "02:00", want: false},
		{name: "wrong separator", in: "02:00/04:00", want: false},
		{name: "signed digit", in: "+1:00-02:00", want: false},
		{name: "extra chars", in: "02:00-04:00 ", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateAutoUpdate(tc.in); got != tc.want {
				t.Fatalf("validateAutoUpdate(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestTenantClientUpdates(t *testing.T) {
	e := newEnvCfg(t, func(c *Config) {
		c.Version = "1.1.0"
	})
	e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)

	mint := func(tenant, role string) api.AdminTokenCreated {
		t.Helper()
		var c api.AdminTokenCreated
		raw := e.adminDo("POST", "/v1/admin/tenants/"+tenant+"/admin-tokens", api.AdminTokenRequest{Name: tenant + "-" + role, Role: role}, 201)
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal token: %v", err)
		}
		return c
	}

	viewerCred := mint("acme", api.TenantRoleViewer)
	editorCred := mint("acme", api.TenantRolePolicyEditor)
	adminCred := mint("acme", api.TenantRoleAdmin)
	betaAdminCred := mint("beta", api.TenantRoleAdmin)

	as := func(tok, method, path string, body any) (int, []byte) {
		resp, b := e.do(e.admin, method, path, body, map[string]string{"Authorization": "Bearer " + tok})
		return resp.StatusCode, b
	}

	decodeUpdates := func(t *testing.T, b []byte) api.TenantClientUpdates {
		t.Helper()
		var u api.TenantClientUpdates
		if err := json.Unmarshal(b, &u); err != nil {
			t.Fatalf("unmarshal client updates %q: %v", b, err)
		}
		return u
	}

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "fresh tenant returns Control Plane default",
			run: func(t *testing.T) {
				got := decodeUpdates(t, e.adminDo("GET", "/v1/admin/tenants/acme/client-updates", nil, 200))
				want := api.TenantClientUpdates{
					RecommendedVersion: "",
					AutoUpdate:         "off",
					EffectiveVersion:   "1.1.0",
					ReleaseURL:         "https://github.com/yuky2020/opensase/releases/download/v1.1.0/",
				}
				if got != want {
					t.Fatalf("got %+v want %+v", got, want)
				}
			},
		},
		{
			name: "super admin PUT strips leading v and ignores computed fields",
			run: func(t *testing.T) {
				req := api.TenantClientUpdates{
					RecommendedVersion: "v1.2.0-rc.1",
					AutoUpdate:         "02:00-04:00",
					EffectiveVersion:   "9.9.9",
					ReleaseURL:         "https://evil.example/",
				}
				want := api.TenantClientUpdates{
					RecommendedVersion: "1.2.0-rc.1",
					AutoUpdate:         "02:00-04:00",
					EffectiveVersion:   "1.2.0-rc.1",
					ReleaseURL:         "https://github.com/yuky2020/opensase/releases/download/v1.2.0-rc.1/",
				}
				gotPut := decodeUpdates(t, e.adminDo("PUT", "/v1/admin/tenants/acme/client-updates", req, 200))
				if gotPut != want {
					t.Fatalf("PUT reply %+v want %+v", gotPut, want)
				}
				gotGet := decodeUpdates(t, e.adminDo("GET", "/v1/admin/tenants/acme/client-updates", nil, 200))
				if gotGet != want {
					t.Fatalf("GET after PUT %+v want %+v", gotGet, want)
				}
			},
		},
		{
			name: "invalid values return 400 and keep previous values",
			run: func(t *testing.T) {
				badCases := []struct {
					desc string
					req  api.TenantClientUpdates
				}{
					{"non-semver version", api.TenantClientUpdates{RecommendedVersion: "dev", AutoUpdate: "off"}},
					{"short version", api.TenantClientUpdates{RecommendedVersion: "1.2", AutoUpdate: "off"}},
					{"double v version", api.TenantClientUpdates{RecommendedVersion: "vv1.2.0", AutoUpdate: "off"}},
					{"build metadata version", api.TenantClientUpdates{RecommendedVersion: "1.2.0+dirty", AutoUpdate: "off"}},
					{"leading zero version", api.TenantClientUpdates{RecommendedVersion: "01.2.0", AutoUpdate: "off"}},
					{"empty autoUpdate", api.TenantClientUpdates{RecommendedVersion: "1.2.0", AutoUpdate: ""}},
					{"equal start and end", api.TenantClientUpdates{RecommendedVersion: "1.2.0", AutoUpdate: "03:00-03:00"}},
					{"out of range hour", api.TenantClientUpdates{RecommendedVersion: "1.2.0", AutoUpdate: "24:00-03:00"}},
					{"out of range minute", api.TenantClientUpdates{RecommendedVersion: "1.2.0", AutoUpdate: "02:60-03:00"}},
				}
				for _, bc := range badCases {
					code, b := as(testToken, http.MethodPut, "/v1/admin/tenants/acme/client-updates", bc.req)
					if code != http.StatusBadRequest {
						t.Errorf("%s: got %d want 400: %s", bc.desc, code, b)
					}
				}
				got := decodeUpdates(t, e.adminDo("GET", "/v1/admin/tenants/acme/client-updates", nil, 200))
				want := api.TenantClientUpdates{
					RecommendedVersion: "1.2.0-rc.1",
					AutoUpdate:         "02:00-04:00",
					EffectiveVersion:   "1.2.0-rc.1",
					ReleaseURL:         "https://github.com/yuky2020/opensase/releases/download/v1.2.0-rc.1/",
				}
				if got != want {
					t.Fatalf("values changed after rejected PUTs: got %+v want %+v", got, want)
				}
			},
		},
		{
			name: "PUT empty version restores Control Plane default",
			run: func(t *testing.T) {
				req := api.TenantClientUpdates{RecommendedVersion: "", AutoUpdate: "off"}
				want := api.TenantClientUpdates{
					RecommendedVersion: "",
					AutoUpdate:         "off",
					EffectiveVersion:   "1.1.0",
					ReleaseURL:         "https://github.com/yuky2020/opensase/releases/download/v1.1.0/",
				}
				gotPut := decodeUpdates(t, e.adminDo("PUT", "/v1/admin/tenants/acme/client-updates", req, 200))
				if gotPut != want {
					t.Fatalf("PUT reply %+v want %+v", gotPut, want)
				}
			},
		},
		{
			name: "unknown tenant returns 404",
			run: func(t *testing.T) {
				e.adminDo("GET", "/v1/admin/tenants/ghost/client-updates", nil, 404)
				e.adminDo("PUT", "/v1/admin/tenants/ghost/client-updates", api.TenantClientUpdates{RecommendedVersion: "1.2.0", AutoUpdate: "off"}, 404)
			},
		},
		{
			name: "tenant roles and tenant scoping",
			run: func(t *testing.T) {
				roleCases := []struct {
					desc   string
					tok    string
					method string
					body   any
					want   int
				}{
					{"viewer GET", viewerCred.Token, http.MethodGet, nil, http.StatusOK},
					{"viewer PUT", viewerCred.Token, http.MethodPut, api.TenantClientUpdates{RecommendedVersion: "1.3.0", AutoUpdate: "off"}, http.StatusForbidden},
					{"policy-editor GET", editorCred.Token, http.MethodGet, nil, http.StatusOK},
					{"policy-editor PUT", editorCred.Token, http.MethodPut, api.TenantClientUpdates{RecommendedVersion: "1.3.0", AutoUpdate: "off"}, http.StatusForbidden},
					{"tenant admin GET", adminCred.Token, http.MethodGet, nil, http.StatusOK},
					{"tenant admin PUT", adminCred.Token, http.MethodPut, api.TenantClientUpdates{RecommendedVersion: "1.3.0", AutoUpdate: "22:00-06:00"}, http.StatusOK},
					{"other tenant admin GET", betaAdminCred.Token, http.MethodGet, nil, http.StatusNotFound},
					{"other tenant admin PUT", betaAdminCred.Token, http.MethodPut, api.TenantClientUpdates{RecommendedVersion: "1.3.0", AutoUpdate: "off"}, http.StatusNotFound},
				}
				for _, rc := range roleCases {
					code, b := as(rc.tok, rc.method, "/v1/admin/tenants/acme/client-updates", rc.body)
					if code != rc.want {
						t.Errorf("%s: got %d want %d: %s", rc.desc, code, rc.want, b)
					}
				}
				got := decodeUpdates(t, e.adminDo("GET", "/v1/admin/tenants/acme/client-updates", nil, 200))
				want := api.TenantClientUpdates{
					RecommendedVersion: "1.3.0",
					AutoUpdate:         "22:00-06:00",
					EffectiveVersion:   "1.3.0",
					ReleaseURL:         "https://github.com/yuky2020/opensase/releases/download/v1.3.0/",
				}
				if got != want {
					t.Fatalf("after tenant admin PUT: got %+v want %+v", got, want)
				}
			},
		},
		{
			name: "PUT is recorded in admin audit log",
			run: func(t *testing.T) {
				var entries []api.AuditEntry
				raw := e.adminDo("GET", "/v1/admin/tenants/acme/audit?limit=50", nil, 200)
				if err := json.Unmarshal(raw, &entries); err != nil {
					t.Fatalf("unmarshal audit: %v", err)
				}
				wantActor := "token:" + adminCred.ID
				foundSuper := false
				foundTenantAdmin := false
				for _, entry := range entries {
					if entry.Method != http.MethodPut || entry.Path != "/v1/admin/tenants/acme/client-updates" || entry.TenantID != "acme" || entry.Status != http.StatusOK {
						continue
					}
					if entry.Actor == "super" {
						foundSuper = true
					}
					if entry.Actor == wantActor {
						foundTenantAdmin = true
					}
				}
				if !foundSuper {
					t.Fatalf("missing super-admin PUT client-updates audit entry in %+v", entries)
				}
				if !foundTenantAdmin {
					t.Fatalf("missing tenant-admin (%s) PUT client-updates audit entry in %+v", wantActor, entries)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, tt.run)
	}
}

func TestDeviceEdgesUpdate(t *testing.T) {
	t.Run("release version included and mirror URL applied", func(t *testing.T) {
		e := newEnvCfg(t, func(c *Config) {
			c.Version = "1.1.0"
			c.ClientReleaseURL = "https://mirror.internal/opensase/{version}"
		})
		key := e.setupTenant(1)
		_, cert := e.enroll(key)
		dev := e.client(&cert)

		resp, body := e.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/edges: %d %s", resp.StatusCode, body)
		}
		var de api.DeviceEdges
		if err := json.Unmarshal(body, &de); err != nil {
			t.Fatal(err)
		}
		want := api.ClientUpdate{
			Version:    "1.1.0",
			ReleaseURL: "https://mirror.internal/opensase/1.1.0/",
			AutoUpdate: "off",
		}
		if de.Update == nil || *de.Update != want {
			t.Fatalf("Update = %+v, want %+v", de.Update, want)
		}

		e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/client-updates", api.TenantClientUpdates{
			RecommendedVersion: "v1.2.0",
			AutoUpdate:         "02:00-04:00",
		}, http.StatusOK)

		resp, body = e.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/edges after PUT: %d %s", resp.StatusCode, body)
		}
		de = api.DeviceEdges{}
		if err := json.Unmarshal(body, &de); err != nil {
			t.Fatal(err)
		}
		want = api.ClientUpdate{
			Version:    "1.2.0",
			ReleaseURL: "https://mirror.internal/opensase/1.2.0/",
			AutoUpdate: "02:00-04:00",
		}
		if de.Update == nil || *de.Update != want {
			t.Fatalf("Update after PUT = %+v, want %+v", de.Update, want)
		}
	})

	t.Run("dev version omits update unless tenant overrides", func(t *testing.T) {
		e := newEnvCfg(t, func(c *Config) {
			c.Version = "dev"
		})
		key := e.setupTenant(1)
		_, cert := e.enroll(key)
		dev := e.client(&cert)

		// Admin GET reports empty EffectiveVersion and ReleaseURL.
		var cu api.TenantClientUpdates
		if err := json.Unmarshal(e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/client-updates", nil, http.StatusOK), &cu); err != nil {
			t.Fatal(err)
		}
		if cu.EffectiveVersion != "" || cu.ReleaseURL != "" || cu.AutoUpdate != "off" {
			t.Fatalf("dev GET = %+v, want empty effectiveVersion and releaseUrl", cu)
		}

		resp, body := e.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/edges: %d %s", resp.StatusCode, body)
		}
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}
		if _, ok := raw["update"]; ok {
			t.Fatalf("expected update key absent on dev build, got %s", body)
		}

		// Tenant override makes /v1/edges include the update even on a dev Control Plane.
		e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/client-updates", api.TenantClientUpdates{
			RecommendedVersion: "1.4.0",
			AutoUpdate:         "off",
		}, http.StatusOK)

		resp, body = e.do(dev, http.MethodGet, "/v1/edges", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/edges after override: %d %s", resp.StatusCode, body)
		}
		var de api.DeviceEdges
		if err := json.Unmarshal(body, &de); err != nil {
			t.Fatal(err)
		}
		want := api.ClientUpdate{
			Version:    "1.4.0",
			ReleaseURL: "https://github.com/yuky2020/opensase/releases/download/v1.4.0/",
			AutoUpdate: "off",
		}
		if de.Update == nil || *de.Update != want {
			t.Fatalf("Update = %+v, want %+v", de.Update, want)
		}
	})
}
