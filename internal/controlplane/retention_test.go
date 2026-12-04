package controlplane

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestTenantRetention(t *testing.T) {
	e := newEnv(t)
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

	decodeRetention := func(t *testing.T, b []byte) api.TenantRetention {
		t.Helper()
		var r api.TenantRetention
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatalf("unmarshal retention %q: %v", b, err)
		}
		return r
	}

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "fresh tenant returns defaults",
			run: func(t *testing.T) {
				got := decodeRetention(t, e.adminDo("GET", "/v1/admin/tenants/acme/retention", nil, 200))
				want := api.TenantRetention{FlowDays: 0, ExperienceDays: 0, DefaultFlowDays: 7, AuditDays: 365}
				if got != want {
					t.Fatalf("got %+v want %+v", got, want)
				}
			},
		},
		{
			name: "super admin PUT and GET",
			run: func(t *testing.T) {
				req := api.TenantRetention{FlowDays: 30, ExperienceDays: 90, DefaultFlowDays: 99, AuditDays: 1}
				want := api.TenantRetention{FlowDays: 30, ExperienceDays: 90, DefaultFlowDays: 7, AuditDays: 365}
				gotPut := decodeRetention(t, e.adminDo("PUT", "/v1/admin/tenants/acme/retention", req, 200))
				if gotPut != want {
					t.Fatalf("PUT reply %+v want %+v", gotPut, want)
				}
				gotGet := decodeRetention(t, e.adminDo("GET", "/v1/admin/tenants/acme/retention", nil, 200))
				if gotGet != want {
					t.Fatalf("GET after PUT %+v want %+v", gotGet, want)
				}
			},
		},
		{
			name: "out of range values return 400 and keep previous values",
			run: func(t *testing.T) {
				badCases := []struct {
					desc string
					req  api.TenantRetention
				}{
					{"negative flowDays", api.TenantRetention{FlowDays: -1, ExperienceDays: 10}},
					{"flowDays above max", api.TenantRetention{FlowDays: api.MaxRetentionDays + 1, ExperienceDays: 10}},
					{"negative experienceDays", api.TenantRetention{FlowDays: 10, ExperienceDays: -1}},
					{"experienceDays above max", api.TenantRetention{FlowDays: 10, ExperienceDays: api.MaxRetentionDays + 1}},
				}
				for _, bc := range badCases {
					code, b := as(testToken, http.MethodPut, "/v1/admin/tenants/acme/retention", bc.req)
					if code != http.StatusBadRequest {
						t.Errorf("%s: got %d want 400: %s", bc.desc, code, b)
					}
				}
				got := decodeRetention(t, e.adminDo("GET", "/v1/admin/tenants/acme/retention", nil, 200))
				want := api.TenantRetention{FlowDays: 30, ExperienceDays: 90, DefaultFlowDays: 7, AuditDays: 365}
				if got != want {
					t.Fatalf("values changed after rejected PUTs: got %+v want %+v", got, want)
				}
			},
		},
		{
			name: "PUT 0 restores defaults",
			run: func(t *testing.T) {
				want := api.TenantRetention{FlowDays: 0, ExperienceDays: 0, DefaultFlowDays: 7, AuditDays: 365}
				gotPut := decodeRetention(t, e.adminDo("PUT", "/v1/admin/tenants/acme/retention", api.TenantRetention{FlowDays: 0, ExperienceDays: 0}, 200))
				if gotPut != want {
					t.Fatalf("PUT 0 reply %+v want %+v", gotPut, want)
				}
				gotGet := decodeRetention(t, e.adminDo("GET", "/v1/admin/tenants/acme/retention", nil, 200))
				if gotGet != want {
					t.Fatalf("GET after PUT 0 %+v want %+v", gotGet, want)
				}
			},
		},
		{
			name: "unknown tenant returns 404",
			run: func(t *testing.T) {
				e.adminDo("GET", "/v1/admin/tenants/ghost/retention", nil, 404)
				e.adminDo("PUT", "/v1/admin/tenants/ghost/retention", api.TenantRetention{FlowDays: 14, ExperienceDays: 14}, 404)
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
					{"viewer PUT", viewerCred.Token, http.MethodPut, api.TenantRetention{FlowDays: 14, ExperienceDays: 14}, http.StatusForbidden},
					{"policy-editor GET", editorCred.Token, http.MethodGet, nil, http.StatusOK},
					{"policy-editor PUT", editorCred.Token, http.MethodPut, api.TenantRetention{FlowDays: 14, ExperienceDays: 14}, http.StatusForbidden},
					{"tenant admin GET", adminCred.Token, http.MethodGet, nil, http.StatusOK},
					{"tenant admin PUT", adminCred.Token, http.MethodPut, api.TenantRetention{FlowDays: 14, ExperienceDays: 60}, http.StatusOK},
					{"other tenant admin GET", betaAdminCred.Token, http.MethodGet, nil, http.StatusNotFound},
					{"other tenant admin PUT", betaAdminCred.Token, http.MethodPut, api.TenantRetention{FlowDays: 14, ExperienceDays: 60}, http.StatusNotFound},
				}
				for _, rc := range roleCases {
					code, b := as(rc.tok, rc.method, "/v1/admin/tenants/acme/retention", rc.body)
					if code != rc.want {
						t.Errorf("%s: got %d want %d: %s", rc.desc, code, rc.want, b)
					}
				}
				got := decodeRetention(t, e.adminDo("GET", "/v1/admin/tenants/acme/retention", nil, 200))
				want := api.TenantRetention{FlowDays: 14, ExperienceDays: 60, DefaultFlowDays: 7, AuditDays: 365}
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
					if entry.Method != http.MethodPut || entry.Path != "/v1/admin/tenants/acme/retention" || entry.TenantID != "acme" || entry.Status != http.StatusOK {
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
					t.Fatalf("missing super-admin PUT retention audit entry in %+v", entries)
				}
				if !foundTenantAdmin {
					t.Fatalf("missing tenant-admin (%s) PUT retention audit entry in %+v", wantActor, entries)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, tt.run)
	}
}
