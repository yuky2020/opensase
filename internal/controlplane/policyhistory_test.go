package controlplane

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

const policyURL = "/v1/admin/tenants/acme/policy"

func (e *env) policyVersions(query string) api.PolicyVersions {
	e.t.Helper()
	var out api.PolicyVersions
	if err := json.Unmarshal(e.adminDo("GET", policyURL+"/versions"+query, nil, 200), &out); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) currentPolicy() api.TenantPolicy {
	e.t.Helper()
	var p api.TenantPolicy
	if err := json.Unmarshal(e.adminDo("GET", policyURL, nil, 200), &p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestPolicyHistory(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	first := examplePolicy()
	second := examplePolicy()
	second.Rules = second.Rules[:1]
	second.Lockdown = true
	e.adminDo("PUT", policyURL+"?note="+url.QueryEscape("  Prima versione è qui "), first, 204)
	e.adminDo("PUT", policyURL, second, 204)
	e.adminDo("PUT", policyURL, second, 204) // no change, no version

	h := e.policyVersions("")
	if len(h.Versions) != 3 || h.Next != 0 { // the default policy of a new tenant is version 1
		t.Fatalf("history %+v", h)
	}
	if v := h.Versions[1]; v.Version != 2 || v.Note != "Prima versione è qui" || v.Actor != "super" || v.Origin != api.PolicyOriginSave || v.Current || len(v.SHA256) != 64 {
		t.Fatalf("version 2: %+v", v)
	}
	if !h.Versions[0].Current {
		t.Fatalf("version 3 is not current: %+v", h.Versions[0])
	}
	p1 := e.policyVersions("?limit=2")
	if p2 := e.policyVersions("?limit=2&before=2"); len(p1.Versions) != 2 || p1.Next != 2 || len(p2.Versions) != 1 || p2.Next != 0 {
		t.Fatalf("pages %+v %+v", p1, p2)
	}

	var d api.PolicyDiff
	_ = json.Unmarshal(e.adminDo("GET", policyURL+"/diff?from=3&to=2", nil, 200), &d)
	if d.From != 3 || d.To != 2 || len(d.Changes) != 2 || d.Changes[0].Section != "lockdown" || d.Changes[1].ID != "ask-test-net" || d.Changes[1].Kind != api.PolicyDiffAdded {
		t.Fatalf("diff %+v", d)
	}

	var restored api.PolicyVersion
	_ = json.Unmarshal(e.adminDo("POST", policyURL+"/versions/2/restore", api.PolicyRestore{Note: "back"}, 200), &restored)
	if restored.Version != 4 || restored.RestoredFrom != 2 || restored.Origin != api.PolicyOriginRestore || restored.Note != "back" || !restored.Current || restored.SHA256 != h.Versions[1].SHA256 {
		t.Fatalf("restored %+v", restored)
	}
	if p := e.currentPolicy(); p.Lockdown || len(p.Rules) != 2 {
		t.Fatalf("policy after the restore %+v", p)
	}

	// The audit log pins number and fingerprint.
	var audit []api.AuditEntry
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/audit", nil, 200), &audit)
	if want := policyURL + "/versions/2/restore?sha256=" + restored.SHA256 + "&version=4"; audit[0].Path != want {
		t.Fatalf("audit %q, want %q", audit[0].Path, want)
	}
	if !strings.HasPrefix(audit[1].Path, policyURL+"?sha256=") || !strings.HasSuffix(audit[1].Path, "&version=3") {
		t.Fatalf("audit %q", audit[1].Path)
	}

	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/versions?before=x", nil, 400},
		{"GET", "/versions?limit=0", nil, 400},
		{"GET", "/versions?limit=201", nil, 400},
		{"GET", "/diff?from=1", nil, 400},
		{"GET", "/diff?from=1&to=99", nil, 404},
		{"GET", "/diff?from=1&to=99999999999999999999", nil, 400},
		{"POST", "/versions/99/restore", api.PolicyRestore{}, 404},
		{"POST", "/versions/-1/restore", api.PolicyRestore{}, 400},
		{"POST", "/versions/2/restore", api.PolicyRestore{Note: "a\nb"}, 400},
		{"PUT", "?note=" + strings.Repeat("a", 501), first, 400},
	} {
		e.adminDo(c.method, policyURL+c.path, c.body, c.want)
	}
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	e.adminDo("GET", "/v1/admin/tenants/beta/policy/diff?from=1&to=2", nil, 404) // not acme's version 2
}

func TestPolicyRestoreIsASave(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "ana@x.example"}, 201)
	var site api.Site
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{Name: "branch", Mode: "routed", Subnets: []string{"10.9.0.0/24"}}, 201), &site)
	withSite := examplePolicy()
	withSite.Mesh.Rules = []api.MeshRule{{ID: "m", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{site.ID}}}}
	e.adminDo("PUT", policyURL, withSite, 204) // 2
	named := examplePolicy()
	named.Rules[0].Users = []string{"ana@x.example"}
	e.adminDo("PUT", policyURL, named, 204)           // 3
	e.adminDo("PUT", policyURL, examplePolicy(), 204) // 4

	// If-Match protects a save made after the comparison was shown.
	auth := map[string]string{"Authorization": "Bearer " + testToken, "If-Match": `"stale"`}
	if resp, _ := e.do(e.admin, "POST", policyURL+"/versions/2/restore", api.PolicyRestore{}, auth); resp.StatusCode != http.StatusPreconditionFailed || resp.Header.Get("ETag") == "" {
		t.Fatalf("stale restore: %d", resp.StatusCode)
	}
	// What was valid then is checked against the tenant as it is now.
	e.adminDo("DELETE", "/v1/admin/tenants/acme/sites/"+site.ID, nil, 204)
	if b := e.adminDo("POST", policyURL+"/versions/2/restore", api.PolicyRestore{}, 400); !strings.Contains(string(b), "mesh.rules[0]") {
		t.Fatalf("answer %s", b)
	}
	// The content that named an erased user is gone.
	var erased api.UserErased
	_ = json.Unmarshal(e.adminDo("DELETE", "/v1/admin/tenants/acme/users/u1", nil, 200), &erased)
	if erased.PolicyVersions != 1 {
		t.Fatalf("erased %+v", erased)
	}
	e.adminDo("POST", policyURL+"/versions/3/restore", api.PolicyRestore{}, http.StatusGone)
	e.adminDo("GET", policyURL+"/diff?from=3&to=4", nil, http.StatusGone)
	if h := e.policyVersions(""); len(h.Versions) != 4 || !h.Versions[1].Erased {
		t.Fatalf("history %+v", h)
	}
}

// The policy in force can still be compared after its copy in the history was erased.
func TestPolicyDiffCurrentErased(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "ana@x.example"}, 201)
	p := examplePolicy()
	p.Rules[0].Users = []string{"u1"}
	p.Rules[0].Action = policy.ActionBlock
	e.adminDo("PUT", policyURL, p, 204)
	e.adminDo("DELETE", "/v1/admin/tenants/acme/users/u1", nil, 200)
	e.adminDo("GET", policyURL+"/diff?from=2&to=1", nil, 200)
	e.adminDo("POST", policyURL+"/versions/1/restore", api.PolicyRestore{}, 200)
	e.adminDo("GET", policyURL+"/diff?from=2&to=1", nil, http.StatusGone)
}
