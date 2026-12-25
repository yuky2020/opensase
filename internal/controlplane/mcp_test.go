package controlplane

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// TestMCPPolicy: MCP rules reach the devices' snapshots, in both modes (ADR-0069).
func TestMCPPolicy(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	tp := api.TenantPolicy{DefaultAction: policy.ActionAllow, Web: policy.WebPolicy{Inspect: true, MCP: []policy.MCPServer{{ID: "code", Domains: []string{"mcp.example.com"}}}}}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)
	_, cert := e.enroll(key)
	_, body := e.do(e.client(&cert), "GET", "/v1/snapshot", nil, nil)
	var env policy.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	snap, err := policy.Verify(&env, e.keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Web.MCP) != 1 || snap.Web.MCP[0].ID != "code" {
		t.Errorf("snapshot has %+v", snap.Web.MCP)
	}
	tp.Web.MCP[0].Mode = policy.MCPEnforce
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)
	tp.Web.MCP[0].Mode = "strict"
	if b := e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 400); !strings.Contains(string(b), "web.mcp[0].mode") {
		t.Errorf("unknown mode: %s", b)
	}
}

// TestEdgeFeatures: the tenant sees which Edge would ignore its MCP rules.
func TestEdgeFeatures(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	ec := e.edgeCert()
	edge := e.client(&ec)
	get := func() api.EdgeFeatures {
		t.Helper()
		var f api.TenantEdgeFeatures
		if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/edge-features", nil, 200), &f); err != nil {
			t.Fatal(err)
		}
		if len(f.Edges) != 1 || f.Edges[0].EdgeID != "edge-1" {
			t.Fatalf("edges %+v", f.Edges)
		}
		return f.Edges[0]
	}
	if f := get(); f.Reporting || len(f.Features) != 0 {
		t.Errorf("before the first report: %+v", f)
	}
	for _, tc := range []struct{ sent, want []string }{
		{[]string{"mcp", "<script>", "mcp"}, []string{"mcp"}},
		{nil, []string{}}, // replaced by an older version
	} {
		if resp, b := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{Features: tc.sent}, nil); resp.StatusCode != 204 {
			t.Fatalf("report: %d %s", resp.StatusCode, b)
		}
		if f := get(); !f.Reporting || !slices.Equal(f.Features, tc.want) {
			t.Errorf("sent %q: %+v", tc.sent, f)
		}
	}
	e.adminDo("GET", "/v1/admin/tenants/ghost/edge-features", nil, 404)
}
