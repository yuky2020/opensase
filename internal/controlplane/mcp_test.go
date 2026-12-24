package controlplane

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// TestMCPPolicy: MCP rules reach the devices' snapshots, in log mode only (ADR-0065).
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
	if b := e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 400); !strings.Contains(string(b), "web.mcp[0].mode") {
		t.Errorf("enforce: %s", b)
	}
}
