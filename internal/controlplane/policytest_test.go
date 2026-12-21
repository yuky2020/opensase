package controlplane

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestPolicyTest(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	er, _ := e.enroll(key)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "other", Name: "Other"}, 201)
	before := len(e.flows())

	cases := []struct {
		name   string
		flow   policy.Flow
		action policy.Action
		ruleID string
	}{
		{"tenant block", policy.Flow{Protocol: "tcp", DstIP: "1.2.3.4", DstPort: 25}, policy.ActionBlock, "no-smtp"},
		{"default allow", policy.Flow{Protocol: "udp", DstIP: "8.8.8.8", DstPort: 53}, policy.ActionAllow, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var res api.PolicyTestResult
			body := e.adminDo("POST", "/v1/admin/tenants/acme/policy-test", api.PolicyTestRequest{DeviceID: er.DeviceID, Flow: c.flow}, 200)
			if err := json.Unmarshal(body, &res); err != nil {
				t.Fatal(err)
			}
			if res.Decision.Action != c.action || res.Decision.RuleID != c.ruleID || res.SnapshotVersion == 0 {
				t.Fatalf("got %+v", res)
			}
		})
	}

	// A device of another tenant, or an unknown one, is not found.
	e.adminDo("POST", "/v1/admin/tenants/other/policy-test", api.PolicyTestRequest{DeviceID: er.DeviceID}, 404)
	e.adminDo("POST", "/v1/admin/tenants/acme/policy-test", api.PolicyTestRequest{DeviceID: "nope"}, 404)

	if got := len(e.flows()); got != before {
		t.Fatalf("policy test recorded flows: %d -> %d", before, got)
	}
}

func TestRoleAllowsPolicyTest(t *testing.T) {
	for _, role := range []string{api.TenantRoleAdmin, api.TenantRolePolicyEditor, api.TenantRoleViewer} {
		if !roleAllows(role, "POST", "/v1/admin/tenants/acme/policy-test", "acme") {
			t.Errorf("%s cannot run a policy test", role)
		}
	}
	if roleAllows(api.TenantRoleViewer, "POST", "/v1/admin/tenants/acme/users", "acme") {
		t.Error("viewer may create users")
	}
}

// TestPolicyTestExit checks the exit a policy test reports for each kind of forwarding target.
func TestPolicyTestExit(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) { brokerEdgesCfg(c); c.Now = clk.Now })
	key := e.setupTenant(4)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	er, _ := e.enroll(key)
	dc := e.createConnector("acme", "dc", "dc")
	e.enrollConnector(dc.ProvisioningKey)
	var milan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name: "milan", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Egress: true,
	}, 201), &milan); err != nil {
		t.Fatal(err)
	}
	_, gw, gwc := e.enrollSite(key, milan.ID)
	if resp, b := e.do(gwc, "POST", "/v1/posture", api.Posture{OS: "linux", ClientVersion: "1.1.0"}, nil); resp.StatusCode != 204 {
		t.Fatalf("posture: %d %s", resp.StatusCode, b)
	}

	siteRule := policy.ForwardingRule{ID: "site", Priority: 3, Match: policy.Match{CIDRs: []string{"198.51.100.0/24", "10.0.0.0/8"}},
		Via: policy.ForwardingTarget{Kind: policy.ForwardingSite, Site: milan.ID}, Fallback: policy.ForwardingFallbackEdge}
	edgeRule := policy.ForwardingRule{ID: "edge", Priority: 1, Match: policy.Match{Domains: []string{"status.b.example"}},
		Via: policy.ForwardingTarget{Kind: policy.ForwardingEdge}}
	srcRule := policy.ForwardingRule{ID: "src", Priority: 4, Match: policy.Match{SrcCIDRs: []string{"100.64.0.0/10"}, CIDRs: []string{"192.0.2.0/24"}},
		Via: policy.ForwardingTarget{Kind: policy.ForwardingEdge}}
	conn := fwdRule("conn", "dc", "*.b.example")
	conn.Priority = 2
	p := examplePolicy()
	p.Forwarding = []policy.ForwardingRule{siteRule, edgeRule, srcRule, conn}
	p.PrivateApps = []api.TenantPrivateApp{{PrivateApp: policy.PrivateApp{ID: "wiki", Name: "Wiki", ConnectorGroup: "dc", Domains: []string{"wiki.b.example"}, Ports: []policy.PortRange{{From: 443}}}}}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, 204)

	edge := e.edgeClientID("edge-1")
	report := func(devices, connectors []string) {
		t.Helper()
		if resp, b := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{DeviceIDs: devices, ConnectorIDs: connectors}, nil); resp.StatusCode != 204 {
			t.Fatalf("sessions: %d %s", resp.StatusCode, b)
		}
	}
	plain := &api.PolicyTestExit{Via: policy.ForwardingTarget{Kind: policy.ForwardingEdge}, Available: true}
	viaConn := func(up bool) *api.PolicyTestExit {
		return &api.PolicyTestExit{RuleID: "conn", Via: conn.Via, Fallback: policy.ForwardingFallbackBlock, Available: up}
	}
	viaSite := func(up bool) *api.PolicyTestExit {
		return &api.PolicyTestExit{RuleID: "site", Via: siteRule.Via, Fallback: policy.ForwardingFallbackEdge, Available: up}
	}
	check := func(name string, f policy.Flow, want *api.PolicyTestExit) {
		t.Helper()
		var res api.PolicyTestResult
		if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/policy-test", api.PolicyTestRequest{DeviceID: er.DeviceID, Flow: f, Edge: true}, 200), &res); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(res.Exit, want) {
			t.Errorf("%s: exit %+v, want %+v (decision %+v)", name, res.Exit, want, res.Decision)
		}
	}
	byName := policy.Flow{Protocol: "tcp", Domain: "www.b.example", DstPort: 443}
	byAddr := policy.Flow{Protocol: "tcp", DstIP: "198.51.100.7", DstPort: 443}

	check("connector offline", byName, viaConn(false))
	check("site offline", byAddr, viaSite(false))
	report([]string{gw}, []string{dc.Connector.ID})
	check("connector", byName, viaConn(true))
	check("site", byAddr, viaSite(true))
	check("ping to a site", policy.Flow{Protocol: "icmp", DstIP: "198.51.100.7"}, viaSite(false))
	check("ping to a connector", policy.Flow{Protocol: "icmp", Domain: "www.b.example"}, viaConn(false))
	check("private address", policy.Flow{Protocol: "tcp", DstIP: "10.1.2.3", DstPort: 443}, plain)
	check("no rule", policy.Flow{Protocol: "tcp", DstIP: "8.8.8.8", DstPort: 443}, plain)
	check("exception", policy.Flow{Protocol: "tcp", Domain: "status.b.example", DstPort: 443},
		&api.PolicyTestExit{RuleID: "edge", Via: edgeRule.Via, Available: true})
	check("source address of the device", policy.Flow{Protocol: "tcp", DstIP: "192.0.2.9", DstPort: 443},
		&api.PolicyTestExit{RuleID: "src", Via: srcRule.Via, Available: true})
	check("blocked", policy.Flow{Protocol: "tcp", Domain: "www.b.example", DstPort: 25}, nil)
	check("private app", policy.Flow{Protocol: "tcp", Domain: "wiki.b.example", DstPort: 443}, nil)

	clk.Advance(edgeSessionTTL + time.Second)
	check("connector report expired", byName, viaConn(false))
	check("site report expired", byAddr, viaSite(false))
}
