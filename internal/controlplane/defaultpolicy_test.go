package controlplane

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// TestDefaultTenantPolicy pins the default policy of a new tenant (design: default policy).
func TestDefaultTenantPolicy(t *testing.T) {
	tp := defaultTenantPolicy()
	if tp.DefaultAction != policy.ActionBlock || tp.AllowUserRules || tp.Lockdown {
		t.Errorf("firewall %v allowUserRules=%v lockdown=%v", tp.DefaultAction, tp.AllowUserRules, tp.Lockdown)
	}
	if !tp.DNS.RedirectQueries || tp.Web.Inspect || !tp.Web.BlockECH {
		t.Errorf("dns redirect=%v inspect=%v blockECH=%v", tp.DNS.RedirectQueries, tp.Web.Inspect, tp.Web.BlockECH)
	}
	if !slices.Equal(tp.Categories, []string{"newly-registered", "unknown"}) {
		t.Errorf("categories %v", tp.Categories)
	}
	want := []struct {
		id     string
		protos []string
		ports  []policy.PortRange
	}{
		{"default-dns", []string{"udp", "tcp"}, []policy.PortRange{{From: 53}}},
		{"default-web-tcp", []string{"tcp"}, []policy.PortRange{{From: 80}, {From: 443}}},
		{"default-web-quic", []string{"udp"}, []policy.PortRange{{From: 443}}},
		{"default-email", []string{"tcp"}, []policy.PortRange{{From: 465}, {From: 587}, {From: 993}}},
		{"default-calls", []string{"udp"}, []policy.PortRange{{From: 3478, To: 3481}, {From: 19302}}},
		{"default-ntp", []string{"udp"}, []policy.PortRange{{From: 123}}},
	}
	if len(tp.Rules) != len(want) {
		t.Fatalf("%d rules, want %d", len(tp.Rules), len(want))
	}
	for i, w := range want {
		r := tp.Rules[i]
		if r.ID != w.id || r.Priority != 90+10*i || r.Action != policy.ActionAllow || r.Log ||
			!slices.Equal(r.Match.Protocols, w.protos) || !slices.Equal(r.Match.Ports, w.ports) {
			t.Errorf("rule %d = %+v, want %s %v %v", i, r, w.id, w.protos, w.ports)
		}
	}
	if err := validateTenantPolicy(tp); err != nil {
		t.Fatalf("default policy invalid: %v", err)
	}
	fw, dns := MergeLayers(tp, nil)
	c, err := policy.Compile(&policy.Snapshot{SchemaVersion: 1, Firewall: fw, DNS: dns})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		f    policy.Flow
		want policy.Action
	}{
		{policy.Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443}, policy.ActionAllow},
		{policy.Flow{Protocol: "udp", DstIP: "203.0.113.5", DstPort: 443}, policy.ActionAllow},
		{policy.Flow{Protocol: "udp", DstIP: "203.0.113.5", DstPort: 3480}, policy.ActionAllow},
		{policy.Flow{Protocol: "udp", DstIP: "100.64.0.1", DstPort: 53}, policy.ActionAllow},
		{policy.Flow{Protocol: "udp", DstIP: "8.8.8.8", DstPort: 53}, policy.ActionAllow}, // the Edge redirects it
		{policy.Flow{Protocol: "tcp", DstIP: "100.64.0.1", DstPort: 53}, policy.ActionAllow},
		{policy.Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 22}, policy.ActionBlock},
		{policy.Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 25}, policy.ActionBlock},
	} {
		if d := c.Evaluate(tc.f, false); d.Action != tc.want {
			t.Errorf("%+v: %v, want %v", tc.f, d.Action, tc.want)
		}
	}
}

// TestCreateTenantStoresDefault: a new tenant gets the default policy; an existing one keeps
// its own.
func TestCreateTenantStoresDefault(t *testing.T) {
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	var got api.TenantPolicy
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/policy", nil, 200), &got)
	if got.DefaultAction != policy.ActionBlock || len(got.Rules) != 6 || got.Rules[0].Source != policy.SourceTenant {
		t.Fatalf("stored policy %+v", got)
	}
	own := examplePolicy()
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", own, 204)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 409)
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/policy", nil, 200), &got)
	if got.DefaultAction != policy.ActionAllow || got.Rules[0].ID != "no-smtp" {
		t.Fatalf("existing policy overwritten: %+v", got)
	}
}
