package controlplane

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

func fwdRule(id, group string, domains ...string) policy.ForwardingRule {
	return policy.ForwardingRule{ID: id, Match: policy.Match{Domains: domains},
		Via: policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: group}}
}

func TestScopeForwarding(t *testing.T) {
	all, users, email, groups := fwdRule("all", "dc", "a.example"), fwdRule("user", "dc", "a.example"), fwdRule("email", "dc", "a.example"), fwdRule("group", "dc", "a.example")
	good, bad := fwdRule("good", "dc", "a.example"), fwdRule("bad", "dc", "a.example")
	users.Users, email.Users, groups.Groups = []string{"u1"}, []string{"U1@Acme"}, []string{"sales"}
	good.Posture, bad.Posture = policy.PostureCompliant, policy.PostureNoncompliant
	rules := []policy.ForwardingRule{all, users, email, groups, good, bad}
	u1, u2 := store.User{ID: "u1", Email: "u1@acme"}, store.User{ID: "u2", Email: "u2@acme"}
	tests := []struct {
		name      string
		user      store.User
		groups    []string
		compliant bool
		want      string
	}{
		{"named user", u1, nil, true, "all user email good"},
		{"group member", u2, []string{"sales"}, true, "all group good"},
		{"noncompliant", u2, []string{"hr"}, false, "all bad"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ids []string
			for _, r := range scopeForwarding(rules, tc.user, tc.groups, tc.compliant) {
				ids = append(ids, r.ID)
				if r.Users != nil || r.Groups != nil || r.Posture != policy.PostureAny {
					t.Errorf("rule %s keeps its scope: %+v", r.ID, r)
				}
			}
			if got := strings.Join(ids, " "); got != tc.want {
				t.Errorf("rules = %q, want %q", got, tc.want)
			}
		})
	}
	if rules[1].Users == nil || rules[4].Posture != policy.PostureCompliant {
		t.Error("scopeForwarding changed its input")
	}
}

func TestConnectorForward(t *testing.T) {
	any1 := fwdRule("any", "dc", "*.a.example")
	tcp := fwdRule("tcp", "dc", "b.example")
	tcp.Match.Protocols, tcp.Match.Ports = []string{"TCP"}, []policy.PortRange{{From: 443}}
	udp := fwdRule("udp", "dc", "c.example")
	udp.Match.Protocols = []string{"udp"}
	edge := policy.ForwardingRule{ID: "edge", Match: policy.Match{Domains: []string{"d.example"}}, Via: policy.ForwardingTarget{Kind: policy.ForwardingEdge}}
	all := []policy.PortRange{{From: 1, To: 65535}}
	got := connectorForward(api.TenantPolicy{Forwarding: []policy.ForwardingRule{any1, tcp, udp, edge, fwdRule("other", "lab", "e.example")}}, "dc")
	want := []api.ConnectorForward{
		{Domains: []string{"*.a.example"}, Ports: all, UDPPorts: all},
		{Domains: []string{"b.example"}, Ports: []policy.PortRange{{From: 443}}},
		{Domains: []string{"c.example"}, UDPPorts: all},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("connectorForward = %+v, want %+v", got, want)
	}
}

func TestForwardingPolicy(t *testing.T) {
	e := newEnvCfg(t, brokerEdgesCfg)
	key := e.setupTenant(1)
	er, _ := e.enroll(key)
	dc := e.createConnector("acme", "dc", "dc")
	gone := e.createConnector("acme", "gone", "gone")
	e.adminDo("POST", "/v1/admin/tenants/acme/connectors/"+gone.Connector.ID+"/revoke", nil, 204)
	_, cert := e.enrollConnector(dc.ProvisioningKey)
	conn := e.client(&cert)

	put := func(want int, rules ...policy.ForwardingRule) string {
		t.Helper()
		p := examplePolicy()
		p.Forwarding = rules
		return string(e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, want))
	}
	site := fwdRule("r", "", "a.example")
	site.Via = policy.ForwardingTarget{Kind: policy.ForwardingSite, Site: "milan"}
	cidr := fwdRule("r", "dc", "a.example")
	cidr.Match.CIDRs = []string{"192.0.2.0/24"}
	posture := fwdRule("r", "dc", "a.example")
	posture.Posture = "maybe"
	for name, tc := range map[string]struct {
		rule  policy.ForwardingRule
		field string
	}{
		"unknown group": {fwdRule("r", "nope", "a.example"), "forwarding[0].via.connectorGroup"},
		"revoked group": {fwdRule("r", "gone", "a.example"), "forwarding[0].via.connectorGroup"},
		"site":          {site, "forwarding[0].via.site"},
		"address":       {cidr, "forwarding[0].match.cidrs"},
		"posture":       {posture, "forwarding[0].posture"},
	} {
		if body := put(400, tc.rule); !strings.Contains(body, tc.field) {
			t.Errorf("%s: error %s, want field %s", name, body, tc.field)
		}
	}

	mine, other := fwdRule("mine", "dc", "*.saas.example"), fwdRule("other", "dc", "b.example")
	mine.Users, other.Users = []string{"u1"}, []string{"someone-else"}
	put(204, mine, other)

	rec, err := e.s.cfg.Store.LatestSnapshot(t.Context(), er.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	var env policy.Envelope
	if err := json.Unmarshal(rec.Envelope, &env); err != nil {
		t.Fatal(err)
	}
	var snap policy.Snapshot
	if err := json.Unmarshal(env.Payload, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Forwarding) != 1 || snap.Forwarding[0].ID != "mine" || snap.Forwarding[0].Users != nil {
		t.Errorf("snapshot forwarding = %+v, want only %q without users", snap.Forwarding, "mine")
	}
	// The connector's allowlist covers every user's rules.
	if code, _, cfg := e.connectorConfig(conn, nil, ""); code != 200 || len(cfg.Forward) != 2 {
		t.Errorf("connector config %d, forward %+v, want 2 entries", code, cfg.Forward)
	}
}
