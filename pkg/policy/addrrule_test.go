package policy

import "testing"

// TestAddressAllowRule: only a tenant allow rule with destination addresses counts as an
// explicit allow by address (it exempts nameless web flows from "unknown" at the Edge).
func TestAddressAllowRule(t *testing.T) {
	c, err := Compile(&Snapshot{SchemaVersion: 1, Firewall: FirewallPolicy{DefaultAction: ActionAllow, AllowUserRules: true, Rules: []Rule{
		{ID: "voip", Source: SourceTenant, Priority: 1, Action: ActionAllow, Match: Match{CIDRs: []string{"198.51.100.0/24"}, Protocols: []string{"tcp"}}},
		{ID: "web", Source: SourceTenant, Priority: 2, Action: ActionAllow, Match: Match{Protocols: []string{"tcp"}, Ports: []PortRange{{From: 443}}}},
		{ID: "deny-net", Source: SourceTenant, Priority: 3, Action: ActionBlock, Match: Match{CIDRs: []string{"192.0.2.0/24"}}},
		{ID: "mine", Source: SourceUser, Priority: 4, Action: ActionAllow, Match: Match{CIDRs: []string{"203.0.113.0/24"}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"voip": true, "web": false, "deny-net": false, "mine": false, "": false, "nope": false} {
		if got := c.AddressAllowRule(id); got != want {
			t.Errorf("AddressAllowRule(%q) = %v, want %v", id, got, want)
		}
	}
	var nilC *Compiled
	if nilC.AddressAllowRule("voip") {
		t.Error("nil policy")
	}
}
