package policy

import (
	"errors"
	"testing"
)

func forwardSnapshot(rules ...ForwardingRule) *Snapshot {
	return &Snapshot{SchemaVersion: CurrentSchemaVersion, Firewall: FirewallPolicy{DefaultAction: ActionAllow}, Forwarding: rules}
}

func viaConnector(group string) ForwardingTarget {
	return ForwardingTarget{Kind: ForwardingConnector, ConnectorGroup: group}
}

func TestForward(t *testing.T) {
	c, err := Compile(forwardSnapshot(
		ForwardingRule{ID: "wide", Priority: 20, Match: Match{Domains: []string{"*.saas.example"}}, Via: viaConnector("dc")},
		ForwardingRule{ID: "except", Priority: 10, Match: Match{Domains: []string{"cdn.saas.example"}}, Via: ForwardingTarget{Kind: ForwardingEdge}},
		ForwardingRule{ID: "ssh", Priority: 30, Match: Match{Domains: []string{"git.example"}, Ports: []PortRange{{From: 22}}, Protocols: []string{"tcp"}},
			Via: viaConnector("lab"), Fallback: ForwardingFallbackEdge},
		ForwardingRule{ID: "milan", Priority: 40, Match: Match{CIDRs: []string{"203.0.113.0/24"}}, Via: ForwardingTarget{Kind: ForwardingSite, Site: "s1"}},
		ForwardingRule{ID: "country", Priority: 50, Match: Match{Countries: []string{"DE"}}, Via: ForwardingTarget{Kind: ForwardingSite, Site: "s2"}},
		ForwardingRule{ID: "source", Priority: 60, Match: Match{SrcCIDRs: []string{"10.9.0.0/16"}}, Via: ForwardingTarget{Kind: ForwardingSite, Site: "s3"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		flow Flow
		want string // rule ID, "" = no match
		fall string
	}{
		{"wildcard", Flow{Protocol: "tcp", Domain: "app.saas.example", DstPort: 443}, "wide", ForwardingFallbackBlock},
		{"any port", Flow{Protocol: "udp", Domain: "APP.saas.example.", DstPort: 9}, "wide", ForwardingFallbackBlock},
		{"exception wins by priority", Flow{Protocol: "tcp", Domain: "cdn.saas.example", DstPort: 443}, "except", ForwardingFallbackBlock},
		{"port and protocol", Flow{Protocol: "tcp", Domain: "git.example", DstPort: 22}, "ssh", ForwardingFallbackEdge},
		{"other port", Flow{Protocol: "tcp", Domain: "git.example", DstPort: 443}, "", ""},
		{"other protocol", Flow{Protocol: "udp", Domain: "git.example", DstPort: 22}, "", ""},
		{"address", Flow{Protocol: "tcp", DstIP: "203.0.113.7", DstPort: 80}, "milan", ForwardingFallbackBlock},
		{"country", Flow{Protocol: "tcp", DstIP: "198.51.100.1", DstCountry: "DE", GeoKnown: true}, "country", ForwardingFallbackBlock},
		{"country unknown is no match", Flow{Protocol: "tcp", DstIP: "198.51.100.1"}, "", ""},
		{"source", Flow{Protocol: "tcp", SrcIP: "10.9.1.1", DstIP: "198.51.100.1"}, "source", ForwardingFallbackBlock},
		{"nothing", Flow{Protocol: "tcp", Domain: "other.example", DstIP: "198.51.100.1", DstPort: 443}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fw, ok := c.Forward(tc.flow)
			if ok != (tc.want != "") || fw.RuleID != tc.want || fw.Fallback != tc.fall {
				t.Errorf("Forward = %+v, %v; want rule %q fallback %q", fw, ok, tc.want, tc.fall)
			}
			// Forwarding never changes the verdict.
			if d := c.Evaluate(tc.flow, true); d.Action != ActionAllow || d.Layer != LayerDefault {
				t.Errorf("Evaluate = %+v, want the default action", d)
			}
		})
	}
	if countries, _ := c.GeoSets(); len(countries) != 1 || countries[0] != "DE" {
		t.Errorf("GeoSets countries = %v, want [DE]", countries)
	}
}

func TestForwardsName(t *testing.T) {
	c, err := Compile(forwardSnapshot(
		ForwardingRule{ID: "a", Priority: 1, Match: Match{Domains: []string{"cdn.x.example"}}, Via: ForwardingTarget{Kind: ForwardingEdge}},
		ForwardingRule{ID: "b", Priority: 2, Match: Match{Domains: []string{"part.x.example"}, Ports: []PortRange{{From: 80}}}, Via: ForwardingTarget{Kind: ForwardingEdge}},
		ForwardingRule{ID: "c", Priority: 3, Match: Match{Domains: []string{"*.x.example"}}, Via: viaConnector("dc")},
		ForwardingRule{ID: "d", Priority: 4, Match: Match{Domains: []string{"site.example"}}, Via: ForwardingTarget{Kind: ForwardingSite, Site: "s"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"app.x.example": true, "cdn.x.example": false, "part.x.example": true,
		"site.example": false, "other.example": false, "": false,
	} {
		if got := c.ForwardsName(name); got != want {
			t.Errorf("ForwardsName(%q) = %v, want %v", name, got, want)
		}
	}
	plain, err := Compile(forwardSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if plain.ForwardsName("app.x.example") {
		t.Error("ForwardsName without rules = true")
	}
}

func TestForwardingValidation(t *testing.T) {
	ok := func() ForwardingRule {
		return ForwardingRule{ID: "r", Match: Match{Domains: []string{"a.example"}}, Via: viaConnector("dc")}
	}
	tests := []struct {
		name  string
		edit  func(*ForwardingRule)
		field string // "" = valid
	}{
		{"valid", func(*ForwardingRule) {}, ""},
		{"no id", func(r *ForwardingRule) { r.ID = "" }, "forwarding[0].id"},
		{"bad kind", func(r *ForwardingRule) { r.Via.Kind = "vpn" }, "forwarding[0].via.kind"},
		{"empty kind", func(r *ForwardingRule) { r.Via.Kind = "" }, "forwarding[0].via.kind"},
		{"no group", func(r *ForwardingRule) { r.Via.ConnectorGroup = "" }, "forwarding[0].via.connectorGroup"},
		{"connector with site", func(r *ForwardingRule) { r.Via.Site = "s" }, "forwarding[0].via.site"},
		{"site without id", func(r *ForwardingRule) { r.Via = ForwardingTarget{Kind: ForwardingSite} }, "forwarding[0].via.site"},
		{"edge with group", func(r *ForwardingRule) { r.Via.Kind = ForwardingEdge }, "forwarding[0].via.connectorGroup"},
		{"bad fallback", func(r *ForwardingRule) { r.Fallback = "allow" }, "forwarding[0].fallback"},
		{"connector without domains", func(r *ForwardingRule) { r.Match.Domains = nil }, "forwarding[0].match.domains"},
		{"connector with cidrs", func(r *ForwardingRule) { r.Match.CIDRs = []string{"192.0.2.0/24"} }, "forwarding[0].match.cidrs"},
		{"connector with countries", func(r *ForwardingRule) { r.Match.Countries = []string{"IT"} }, "forwarding[0].match.countries"},
		{"connector with asns", func(r *ForwardingRule) { r.Match.ASNs = []uint32{1} }, "forwarding[0].match.asns"},
		{"connector with sources", func(r *ForwardingRule) { r.Match.SrcCIDRs = []string{"10.0.0.0/8"} }, "forwarding[0].match.srcCidrs"},
		{"connector with icmp", func(r *ForwardingRule) { r.Match.Protocols = []string{"icmp"} }, "forwarding[0].match.protocols"},
		{"apps", func(r *ForwardingRule) { r.Match.Apps = []string{"x"} }, "forwarding[0].match.apps"},
		{"networks", func(r *ForwardingRule) { r.Match.Networks = []NetworkType{NetworkWiFi} }, "forwarding[0].match.networks"},
		{"auth age", func(r *ForwardingRule) { r.Match.AuthMaxAge = 600 }, "forwarding[0].match.authMaxAge"},
		{"bad domain", func(r *ForwardingRule) { r.Match.Domains = []string{"a..b"} }, "forwarding[0].match.domains[0]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := ok()
			tc.edit(&r)
			_, err := Compile(forwardSnapshot(r))
			var ve *ValidationError
			switch {
			case tc.field == "" && err != nil:
				t.Fatal(err)
			case tc.field != "" && (!errors.As(err, &ve) || ve.Field != tc.field):
				t.Fatalf("err = %v, want field %s", err, tc.field)
			}
		})
	}
	if _, err := Compile(forwardSnapshot(ok(), ok())); err == nil {
		t.Error("duplicate rule IDs accepted")
	}
}
