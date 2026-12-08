package policy

import (
	"strings"
	"testing"
)

// TestGeoConditions covers destination country and ASN conditions (ADR-0044).
func TestGeoConditions(t *testing.T) {
	s := baseSnapshot()
	s.Firewall.Rules = []Rule{
		{ID: "block-ru-ssh", Source: SourceTenant, Action: ActionBlock, Match: Match{Protocols: []string{"tcp"}, Ports: []PortRange{{From: 22}}, Countries: []string{"RU", "KP"}}},
		{ID: "block-asn", Source: SourceTenant, Action: ActionBlock, Match: Match{ASNs: []uint32{64500}}},
		{ID: "both", Source: SourceTenant, Action: ActionBlock, Match: Match{Countries: []string{"CN"}, ASNs: []uint32{4134}}},
	}
	c := mustCompile(t, s)
	ssh := Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 22}
	web := Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443}
	with := func(f Flow, cc string, asn uint32) Flow {
		f.DstCountry, f.DstASN, f.GeoKnown = cc, asn, true
		return f
	}
	tests := []struct {
		name     string
		f        Flow
		edge     bool
		want     Action
		wantRule string
	}{
		{"device without geo data asks", ssh, false, ActionAsk, "block-ru-ssh"},
		{"edge without lookup asks the cloud too", ssh, true, ActionAsk, "block-ru-ssh"},
		{"known country in list", with(ssh, "RU", 1), true, ActionBlock, "block-ru-ssh"},
		{"known country not in list", with(ssh, "IT", 1), true, ActionAllow, ""},
		{"no data (fail open)", with(ssh, "", 0), true, ActionAllow, ""},
		{"other port skips the country rule, asn rule asks", web, false, ActionAsk, "block-asn"},
		{"asn match", with(web, "US", 64500), false, ActionBlock, "block-asn"},
		{"countries and asns are both required", with(web, "CN", 1), true, ActionAllow, ""},
		{"countries and asns both match", with(web, "CN", 4134), true, ActionBlock, "both"},
		{"device-sent values are ignored without GeoKnown", Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 22, DstCountry: "IT"}, false, ActionAsk, "block-ru-ssh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := c.Evaluate(tt.f, tt.edge)
			if d.Action != tt.want || (tt.wantRule != "" && d.RuleID != tt.wantRule) {
				t.Fatalf("Evaluate = %+v, want %s %s", d, tt.want, tt.wantRule)
			}
		})
	}
}

func TestGeoConditionValidation(t *testing.T) {
	many := make([]string, maxRuleCountries+1)
	for i := range many {
		many[i] = "IT"
	}
	tests := []struct {
		name string
		m    Match
		want string
	}{
		{"lower case", Match{Countries: []string{"it"}}, "countries[0]"},
		{"three letters", Match{Countries: []string{"ITA"}}, "countries[0]"},
		{"empty code", Match{Countries: []string{""}}, "countries[0]"},
		{"too many", Match{Countries: many}, "more than"},
		{"asn zero", Match{ASNs: []uint32{0}}, "asns[0]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := baseSnapshot()
			s.Firewall.Rules = []Rule{{ID: "r", Source: SourceTenant, Action: ActionBlock, Match: tt.m}}
			_, err := Compile(s)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Compile error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestGeoEvaluateDoesNotAllocate(t *testing.T) {
	s := baseSnapshot()
	s.Firewall.Rules = []Rule{{ID: "r", Source: SourceTenant, Action: ActionBlock, Match: Match{Countries: []string{"RU"}, ASNs: []uint32{1}}}}
	c := mustCompile(t, s)
	f := Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443, DstCountry: "RU", DstASN: 1, GeoKnown: true}
	if n := testing.AllocsPerRun(100, func() { _ = c.Evaluate(f, true) }); n != 0 {
		t.Fatalf("allocs = %v", n)
	}
}

func TestGeoSets(t *testing.T) {
	s := baseSnapshot()
	s.Firewall.Rules = []Rule{
		{ID: "a", Source: SourceTenant, Action: ActionBlock, Match: Match{Countries: []string{"RU", "CN"}, ASNs: []uint32{7}}},
		{ID: "b", Source: SourceTenant, Action: ActionBlock, Match: Match{Countries: []string{"CN"}, ASNs: []uint32{3, 7}}},
		{ID: "c", Source: SourceTenant, Action: ActionBlock},
	}
	cc, asns := mustCompile(t, s).GeoSets()
	if strings.Join(cc, ",") != "CN,RU" || len(asns) != 2 || asns[0] != 3 || asns[1] != 7 {
		t.Fatalf("GeoSets = %v %v", cc, asns)
	}
	if cc, asns := mustCompile(t, baseSnapshot()).GeoSets(); len(cc) != 0 || len(asns) != 0 {
		t.Fatalf("empty policy GeoSets = %v %v", cc, asns)
	}
}

func TestIPSMode(t *testing.T) {
	for _, tt := range []struct {
		in, want string
		ok       bool
	}{{"", IPSDetect, true}, {IPSOff, IPSOff, true}, {IPSDetect, IPSDetect, true}, {IPSPrevent, IPSPrevent, true}, {"block", "", false}} {
		s := baseSnapshot()
		s.IPS.Mode = tt.in
		c, err := Compile(s)
		if (err == nil) != tt.ok {
			t.Fatalf("%q: err = %v", tt.in, err)
		}
		if tt.ok && c.IPSMode() != tt.want {
			t.Fatalf("%q: mode %q, want %q", tt.in, c.IPSMode(), tt.want)
		}
	}
}
