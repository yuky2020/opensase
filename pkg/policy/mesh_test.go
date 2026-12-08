package policy

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestCompileMeshValidation(t *testing.T) {
	tests := []struct {
		name  string
		grant MeshGrant
		field string // expected ValidationError.Field; "" = valid
	}{
		{"any proto", MeshGrant{RuleID: "any", FromAll: true}, ""},
		{"tcp", MeshGrant{RuleID: "ssh", FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []PortRange{{From: 22}}}, ""},
		{"udp", MeshGrant{RuleID: "dns", FromDevices: []string{"d1"}, Protocol: "udp", Ports: []PortRange{{From: 53}}}, ""},
		{"icmp", MeshGrant{RuleID: "ping", FromAll: true, Protocol: "icmp"}, ""},
		{"icmpv6", MeshGrant{RuleID: "ping6", FromAll: true, Protocol: "icmpv6"}, ""},
		{"site grant", MeshGrant{RuleID: "to-rome", Site: true, FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 8081}}}, ""},
		{"bad proto", MeshGrant{RuleID: "bad", FromAll: true, Protocol: "sctp"}, "meshInbound[0].protocol"},
		{"uppercase proto", MeshGrant{RuleID: "upper", FromAll: true, Protocol: "ICMPv6"}, "meshInbound[0].protocol"},
		{"no selector", MeshGrant{RuleID: "none", Protocol: "icmpv6"}, "meshInbound[0]"},
		{"port zero", MeshGrant{RuleID: "p0", FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 0}}}, "meshInbound[0].ports"},
		{"port reversed", MeshGrant{RuleID: "prev", FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 80, To: 22}}}, "meshInbound[0].ports"},
		{"no rule id", MeshGrant{FromAll: true, Protocol: "icmpv6"}, "meshInbound[0].ruleId"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := baseSnapshot()
			s.MeshInbound = []MeshGrant{tt.grant}
			c, err := Compile(s)
			if tt.field == "" {
				if err != nil {
					t.Fatalf("Compile: unexpected error: %v", err)
				}
				if !c.HasMesh() {
					t.Fatal("HasMesh() = false, want true")
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("want ValidationError for %s, got %v", tt.field, err)
			}
			if ve.Field != tt.field {
				t.Fatalf("field = %q, want %q (%v)", ve.Field, tt.field, err)
			}
		})
	}
}

func TestMeshAllowsICMPv6(t *testing.T) {
	tests := []struct {
		name       string
		grants     []MeshGrant
		fromUser   string
		fromDevice string
		proto      string
		port       uint16
		wantRule   string
		wantOK     bool
	}{
		{
			name:       "icmp grant allows icmp",
			grants:     []MeshGrant{{RuleID: "ping", FromAll: true, Protocol: "icmp"}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmp",
			wantRule:   "mesh:ping",
			wantOK:     true,
		},
		{
			name:       "icmp grant allows icmpv6",
			grants:     []MeshGrant{{RuleID: "ping", FromAll: true, Protocol: "icmp"}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmpv6",
			wantRule:   "mesh:ping",
			wantOK:     true,
		},
		{
			name:       "icmp grant rejects tcp",
			grants:     []MeshGrant{{RuleID: "ping", FromAll: true, Protocol: "icmp"}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "tcp",
			port:       80,
		},
		{
			name:       "icmpv6 grant allows icmpv6",
			grants:     []MeshGrant{{RuleID: "ping6", FromAll: true, Protocol: "icmpv6"}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmpv6",
			wantRule:   "mesh:ping6",
			wantOK:     true,
		},
		{
			name:       "icmpv6 grant rejects icmp",
			grants:     []MeshGrant{{RuleID: "ping6", FromAll: true, Protocol: "icmpv6"}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmp",
		},
		{
			name:       "icmpv6 grant rejects udp",
			grants:     []MeshGrant{{RuleID: "ping6", FromAll: true, Protocol: "icmpv6"}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "udp",
			port:       53,
		},
		{
			name:       "any proto with ports skips port check for icmp",
			grants:     []MeshGrant{{RuleID: "ssh", FromAll: true, Ports: []PortRange{{From: 22}}}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmp",
			wantRule:   "mesh:ssh",
			wantOK:     true,
		},
		{
			name:       "any proto with ports skips port check for icmpv6",
			grants:     []MeshGrant{{RuleID: "ssh", FromAll: true, Ports: []PortRange{{From: 22}}}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmpv6",
			wantRule:   "mesh:ssh",
			wantOK:     true,
		},
		{
			name:       "any proto with ports still checks tcp port",
			grants:     []MeshGrant{{RuleID: "ssh", FromAll: true, Ports: []PortRange{{From: 22}}}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "tcp",
			port:       80,
		},
		{
			name:       "icmpv6 grant with ports skips port check",
			grants:     []MeshGrant{{RuleID: "ping6-ports", FromAll: true, Protocol: "icmpv6", Ports: []PortRange{{From: 443}}}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmpv6",
			wantRule:   "mesh:ping6-ports",
			wantOK:     true,
		},
		{
			name:       "tcp grant rejects icmpv6",
			grants:     []MeshGrant{{RuleID: "ssh", FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 22}}}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "icmpv6",
		},
		{
			name:       "icmpv6 grant enforces user selector allow",
			grants:     []MeshGrant{{RuleID: "admin-ping6", FromUsers: []string{"alice"}, Protocol: "icmpv6"}},
			fromUser:   "alice",
			fromDevice: "d1",
			proto:      "icmpv6",
			wantRule:   "mesh:admin-ping6",
			wantOK:     true,
		},
		{
			name:       "icmpv6 grant enforces user selector deny",
			grants:     []MeshGrant{{RuleID: "admin-ping6", FromUsers: []string{"alice"}, Protocol: "icmpv6"}},
			fromUser:   "bob",
			fromDevice: "d1",
			proto:      "icmpv6",
		},
		{
			name:       "icmpv6 grant enforces device selector allow",
			grants:     []MeshGrant{{RuleID: "dev-ping6", FromDevices: []string{"d1"}, Protocol: "icmpv6"}},
			fromUser:   "bob",
			fromDevice: "d1",
			proto:      "icmpv6",
			wantRule:   "mesh:dev-ping6",
			wantOK:     true,
		},
		{
			name:       "icmpv6 grant enforces device selector deny",
			grants:     []MeshGrant{{RuleID: "dev-ping6", FromDevices: []string{"d1"}, Protocol: "icmpv6"}},
			fromUser:   "bob",
			fromDevice: "d2",
			proto:      "icmpv6",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := baseSnapshot()
			s.MeshInbound = tt.grants
			c := mustCompile(t, s)
			gotRule, gotOK := c.MeshAllows(tt.fromUser, tt.fromDevice, tt.proto, tt.port)
			if gotRule != tt.wantRule || gotOK != tt.wantOK {
				t.Fatalf("MeshAllows(%q, %q, %q, %d) = (%q, %v), want (%q, %v)",
					tt.fromUser, tt.fromDevice, tt.proto, tt.port, gotRule, gotOK, tt.wantRule, tt.wantOK)
			}
		})
	}
}

func TestMeshDirectLinks(t *testing.T) {
	tests := []struct {
		name       string
		nilComp    bool
		set        bool
		want       bool
		wantInJSON bool
	}{
		{name: "default false"},
		{name: "true when set", set: true, want: true, wantInJSON: true},
		{name: "nil compiled", nilComp: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.nilComp {
				var c *Compiled
				if got := c.MeshDirectLinks(); got != tt.want {
					t.Fatalf("(*Compiled)(nil).MeshDirectLinks() = %v, want %v", got, tt.want)
				}
				return
			}
			s := baseSnapshot()
			if tt.set {
				s.MeshDirectLinks = true
			}
			c := mustCompile(t, s)
			if got := c.MeshDirectLinks(); got != tt.want {
				t.Fatalf("MeshDirectLinks() = %v, want %v", got, tt.want)
			}

			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var fields map[string]any
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatalf("json.Unmarshal map: %v", err)
			}
			_, present := fields["meshDirectLinks"]
			if present != tt.wantInJSON {
				t.Fatalf("meshDirectLinks present in JSON = %v, want %v (json=%s)", present, tt.wantInJSON, raw)
			}

			var roundTrip Snapshot
			if err := json.Unmarshal(raw, &roundTrip); err != nil {
				t.Fatalf("json.Unmarshal Snapshot: %v", err)
			}
			if roundTrip.MeshDirectLinks != tt.want {
				t.Fatalf("round-trip MeshDirectLinks = %v, want %v", roundTrip.MeshDirectLinks, tt.want)
			}
			if got := mustCompile(t, &roundTrip).MeshDirectLinks(); got != tt.want {
				t.Fatalf("round-trip Compiled.MeshDirectLinks() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSiteAllows(t *testing.T) {
	tests := []struct {
		name         string
		grants       []MeshGrant
		fromUser     string
		fromDevice   string
		proto        string
		port         uint16
		wantMeshRule string
		wantMeshOK   bool
		wantSiteRule string
		wantSiteOK   bool
	}{
		{
			name:         "site grant allows SiteAllows and not MeshAllows",
			grants:       []MeshGrant{{RuleID: "to-rome", Site: true, FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 8081}}}},
			fromUser:     "u1",
			fromDevice:   "d1",
			proto:        "tcp",
			port:         8081,
			wantSiteRule: "mesh:to-rome",
			wantSiteOK:   true,
		},
		{
			name:         "normal grant allows MeshAllows and not SiteAllows",
			grants:       []MeshGrant{{RuleID: "ssh", FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 22}}}},
			fromUser:     "u1",
			fromDevice:   "d1",
			proto:        "tcp",
			port:         22,
			wantMeshRule: "mesh:ssh",
			wantMeshOK:   true,
		},
		{
			name: "mixed grants select matching kind",
			grants: []MeshGrant{
				{RuleID: "dev-http", FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []PortRange{{From: 80}}},
				{RuleID: "site-http", Site: true, FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []PortRange{{From: 80}}},
			},
			fromUser:     "u1",
			fromDevice:   "d1",
			proto:        "tcp",
			port:         80,
			wantMeshRule: "mesh:dev-http",
			wantMeshOK:   true,
			wantSiteRule: "mesh:site-http",
			wantSiteOK:   true,
		},
		{
			name:         "site grant enforces port range allow",
			grants:       []MeshGrant{{RuleID: "app", Site: true, FromDevices: []string{"gw1"}, Protocol: "tcp", Ports: []PortRange{{From: 8000, To: 8099}}}},
			fromUser:     "u2",
			fromDevice:   "gw1",
			proto:        "tcp",
			port:         8081,
			wantSiteRule: "mesh:app",
			wantSiteOK:   true,
		},
		{
			name:       "site grant enforces port range deny",
			grants:     []MeshGrant{{RuleID: "app", Site: true, FromDevices: []string{"gw1"}, Protocol: "tcp", Ports: []PortRange{{From: 8000, To: 8099}}}},
			fromUser:   "u2",
			fromDevice: "gw1",
			proto:      "tcp",
			port:       8100,
		},
		{
			name:       "site grant enforces protocol deny",
			grants:     []MeshGrant{{RuleID: "app", Site: true, FromAll: true, Protocol: "tcp", Ports: []PortRange{{From: 8081}}}},
			fromUser:   "u1",
			fromDevice: "d1",
			proto:      "udp",
			port:       8081,
		},
		{
			name:         "site grant icmp matches icmpv6",
			grants:       []MeshGrant{{RuleID: "ping", Site: true, FromAll: true, Protocol: "icmp"}},
			fromUser:     "u1",
			fromDevice:   "d1",
			proto:        "icmpv6",
			wantSiteRule: "mesh:ping",
			wantSiteOK:   true,
		},
		{
			name:         "site grant empty proto and ports allows udp",
			grants:       []MeshGrant{{RuleID: "any", Site: true, FromUsers: []string{"u1"}}},
			fromUser:     "u1",
			fromDevice:   "d1",
			proto:        "udp",
			port:         53,
			wantSiteRule: "mesh:any",
			wantSiteOK:   true,
		},
		{
			name:       "site grant enforces user and device selectors",
			grants:     []MeshGrant{{RuleID: "restricted", Site: true, FromUsers: []string{"alice"}, FromDevices: []string{"gw1"}, Protocol: "tcp", Ports: []PortRange{{From: 443}}}},
			fromUser:   "bob",
			fromDevice: "d2",
			proto:      "tcp",
			port:       443,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := baseSnapshot()
			s.MeshInbound = tt.grants
			c := mustCompile(t, s)
			gotMeshRule, gotMeshOK := c.MeshAllows(tt.fromUser, tt.fromDevice, tt.proto, tt.port)
			if gotMeshRule != tt.wantMeshRule || gotMeshOK != tt.wantMeshOK {
				t.Errorf("MeshAllows(%q, %q, %q, %d) = (%q, %v), want (%q, %v)",
					tt.fromUser, tt.fromDevice, tt.proto, tt.port, gotMeshRule, gotMeshOK, tt.wantMeshRule, tt.wantMeshOK)
			}
			gotSiteRule, gotSiteOK := c.SiteAllows(tt.fromUser, tt.fromDevice, tt.proto, tt.port)
			if gotSiteRule != tt.wantSiteRule || gotSiteOK != tt.wantSiteOK {
				t.Errorf("SiteAllows(%q, %q, %q, %d) = (%q, %v), want (%q, %v)",
					tt.fromUser, tt.fromDevice, tt.proto, tt.port, gotSiteRule, gotSiteOK, tt.wantSiteRule, tt.wantSiteOK)
			}
		})
	}
}
