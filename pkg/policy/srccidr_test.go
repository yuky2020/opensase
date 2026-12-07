package policy

import (
	"strings"
	"testing"
)

func TestEvaluateSrcCIDRs(t *testing.T) {
	s := baseSnapshot()
	s.Firewall.DefaultAction = ActionAllow
	s.Firewall.Rules = []Rule{
		{ID: "cams-no-internet", Source: SourceTenant, Priority: 1, Action: ActionBlock, Match: Match{SrcCIDRs: []string{"10.40.0.128/25", "fd00:40::/64"}}},
	}
	c := mustCompile(t, s)
	tests := []struct {
		name string
		src  string
		edge bool
		want Action
		rule string
	}{
		{"edge, host in prefix", "10.40.0.200", true, ActionBlock, "cams-no-internet"},
		{"edge, v4-mapped host", "::ffff:10.40.0.200", true, ActionBlock, "cams-no-internet"},
		{"edge, v6 host", "fd00:40::7", true, ActionBlock, "cams-no-internet"},
		{"edge, other host", "10.40.0.10", true, ActionAllow, ""},
		{"edge, no source", "", true, ActionAllow, ""},
		{"edge, bad source", "nope", true, ActionAllow, ""},
		{"device skips source rules", "10.40.0.200", false, ActionAllow, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := c.Evaluate(Flow{Protocol: "tcp", SrcIP: tt.src, DstIP: "203.0.113.9", DstPort: 443}, tt.edge)
			if d.Action != tt.want || d.RuleID != tt.rule {
				t.Fatalf("got %+v, want %s %q", d, tt.want, tt.rule)
			}
		})
	}
	if n := testing.AllocsPerRun(100, func() {
		_ = c.Evaluate(Flow{Protocol: "tcp", SrcIP: "10.40.0.200", DstIP: "203.0.113.9", DstPort: 443}, true)
	}); n != 0 {
		t.Fatalf("Evaluate allocates %v times", n)
	}
}

func TestCompileSrcCIDRsValidation(t *testing.T) {
	tests := []struct {
		name  string
		match Match
		want  string
	}{
		{"bad prefix", Match{SrcCIDRs: []string{"10.0.0.0/33"}}, "srcCidrs[0]"},
		{"with apps", Match{SrcCIDRs: []string{"10.0.0.0/8"}, Apps: []string{"com.x"}}, "cannot be combined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := baseSnapshot()
			s.Firewall.Rules = []Rule{{ID: "r", Source: SourceTenant, Action: ActionBlock, Match: tt.match}}
			if _, err := Compile(s); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}
