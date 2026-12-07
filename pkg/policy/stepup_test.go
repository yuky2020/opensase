package policy

import (
	"strings"
	"testing"
	"time"
)

func stepUpSnapshot(authAt time.Time) *Snapshot {
	s := baseSnapshot()
	s.Firewall.DefaultAction = ActionBlock
	s.AuthAt = authAt
	s.Firewall.Rules = []Rule{
		{ID: "hr", Source: SourceTenant, Priority: 1, Action: ActionAllow, Match: Match{Domains: []string{"hr.example.com"}, AuthMaxAge: 3600}},
		{ID: "web", Source: SourceTenant, Priority: 2, Action: ActionAllow, Match: Match{Protocols: []string{"tcp"}, Ports: []PortRange{{From: 443}}}},
	}
	return s
}

func TestEvaluateStepUp(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	hr := Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443, Domain: "hr.example.com", Now: now}
	other := Flow{Protocol: "tcp", DstIP: "203.0.113.6", DstPort: 443, Domain: "news.example.com", Now: now}
	tests := []struct {
		name   string
		authAt time.Time
		flow   Flow
		edge   bool
		action Action
		rule   string
	}{
		{"fresh sign-in allows", now.Add(-10 * time.Minute), hr, false, ActionAllow, "hr"},
		{"fresh sign-in allows, edge", now.Add(-10 * time.Minute), hr, true, ActionAllow, "hr"},
		{"exactly max age allows", now.Add(-time.Hour), hr, false, ActionAllow, "hr"},
		{"stale sign-in asks", now.Add(-time.Hour - time.Second), hr, false, ActionAsk, "stepup:hr"},
		{"stale sign-in asks, edge", now.Add(-2 * time.Hour), hr, true, ActionAsk, "stepup:hr"},
		{"unknown sign-in asks", time.Time{}, hr, false, ActionAsk, "stepup:hr"},
		{"other flows unaffected", time.Time{}, other, false, ActionAllow, "web"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustCompile(t, stepUpSnapshot(tt.authAt))
			d := c.Evaluate(tt.flow, tt.edge)
			if d.Action != tt.action || d.RuleID != tt.rule || d.Layer != LayerTenant {
				t.Fatalf("got %+v, want %s %s", d, tt.action, tt.rule)
			}
		})
	}
}

func TestEvaluateStepUpNowDefault(t *testing.T) {
	c := mustCompile(t, stepUpSnapshot(time.Now().Add(-time.Minute)))
	if d := c.Evaluate(Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443, Domain: "hr.example.com"}, true); d.Action != ActionAllow {
		t.Fatalf("zero Flow.Now must use the current time, got %+v", d)
	}
}

func TestCompileStepUpValidation(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*Rule)
		want string
	}{
		{"too short", func(r *Rule) { r.Match.AuthMaxAge = 299 }, "authMaxAge"},
		{"negative", func(r *Rule) { r.Match.AuthMaxAge = -1 }, "authMaxAge"},
		{"too long", func(r *Rule) { r.Match.AuthMaxAge = maxAuthMaxAge + 1 }, "authMaxAge"},
		{"block rule", func(r *Rule) { r.Action = ActionBlock }, "only allowed on allow rules"},
		{"minimum ok", func(r *Rule) { r.Match.AuthMaxAge = 300 }, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := stepUpSnapshot(time.Time{})
			tt.mod(&s.Firewall.Rules[0])
			_, err := Compile(s)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestEvaluateStepUpNoAllocs(t *testing.T) {
	c := mustCompile(t, stepUpSnapshot(time.Time{}))
	f := Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443, Domain: "hr.example.com"}
	if n := testing.AllocsPerRun(100, func() { _ = c.Evaluate(f, true) }); n != 0 {
		t.Fatalf("Evaluate allocates %v times", n)
	}
}
