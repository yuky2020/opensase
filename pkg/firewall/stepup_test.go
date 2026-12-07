package firewall

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestStepUp(t *testing.T) {
	hr := policy.Rule{ID: "hr", Action: policy.ActionAllow, Match: policy.Match{CIDRs: []string{webIP.String() + "/32"}, AuthMaxAge: 3600}}
	var mu sync.Mutex
	var events []string
	d := &fakeDecider{action: policy.ActionAllow, done: make(chan struct{}, 10)}
	e := newEnv(t, snapshot(policy.ActionBlock, hr), func(c *Config) {
		c.Decider = d
		c.OnEvent = func(kind, payload string) {
			if kind == "stepup" {
				mu.Lock()
				events = append(events, payload)
				mu.Unlock()
			}
		}
	})
	if e.fw.outbound(tcp(ap(devIP, 40000), ap(webIP, 443), packet.FlagSYN, nil)) {
		t.Fatal("flow passed without a recent sign-in")
	}
	if inj := e.inner.take(); len(inj) != 1 || !isRST(t, inj[0]) {
		t.Fatal("no RST for the step-up block")
	}
	if recs := e.fw.RecentFlows(1); len(recs) != 1 || recs[0].Decision.RuleID != "stepup:hr" || recs[0].Decision.Action != policy.ActionBlock {
		t.Fatalf("flow log %+v", recs)
	}
	// A second flow within a minute: still blocked, no second event, never the cloud.
	e.fw.outbound(tcp(ap(devIP, 40001), ap(webIP, 443), packet.FlagSYN, nil))
	if d.calls.Load() != 0 {
		t.Fatal("step-up asked the cloud")
	}
	mu.Lock()
	if len(events) != 1 {
		t.Fatalf("events %v, want 1", events)
	}
	var ev stepUpEvent
	if err := json.Unmarshal([]byte(events[0]), &ev); err != nil || ev.RuleID != "stepup:hr" {
		t.Fatalf("event %q: %v", events[0], err)
	}
	mu.Unlock()

	// A snapshot with a fresh sign-in allows new flows.
	s := snapshot(policy.ActionBlock, hr)
	s.AuthAt = e.clock.now().Add(-time.Minute)
	e.setPolicy(s)
	if !e.fw.outbound(tcp(ap(devIP, 40002), ap(webIP, 443), packet.FlagSYN, nil)) {
		t.Fatal("flow blocked after a fresh sign-in")
	}
}

func TestStepUpNotices(t *testing.T) {
	var n stepUpNotices
	t0 := time.Unix(1_700_000_000, 0)
	steps := []struct {
		rule string
		at   time.Duration
		want bool
	}{
		{"stepup:a", 0, true},
		{"stepup:a", 30 * time.Second, false},
		{"stepup:b", 30 * time.Second, true},
		{"stepup:a", 61 * time.Second, true},
	}
	for i, s := range steps {
		if got := n.due(s.rule, t0.Add(s.at)); got != s.want {
			t.Fatalf("step %d: due=%v, want %v", i, got, s.want)
		}
	}
}
