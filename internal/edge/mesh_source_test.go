package edge

import (
	"context"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// TestFilterMeshSourcePolicy checks that the Edge applies the snapshot of the device that opens
// a mesh or site flow, and not only the grants of the target: a client that skips its own
// firewall must not reach more than one that applies it.
func TestFilterMeshSourcePolicy(t *testing.T) {
	const siteHost = "10.30.0.10"
	grants := []policy.MeshGrant{
		{RuleID: "all", FromAll: true},
		{RuleID: "site", Site: true, FromAll: true},
	}
	tunnel := policy.Match{CIDRs: []string{TunnelPrefix4.String(), "10.30.0.0/24"}, Protocols: []string{"tcp"}, Ports: []policy.PortRange{{From: 22}}}
	rule := func(id string, a policy.Action, m policy.Match) policy.Rule {
		return policy.Rule{ID: id, Source: policy.SourceTenant, Priority: 1, Action: a, Match: m}
	}
	fw := func(def policy.Action, rules ...policy.Rule) policy.FirewallPolicy {
		return policy.FirewallPolicy{DefaultAction: def, Rules: rules}
	}
	tests := []struct {
		name     string
		fw       policy.FirewallPolicy
		cloud    policy.Action // the Control Plane's answer; "" for none expected
		pass     bool
		wantRule string // of the block record
	}{
		{name: "default allow", fw: fw(policy.ActionAllow), pass: true},
		{name: "default block, as in a restricted snapshot", fw: fw(policy.ActionBlock,
			rule("posture:dns", policy.ActionAllow, policy.Match{CIDRs: []string{EdgeIPv4.String() + "/32"}, Protocols: []string{"udp", "tcp"}, Ports: []policy.PortRange{{From: 53}}}))},
		{name: "default block with an allow rule", fw: fw(policy.ActionBlock, rule("ssh", policy.ActionAllow, tunnel)), pass: true},
		{name: "block rule", fw: fw(policy.ActionAllow, rule("no-ssh", policy.ActionBlock, tunnel)), wantRule: "no-ssh"},
		{name: "allow rule for an app, which the Edge cannot see", fw: fw(policy.ActionBlock, rule("app", policy.ActionAllow, policy.Match{Apps: []string{"ssh"}}))},
		{name: "ask, allowed", fw: fw(policy.ActionAsk), cloud: policy.ActionAllow, pass: true},
		{name: "ask, blocked", fw: fw(policy.ActionAsk), cloud: policy.ActionBlock, wantRule: "cloud"},
	}
	for _, tc := range tests {
		for _, site := range []bool{false, true} {
			name := tc.name + "/device"
			if site {
				name = tc.name + "/site"
			}
			t.Run(name, func(t *testing.T) {
				fx := newFixture(t)
				if tc.cloud != "" {
					fx.cp.mu.Lock()
					fx.cp.decide = func(string, policy.Flow) (api.DecideResponse, error) {
						return api.DecideResponse{Decision: policy.Decision{Action: tc.cloud, RuleID: "cloud", Layer: policy.LayerCloud}, TTL: 60}, nil
					}
					fx.cp.mu.Unlock()
				}
				add := func(id string, f policy.FirewallPolicy, g []policy.MeshGrant, routes ...string) {
					env, err := policy.Sign(&policy.Snapshot{
						SchemaVersion: 1, Version: 1, TenantID: "acme", UserID: "u-" + id, DeviceID: id,
						IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Firewall: f, MeshInbound: g,
						DNS: policy.DNSPolicy{BlockResponse: "nxdomain"},
					}, fx.kid, fx.sk)
					if err != nil {
						t.Fatal(err)
					}
					fx.cp.mu.Lock()
					defer fx.cp.mu.Unlock()
					fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{DeviceID: id, TenantID: "acme", Snapshot: *env, Routes: routes})
				}
				add("src", tc.fw, grants)
				add("dst", fw(policy.ActionAllow), grants, "10.30.0.0/24")
				if err := fx.e.syncPeers(context.Background()); err != nil {
					t.Fatal(err)
				}
				r := fx.e.reg
				r.mu.Lock()
				src, dst := r.devices["src"], r.devices["dst"]
				for _, d := range []*device{src, dst} {
					if err := r.allocateLocked(d); err != nil {
						r.mu.Unlock()
						t.Fatal(err)
					}
					d.hasPeer = true
				}
				r.mu.Unlock()
				ft := newFakeTUN()
				f := newFilter(ft, fx.e)
				t.Cleanup(func() { _ = f.Close() })
				write := func(pkt []byte) bool {
					t.Helper()
					before := ft.nWrites()
					if _, err := f.Write([][]byte{pkt}, 0); err != nil {
						t.Fatal(err)
					}
					return ft.nWrites() > before
				}

				from, to := src.ip4.String(), dst.ip4.String()
				if site {
					to = siteHost
				}
				syn := ipv4(from, to, packet.ProtoTCP, tcpSeg(43000, 22, packet.FlagSYN))
				got := write(syn)
				if tc.cloud != "" {
					if got {
						t.Fatal("an undecided flow passed")
					}
					for end := time.Now().Add(5 * time.Second); !got && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
						if got = write(syn); fx.e.ct.get(mustKey(t, syn)) != nil {
							break
						}
					}
				}
				if got != tc.pass {
					t.Fatalf("pass = %v, want %v", got, tc.pass)
				}
				if !tc.pass {
					fx.e.flows.mu.Lock()
					recs := fx.e.flows.recs
					fx.e.flows.mu.Unlock()
					if len(recs) != 1 || recs[0].Decision.Action != policy.ActionBlock || recs[0].Decision.RuleID != tc.wantRule || recs[0].DeviceID != "src" {
						t.Fatalf("records = %+v, want one block by rule %q", recs, tc.wantRule)
					}
				}

				// Flows that the other side opens do not depend on the firewall of this one.
				if !write(ipv4(to, from, packet.ProtoTCP, tcpSeg(43001, 22, packet.FlagSYN))) {
					t.Fatal("flow toward the device dropped")
				}
				if !write(ipv4(from, to, packet.ProtoTCP, tcpSeg(22, 43001, packet.FlagSYN|packet.FlagACK))) {
					t.Fatal("reply of the device dropped")
				}
			})
		}
	}
}

func mustKey(t *testing.T, pkt []byte) packet.FlowKey {
	t.Helper()
	var p packet.Packet
	if err := packet.Parse(pkt, &p); err != nil {
		t.Fatal(err)
	}
	return p.FlowKey()
}
