package edge

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// setSnapshot replaces the snapshot of device id in the peer feed.
func setSnapshot(t *testing.T, fx *fixture, id string, v uint64, edit func(*policy.Snapshot)) {
	t.Helper()
	snap := &policy.Snapshot{
		SchemaVersion: 1, Version: v, TenantID: "acme", UserID: "u1", DeviceID: id,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		Firewall: policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
		DNS:      policy.DNSPolicy{BlockResponse: "nxdomain"},
	}
	edit(snap)
	env, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	defer fx.cp.mu.Unlock()
	for i := range fx.cp.peers.Devices {
		if fx.cp.peers.Devices[i].DeviceID == id {
			fx.cp.peers.Devices[i].Snapshot = *env
			return
		}
	}
	fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{DeviceID: id, TenantID: "acme", Snapshot: *env})
}

// TestOpenFlowsFollowPolicy: a new snapshot cuts the open flows that it no longer allows, in
// both directions, and no others. This is how a required sign-in takes effect (ADR-0066).
func TestOpenFlowsFollowPolicy(t *testing.T) {
	fx := newFixture(t)
	ssh := []policy.MeshGrant{{RuleID: "ssh", FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}}
	setSnapshot(t, fx, "d1", 1, func(s *policy.Snapshot) { s.MeshInbound = ssh })
	setSnapshot(t, fx, "d2", 1, func(*policy.Snapshot) {})
	sync := func() {
		t.Helper()
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	r := fx.e.reg
	r.mu.Lock()
	d1, d2 := r.devices["d1"], r.devices["d2"]
	for _, d := range []*device{d1, d2} {
		if err := r.allocateLocked(d); err != nil {
			t.Fatal(err)
		}
		d.hasPeer = true
	}
	r.mu.Unlock()
	me, other := d1.ip4.String(), d2.ip4.String()
	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	defer f.Close()
	rd := startReader(f)
	write := func(pkt []byte) bool {
		t.Helper()
		before := ft.nWrites()
		if _, err := f.Write([][]byte{pkt}, 0); err != nil {
			t.Fatal(err)
		}
		return ft.nWrites() > before
	}
	out := func(dst string, sport int, flags uint8) bool {
		t.Helper()
		return write(ipv4(me, dst, packet.ProtoTCP, tcpSeg(uint16(sport), 8443, flags)))
	}
	const idp, site, quiet = "198.51.100.10", "198.51.100.20", "198.51.100.30"
	for i, dst := range []string{idp, site, quiet} {
		if !out(dst, 45000+i, packet.FlagSYN) {
			t.Fatalf("flow to %s refused", dst)
		}
	}
	mesh := func(flags uint8) bool {
		t.Helper()
		return write(ipv4(other, me, packet.ProtoTCP, tcpSeg(46000, 22, flags)))
	}
	if !mesh(packet.FlagSYN) {
		t.Fatal("mesh flow refused")
	}

	// A new snapshot that still allows everything cuts nothing.
	setSnapshot(t, fx, "d1", 2, func(s *policy.Snapshot) { s.MeshInbound = ssh })
	sync()
	for i, dst := range []string{idp, site} {
		if !out(dst, 45000+i, packet.FlagACK) {
			t.Fatalf("flow to %s cut without a reason", dst)
		}
	}
	if !mesh(packet.FlagACK) {
		t.Fatal("mesh flow cut without a reason")
	}

	// The restricted snapshot of a required sign-in.
	setSnapshot(t, fx, "d1", 3, func(s *policy.Snapshot) {
		s.Firewall.DefaultAction = policy.ActionBlock
		s.Firewall.Rules = []policy.Rule{
			{ID: "signin:1", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionAllow, Match: policy.Match{CIDRs: []string{idp + "/32"}}},
			{ID: "signin:2", Source: policy.SourceTenant, Priority: 2, Action: policy.ActionAllow, Match: policy.Match{Protocols: []string{"tcp"}, AuthMaxAge: 300}},
		}
	})
	sync()
	if !out(idp, 45000, packet.FlagACK) {
		t.Fatal("the flow to the sign-in page was cut")
	}
	if out(site, 45001, packet.FlagACK) {
		t.Fatal("an open flow that needs a sign-in still passes")
	}
	b, ok := readOne(t, rd)
	var p packet.Packet
	if !ok || packet.Parse(b, &p) != nil || !p.RST() {
		t.Fatal("no reset for the cut flow")
	}
	// The other direction, for a flow on which the device sends nothing.
	ft.in <- ipv4(quiet, me, packet.ProtoTCP, tcpSeg(8443, 45002, packet.FlagACK))
	if _, ok := readOne(t, rd); ok {
		t.Fatal("an open flow still brings data to the device")
	}
	if mesh(packet.FlagACK) {
		t.Fatal("an open mesh flow to the device still passes")
	}

	cut := map[string]string{}
	fx.e.flows.mu.Lock()
	for _, rec := range fx.e.flows.recs {
		if rec.Decision.Action == policy.ActionBlock {
			cut[rec.Flow.DstIP] = rec.Decision.RuleID
		}
	}
	fx.e.flows.mu.Unlock()
	if len(cut) != 3 || cut[site] != "stepup:signin:2" || cut[quiet] != "stepup:signin:2" || cut[me] != RuleMeshDenied {
		t.Fatalf("records of cut flows: %v", cut)
	}
}

// TestPrivateAppFlowFollowsPolicy: an open flow to a private app ends when the device loses it.
func TestPrivateAppFlowFollowsPolicy(t *testing.T) {
	fx := newFixture(t)
	app := []policy.PrivateApp{{ID: "wiki", Domains: []string{"wiki.corp"}, Ports: []policy.PortRange{{From: 443}}, ConnectorGroup: "g"}}
	setSnapshot(t, fx, "d1", 1, func(s *policy.Snapshot) { s.PrivateApps = app })
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d, now := fx.e.reg.get("d1"), time.Now()
	dst := netip.MustParseAddr("100.127.0.9") // the name behind it is forgotten
	cn := &conn{deviceID: "d1", proto: packet.ProtoTCP, local: true, ztna: true, start: now}
	cn.pol.Store(d.compiled.Load())
	setSnapshot(t, fx, "d1", 2, func(s *policy.Snapshot) { s.PrivateApps = app })
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !fx.e.recheck(cn, d, d.compiled.Load(), dst, now) {
		t.Fatal("the flow was cut while the app is still published")
	}
	setSnapshot(t, fx, "d1", 3, func(*policy.Snapshot) {})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if fx.e.recheck(cn, d, d.compiled.Load(), dst, now) {
			t.Fatal("the flow survived the loss of the app")
		}
	}
}

// TestOpenMeshFlowFollowsSourcePolicy: an open flow between devices ends when the snapshot of the
// device that opened it no longer allows it, whichever side sends the next packet.
func TestOpenMeshFlowFollowsSourcePolicy(t *testing.T) {
	for _, reply := range []bool{false, true} {
		fx := newFixture(t)
		grant := func(s *policy.Snapshot) { s.MeshInbound = []policy.MeshGrant{{RuleID: "all", FromAll: true}} }
		sync := func() {
			t.Helper()
			if err := fx.e.syncPeers(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		setSnapshot(t, fx, "src", 1, func(*policy.Snapshot) {})
		setSnapshot(t, fx, "dst", 1, grant)
		sync()
		r := fx.e.reg
		r.mu.Lock()
		src, dst := r.devices["src"], r.devices["dst"]
		for _, d := range []*device{src, dst} {
			if err := r.allocateLocked(d); err != nil {
				t.Fatal(err)
			}
			d.hasPeer = true
		}
		r.mu.Unlock()
		a, b := src.ip4.String(), dst.ip4.String()
		ft := newFakeTUN()
		f := newFilter(ft, fx.e)
		defer f.Close()
		write := func(pkt []byte) bool {
			t.Helper()
			before := ft.nWrites()
			if _, err := f.Write([][]byte{pkt}, 0); err != nil {
				t.Fatal(err)
			}
			return ft.nWrites() > before
		}
		out := func(flags uint8) bool { return write(ipv4(a, b, packet.ProtoTCP, tcpSeg(47000, 22, flags))) }
		back := func(flags uint8) bool { return write(ipv4(b, a, packet.ProtoTCP, tcpSeg(22, 47000, flags))) }
		if !out(packet.FlagSYN) || !back(packet.FlagSYN|packet.FlagACK) {
			t.Fatal("mesh flow refused")
		}
		setSnapshot(t, fx, "src", 2, func(*policy.Snapshot) {})
		sync()
		if !out(packet.FlagACK) || !back(packet.FlagACK) {
			t.Fatal("mesh flow cut without a reason")
		}
		setSnapshot(t, fx, "src", 3, func(s *policy.Snapshot) { s.Firewall.DefaultAction = policy.ActionBlock })
		sync()
		next := out
		if reply {
			next = back
		}
		if next(packet.FlagACK) {
			t.Fatalf("reply=%v: the flow survived the restricted snapshot", reply)
		}
		if out(packet.FlagACK) || back(packet.FlagACK) {
			t.Fatal("the cut flow passes again")
		}
	}
}
