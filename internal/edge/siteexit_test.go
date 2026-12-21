package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/siteexit"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

const sitePublic = "203.0.113.10"

// siteDevice adds a device with a policy of its own to the peer feed.
func siteDevice(t *testing.T, fx *fixture, tenant, id string, offset uint32, mod func(*policy.Snapshot)) {
	t.Helper()
	snap := &policy.Snapshot{
		SchemaVersion: 1, Version: 1, TenantID: tenant, UserID: "u1", DeviceID: id,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		Firewall: policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
		DNS:      policy.DNSPolicy{BlockResponse: "nxdomain"},
	}
	if mod != nil {
		mod(snap)
	}
	env, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	defer fx.cp.mu.Unlock()
	fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{DeviceID: id, TenantID: tenant, Snapshot: *env, TunnelOffset: offset})
}

func siteRules(fallback string) func(*policy.Snapshot) {
	return func(s *policy.Snapshot) {
		s.Forwarding = []policy.ForwardingRule{{
			ID: "via-milan", Match: policy.Match{CIDRs: []string{"203.0.113.0/24", "10.99.0.0/16"}},
			Via: policy.ForwardingTarget{Kind: policy.ForwardingSite, Site: "milan"}, Fallback: fallback,
		}}
	}
}

func opens(site string) func(*policy.Snapshot) {
	return func(s *policy.Snapshot) { s.SiteEgress = site }
}

type siteEnv struct {
	*forwardFilterEnv
	addr map[string]string // device ID -> tunnel address
}

// newSiteEnv has device d1 with a rule through site milan, gw (milan's connector), gw2 (another
// site's), d2 (no site) and gwb (tenant beta, a site with the same ID).
func newSiteEnv(t *testing.T, fallback string) *siteEnv {
	t.Helper()
	fx := newFixtureCfg(t, func(c *Config) { c.AllowPrivate = true })
	siteDevice(t, fx, "acme", "d1", 10, siteRules(fallback))
	siteDevice(t, fx, "acme", "gw", 11, opens("milan"))
	siteDevice(t, fx, "acme", "gw2", 12, opens("rome"))
	siteDevice(t, fx, "acme", "d2", 13, nil)
	siteDevice(t, fx, "beta", "gwb", 14, opens("milan"))
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	env := &siteEnv{addr: map[string]string{}}
	for i, id := range []string{"d1", "gw", "gw2", "d2", "gwb"} {
		ip, _ := addrAt(uint32(10 + i))
		env.addr[id] = ip.String()
		fx.e.reg.mu.Lock()
		fx.e.reg.devices[id].hasPeer = true
		fx.e.reg.mu.Unlock()
	}
	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	t.Cleanup(func() { _ = f.Close() })
	env.forwardFilterEnv = &forwardFilterEnv{t: t, fx: fx, d: fx.e.reg.get("d1"), me: env.addr["d1"], ft: ft, f: f, rd: startReader(f)}
	return env
}

// setLive changes whether a device has a session, and forgets cached site routes.
func (e *siteEnv) setLive(id string, live bool) {
	e.fx.e.reg.mu.Lock()
	e.fx.e.reg.devices[id].hasPeer = live
	e.fx.e.reg.mu.Unlock()
	e.fx.e.sites.mu.Lock()
	clear(e.fx.e.sites.routes)
	e.fx.e.sites.mu.Unlock()
}

func (e *siteEnv) wrap(from string, dir siteexit.Direction, to string, inner []byte) []byte {
	e.t.Helper()
	b, err := siteexit.Wrap(dir, netip.MustParseAddr(e.addr[from]), netip.MustParseAddr(e.addr[to]), inner)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *siteEnv) none(what string) {
	e.t.Helper()
	if b, ok := readOne(e.t, e.rd); ok {
		e.t.Errorf("%s: unexpected packet to a peer: %x", what, b)
	}
}

func TestSiteExitFilter(t *testing.T) {
	syn := func(e *siteEnv, dst string, sport uint16) []byte {
		return ipv4(e.me, dst, packet.ProtoTCP, tcpSeg(sport, 8443, packet.FlagSYN))
	}

	t.Run("wraps out and back", func(t *testing.T) {
		e := newSiteEnv(t, "")
		pkt := syn(e, sitePublic, 40000)
		for range 2 { // the first packet and one of the tracked flow
			if e.write(pkt) {
				t.Fatal("packet reached the kernel")
			}
			b, ok := readOne(t, e.rd)
			if !ok {
				t.Fatal("nothing sent to the connector")
			}
			dir, src, dst, inner, ok := siteexit.Unwrap(b)
			if !ok || dir != siteexit.ToSite || src.String() != e.me || dst.String() != e.addr["gw"] || string(inner) != string(pkt) {
				t.Fatalf("sent %v %v -> %v %x", dir, src, dst, inner)
			}
		}
		back := ipv4(sitePublic, e.me, packet.ProtoTCP, tcpSeg(8443, 40000, packet.FlagSYN|packet.FlagACK))
		for name, b := range map[string][]byte{
			"device that opens no site":  e.wrap("d2", siteexit.FromSite, "d1", back),
			"connector of another site":  e.wrap("gw2", siteexit.FromSite, "d1", back),
			"connector of other tenant":  e.wrap("gwb", siteexit.FromSite, "d1", back),
			"wrong direction":            e.wrap("gw", siteexit.ToSite, "d1", back),
			"flow that does not exist":   e.wrap("gw", siteexit.FromSite, "d1", ipv4(sitePublic, e.me, packet.ProtoTCP, tcpSeg(8443, 41000, packet.FlagACK))),
			"another device's address":   e.wrap("gw", siteexit.FromSite, "d1", ipv4(sitePublic, e.addr["d2"], packet.ProtoTCP, tcpSeg(8443, 40000, packet.FlagACK))),
			"device using the exit port": e.wrap("d1", siteexit.ToSite, "gw", syn(e, sitePublic, 40009)),
		} {
			if e.write(b) {
				t.Errorf("%s: reached the kernel", name)
			}
			e.none(name)
		}
		if e.write(e.wrap("gw", siteexit.FromSite, "d1", back)) {
			t.Error("reply reached the kernel")
		}
		if b, ok := readOne(t, e.rd); !ok || string(b) != string(back) {
			t.Fatalf("reply to the device = %x, want %x", b, back)
		}
		rec := e.fx.e.ct.get(e.flowKey(pkt)).record(time.Now())
		if rec.Egress != "site:milan" || rec.ForwardRule != "via-milan" || rec.BytesIn == 0 || rec.BytesOut == 0 {
			t.Errorf("flow record %+v", rec)
		}
	})

	t.Run("site down", func(t *testing.T) {
		for _, tc := range []struct {
			fallback string
			kernel   bool
		}{{"", false}, {policy.ForwardingFallbackEdge, true}} {
			e := newSiteEnv(t, tc.fallback)
			e.setLive("gw", false)
			pkt := syn(e, sitePublic, 40000)
			if got := e.write(pkt); got != tc.kernel {
				t.Fatalf("fallback %q: to the kernel = %v, want %v", tc.fallback, got, tc.kernel)
			}
			rec := e.fx.e.ct.get(e.flowKey(pkt)).record(time.Now())
			if tc.kernel {
				if rec.Egress != egressEdge || rec.ForwardRule != "via-milan" {
					t.Errorf("record %+v", rec)
				}
				continue
			}
			if rec.Decision.RuleID != "forward-unavailable:via-milan" || rec.Decision.Action != policy.ActionBlock {
				t.Errorf("record %+v", rec)
			}
		}
	})

	t.Run("a running flow never changes exit", func(t *testing.T) {
		e := newSiteEnv(t, policy.ForwardingFallbackEdge)
		pkt := syn(e, sitePublic, 40000)
		e.write(pkt)
		readOne(t, e.rd)
		e.setLive("gw", false)
		if e.write(pkt) {
			t.Error("flow of the site left from the Edge")
		}
		e.none("site down")
	})

	t.Run("not for the site", func(t *testing.T) {
		e := newSiteEnv(t, "")
		if !e.write(syn(e, "10.99.0.1", 40000)) {
			t.Error("private destination did not stay on the Edge")
		}
		if !e.write(syn(e, "192.0.2.77", 40000)) {
			t.Error("destination without a rule did not stay on the Edge")
		}
		if e.write(ipv4(e.me, sitePublic, packet.ProtoICMP, icmpMsg(8, 0, 7))) {
			t.Error("ping left from the Edge although the rule blocks")
		}
	})
}

// TestSiteExitDial opens connections as the inspection proxy and the broker do, against the
// connector's real gateway.
func TestSiteExitDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	e := newSiteEnv(t, "")
	var asked string
	gw, err := siteexit.NewGateway(siteexit.GatewayConfig{
		MTU: 1280, Enabled: func() bool { return true }, Allowed: func(netip.Addr) bool { return true },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			asked = addr
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
		Send: func(pkt []byte) { _, _ = e.f.Write([][]byte{pkt}, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	go func() {
		for b := range e.rd {
			gw.Receive(b)
		}
	}()

	dst := netip.MustParseAddrPort(sitePublic + ":443")
	key := packet.FlowKey{Proto: packet.ProtoTCP, Src: netip.MustParseAddr(e.me), Dst: dst.Addr(), SrcPort: 1000, DstPort: 443}
	e.fx.e.ct.m[key] = &conn{deviceID: "d1", proto: packet.ProtoTCP}
	o := outFlow{d: e.d, c: e.d.compiled.Load(), tenant: "acme", key: key, src: netip.AddrPortFrom(key.Src, 1000), dst: dst, names: []string{"exit.example"}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := e.fx.e.dialOut(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("echo %q, %v", b, err)
	}
	_ = c.Close()
	if asked != dst.String() {
		t.Errorf("connector dialled %s, want %s", asked, dst)
	}
	if rec := e.fx.e.ct.get(key).record(time.Now()); rec.Egress != "site:milan" || rec.ForwardRule != "via-milan" {
		t.Errorf("record %+v", rec)
	}
	if e.ft.nWrites() != 0 {
		t.Error("packets reached the kernel")
	}

	e.setLive("gw", false)
	var fu *forwardUnavailableError
	if _, err := e.fx.e.dialOut(ctx, o); !errors.As(err, &fu) || fu.rule != "via-milan" {
		t.Errorf("site down: %v, want unavailable", err)
	}
}

// TestSiteExitBackbone joins two Edges: the device is on the first, the connector on the second.
func TestSiteExitBackbone(t *testing.T) {
	build := func(id, local string) (*Edge, *Filter, *fakeTUN, *fakeTUN, reader, *bbFilter, chan []byte) {
		fx := newFixture(t)
		siteDevice(t, fx, "acme", "d1", 10, siteRules(""))
		siteDevice(t, fx, "acme", "gw", 11, opens("milan"))
		siteDevice(t, fx, "acme", "d2", 12, nil)
		e, _ := newEdgeWithID(t, fx, id, func(c *Config) { c.BackboneListen = "127.0.0.1:0" })
		if e.bb == nil {
			t.Fatal("no backbone")
		}
		if err := e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.reg.mu.Lock()
		e.reg.devices[local].hasPeer = true
		e.reg.mu.Unlock()
		// The other devices are on the other Edge, over a link that is up.
		var pub [32]byte
		e.bb.mu.Lock()
		e.bb.locations = map[string]string{}
		for _, d := range []string{"d1", "gw", "d2"} {
			if d != local {
				e.bb.locations[d] = "other"
			}
		}
		e.bb.peers = map[string]*backbonePeer{"other": {edgeID: "other", wgPub: pub}}
		e.bb.links = map[string]*backboneLink{"other": {sessionID: "s", up: true, established: e.bb.now(), wgPub: pub}}
		e.bb.mu.Unlock()
		out := make(chan []byte, 16)
		e.sites.setBackbone(func(b []byte) bool { out <- b; return true })
		ft, bft := newFakeTUN(), newFakeTUN()
		f := newFilter(ft, e)
		t.Cleanup(func() { _ = f.Close() })
		return e, f, ft, bft, startReader(f), newBBFilter(bft, e), out
	}
	_, f1, k1, kb1, rd1, bb1, out1 := build("edge-1", "d1")
	_, f2, k2, kb2, rd2, bb2, out2 := build("edge-2", "gw")
	next := func(ch chan []byte, what string) []byte {
		t.Helper()
		select {
		case b := <-ch:
			return b
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: nothing sent", what)
			return nil
		}
	}
	write := func(w interface {
		Write([][]byte, int) (int, error)
	}, b []byte) {
		t.Helper()
		if _, err := w.Write([][]byte{b}, 0); err != nil {
			t.Fatal(err)
		}
	}
	d1, _ := addrAt(10)
	gw, _ := addrAt(11)
	d2, _ := addrAt(12)

	syn := ipv4(d1.String(), sitePublic, packet.ProtoTCP, tcpSeg(40000, 8443, packet.FlagSYN))
	write(f1, syn)
	write(bb2, next(out1, "edge-1 to edge-2"))
	b, ok := readOne(t, rd2)
	if _, _, _, inner, uok := siteexit.Unwrap(b); !ok || !uok || string(inner) != string(syn) {
		t.Fatalf("connector got %x", b)
	}

	back := ipv4(sitePublic, d1.String(), packet.ProtoTCP, tcpSeg(8443, 40000, packet.FlagSYN|packet.FlagACK))
	wrapped, _ := siteexit.Wrap(siteexit.FromSite, gw, d1, back)
	write(f2, wrapped)
	write(bb1, next(out2, "edge-2 to edge-1"))
	if b, ok := readOne(t, rd1); !ok || string(b) != string(back) {
		t.Fatalf("device got %x, want %x", b, back)
	}

	forged, _ := siteexit.Wrap(siteexit.FromSite, d2, d1, back)
	write(bb1, forged)
	if b, ok := readOne(t, rd1); ok {
		t.Errorf("reply from a device that opens no site delivered: %x", b)
	}
	if n := k1.nWrites() + k2.nWrites() + kb1.nWrites() + kb2.nWrites(); n != 0 {
		t.Errorf("%d packets reached a kernel", n)
	}
}
