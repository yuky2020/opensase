package edge

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/peek/peektest"
	"github.com/yuky2020/opensase/pkg/policy"
)

// riskDB is the category list plus newly-registered and the unknown (known set) category,
// built the way the Control Plane builds them.
func riskDB(t *testing.T) *categories.DB {
	t.Helper()
	base := testCategories(t)
	nrd, err := categories.NewCategory("newly-registered", "Newly registered domains", "black", []string{"fresh-scam.example"})
	if err != nil {
		t.Fatal(err)
	}
	db := base.With(nrd)
	popular := categories.HashDomains([]string{"popular.example", "cdn-popular.example"})
	return db.With(categories.BuildKnown(db, popular))
}

func riskCompiled(t *testing.T, mut func(*policy.Snapshot)) *policy.Compiled {
	t.Helper()
	s := &policy.Snapshot{SchemaVersion: 1, TenantID: "acme", DeviceID: "d1",
		Firewall:   policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
		Categories: []string{"newly-registered", "unknown"}}
	if mut != nil {
		mut(s)
	}
	c, err := policy.Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestCategoryForUnknown: unknown applies to random names, not to popular ones (and their
// subdomains), private app names, forwarder zones, CNAME targets or DNS allow domains;
// newly-registered still applies to a CNAME target.
func TestCategoryForUnknown(t *testing.T) {
	fx := newFixture(t)
	fx.e.cats.Store(&catSet{db: riskDB(t), names: []string{"newly-registered", "unknown"}})
	c := riskCompiled(t, func(s *policy.Snapshot) {
		s.PrivateApps = []policy.PrivateApp{{ID: "wiki", Domains: []string{"*.wiki.acme-corp.example"}, Ports: []policy.PortRange{{From: 443}}}}
		s.DNS.Forwarders = []policy.DNSForwarder{{Zone: "corp.acme-corp.example", Servers: []string{"10.0.0.53"}}}
		s.DNS.AllowDomains = []string{"partner-portal.example"}
	})
	d := &device{id: "d1"}
	d.ztna.Store(newZTNAView("acme", c))
	tests := []struct {
		name     string
		viaCNAME bool
		want     string
	}{
		{"random-xyz.example", false, "unknown"},
		{"www.popular.example", false, ""},
		{"popular.example", false, ""},
		{"fresh-scam.example", false, "newly-registered"},
		{"docs.wiki.acme-corp.example", false, ""},
		{"host1.corp.acme-corp.example", false, ""},
		{"partner-portal.example", false, ""},
		{"edge-123.unknown-cdn.example", true, ""},
		{"fresh-scam.example", true, "newly-registered"},
		{"casino.example", true, "gambling-not-wanted"}, // not in the policy: no category
	}
	for _, tc := range tests {
		got, ok := fx.e.categoryFor(c, d, tc.name, tc.viaCNAME)
		want := tc.want
		if want == "gambling-not-wanted" {
			want = ""
		}
		if got != want || ok != (want != "") {
			t.Errorf("categoryFor(%s, cname=%v) = %q %v, want %q", tc.name, tc.viaCNAME, got, ok, want)
		}
	}
	// Without the category data, nothing is unknown (fail open, like other categories).
	fx.e.cats.Store(nil)
	if cat, ok := fx.e.categoryFor(c, d, "random-xyz.example", false); ok {
		t.Errorf("unknown without data: %s", cat)
	}
}

// TestDNSUnknownCNAME: through the Edge resolver, a random name is blocked as unknown, a
// popular name whose CNAME points to an unknown CDN host resolves, and a CNAME into a
// newly registered domain is blocked.
func TestDNSUnknownCNAME(t *testing.T) {
	fx := newFixture(t)
	fx.cats = []string{"newly-registered", "unknown"}
	fx.setPeer("d1", 1)
	_ = fx.e.syncPeers(context.Background())
	fx.cp.mu.Lock()
	fx.cp.categories = riskDB(t)
	fx.cp.mu.Unlock()
	if err := fx.e.syncCategories(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	r := fx.e.reg
	r.mu.Lock()
	d.offset, d.ip4, d.ip6 = 2, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fd7a:5a5e::2")
	r.reindexLocked()
	r.mu.Unlock()
	upstream := startDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		cname := map[string]string{"www.popular.example.": "edge-7.unknown-cdn.example.", "promo.popular.example.": "fresh-scam.example."}
		if tgt, ok := cname[q.Name]; ok {
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: tgt})
		}
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 7)})
		_ = w.WriteMsg(m)
	}))
	edgeDNS := startDNS(t, newResolver(fx.e, upstream))
	for name, want := range map[string]int{
		"random-xyz.example.":    dns.RcodeNameError,
		"www.popular.example.":   dns.RcodeSuccess,
		"promo.popular.example.": dns.RcodeNameError,
		"popular.example.":       dns.RcodeSuccess,
	} {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		resp, err := dns.Exchange(m, edgeDNS)
		if err != nil || resp.Rcode != want {
			t.Errorf("%s: %v rcode %v want %d", name, err, resp, want)
		}
	}
}

// udpPayload is a UDP header and payload.
func udpPayload(sport, dport uint16, payload []byte) []byte {
	u := udpDgram(sport, dport)
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	return append(u[:8], payload...)
}

// destFixture is an Edge with the risk categories plus "malware" (with an IP entry) loaded,
// a device d1 whose policy blocks cats, and a packet filter.
func destFixture(t *testing.T, cats []string, rules ...policy.Rule) (*fixture, string, func([]byte) bool, func(string) bool) {
	t.Helper()
	fx := newFixtureCfg(t, func(c *Config) { c.AllowPrivate = true })
	fx.cats = cats
	fx.rules = rules
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	mal, err := categories.NewCategory("malware", "Malware", "black", []string{"198.51.100.66", "bad-host.example"})
	if err != nil {
		t.Fatal(err)
	}
	db := riskDB(t).With(mal)
	fx.e.cats.Store(&catSet{db: db, names: cats})
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()
	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	_ = startReader(f)
	t.Cleanup(func() { _ = f.Close() })
	write := func(pkt []byte) bool {
		t.Helper()
		before := ft.nWrites()
		if _, err := f.Write([][]byte{pkt}, 0); err != nil {
			t.Fatal(err)
		}
		return ft.nWrites() > before
	}
	recorded := func(rule string) bool {
		recs := fx.e.ct.sweep(time.Now().Add(time.Hour), fx.e.owner)
		fx.e.flows.mu.Lock()
		recs = append(recs, fx.e.flows.recs...)
		fx.e.flows.mu.Unlock()
		for _, r := range recs {
			if r.Decision.RuleID == rule && r.Decision.Action == policy.ActionBlock {
				return true
			}
		}
		return false
	}
	return fx, d.ip4.String(), write, recorded
}

// TestFilterDestinationCategories: category outcomes apply to the destination of every flow,
// not only to DNS (design 2026-12-15): the QUIC server name, the name the device resolved,
// IP entries, and nameless web flows to public addresses as unknown.
func TestFilterDestinationCategories(t *testing.T) {
	fx, me, write, recorded := destFixture(t, []string{"gambling", "malware", "unknown"})
	now := time.Now()
	fx.e.snoop.add("d1", netip.MustParseAddr("198.51.100.30"), "casino.example", time.Hour, now)
	fx.e.snoop.add("d1", netip.MustParseAddr("198.51.100.31"), "lucky.example", time.Hour, now)
	fx.e.snoop.add("d1", netip.MustParseAddr("198.51.100.32"), "www.popular.example", time.Hour, now)
	dcid := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	quic := func(sni string) []byte {
		return peektest.SealInitial(t, peektest.V1, dcid, 0, peektest.CryptoFrame(0, peektest.ClientHello(t, sni)), true)
	}

	// QUIC: the server name in the Initial decides, without TLS inspection.
	if write(ipv4(me, "198.51.100.20", packet.ProtoUDP, udpPayload(41000, 443, quic("www.casino.example")))) {
		t.Error("QUIC to a blocked server name passed")
	}
	if !recorded("cat:gambling") {
		t.Error("no cat:gambling record for the QUIC flow")
	}
	if !write(ipv4(me, "198.51.100.21", packet.ProtoUDP, udpPayload(41001, 443, quic("www.popular.example")))) {
		t.Error("QUIC to a popular server name dropped")
	}
	// QUIC split over two datagrams: the first passes, the one completing the name decides.
	ch := peektest.ClientHello(t, "lucky.example")
	half := len(ch) / 2
	if !write(ipv4(me, "198.51.100.22", packet.ProtoUDP, udpPayload(41002, 443, peektest.SealInitial(t, peektest.V1, dcid, 0, peektest.CryptoFrame(0, ch[:half]), true)))) {
		t.Error("first QUIC datagram dropped")
	}
	if write(ipv4(me, "198.51.100.22", packet.ProtoUDP, udpPayload(41002, 443, peektest.SealInitial(t, peektest.V1, dcid, 1, peektest.CryptoFrame(half, ch[half:]), true)))) {
		t.Error("datagram completing a blocked QUIC name passed")
	}
	// Other protocols and ports: the name the device resolved.
	if write(ipv4(me, "198.51.100.30", packet.ProtoUDP, udpDgram(41003, 5000))) {
		t.Error("UDP 5000 to a resolved blocked name passed")
	}
	if write(ipv4(me, "198.51.100.31", packet.ProtoTCP, tcpSeg(41004, 8443, packet.FlagSYN))) {
		t.Error("TCP 8443 to a resolved blocked name passed")
	}
	if !write(ipv4(me, "198.51.100.32", packet.ProtoUDP, udpDgram(41005, 5000))) {
		t.Error("UDP 5000 to a resolved popular name dropped")
	}
	// IP entries of a blocked category, on any port.
	if write(ipv4(me, "198.51.100.66", packet.ProtoTCP, tcpSeg(41006, 22, packet.FlagSYN))) {
		t.Error("TCP 22 to a blocked IP entry passed")
	}
	if !recorded("cat:malware") {
		t.Error("no cat:malware record")
	}
	// Nameless web flow to a public address: unknown. The SYN passes; nameless data does not.
	if !write(ipv4(me, "198.51.100.40", packet.ProtoTCP, tcpSeg(41007, 443, packet.FlagSYN))) {
		t.Fatal("SYN 443 dropped")
	}
	if write(ipv4(me, "198.51.100.40", packet.ProtoTCP, tcpData(41007, 443, 1001, []byte("\x00\x01no name here\r\n\r\n")))) {
		t.Error("nameless data on 443 to a never-resolved public address passed")
	}
	if !recorded("cat:unknown") {
		t.Error("no cat:unknown record")
	}
	// QUIC that is not readable (not an Initial) to a never-resolved address: nameless.
	if write(ipv4(me, "198.51.100.41", packet.ProtoUDP, udpPayload(41008, 443, bytes.Repeat([]byte{0x41}, 1200)))) {
		t.Error("unreadable UDP 443 to a never-resolved public address passed")
	}
	// Nameless on other ports: no category (calls, games, peer to peer).
	if !write(ipv4(me, "198.51.100.42", packet.ProtoUDP, udpDgram(41009, 3478))) {
		t.Error("UDP 3478 to a never-resolved address dropped")
	}
	// Private addresses are never nameless-unknown.
	if !write(ipv4(me, "10.1.2.3", packet.ProtoTCP, tcpSeg(41010, 443, packet.FlagSYN))) {
		t.Fatal("SYN 443 to a private address dropped")
	}
	if !write(ipv4(me, "10.1.2.3", packet.ProtoTCP, tcpData(41010, 443, 1001, []byte("\x00\x01no name here\r\n\r\n")))) {
		t.Error("nameless data to a private address dropped")
	}
	// A TLS server name in the popular set passes on a never-resolved address.
	if !write(ipv4(me, "198.51.100.43", packet.ProtoTCP, tcpSeg(41011, 443, packet.FlagSYN))) {
		t.Fatal("SYN 443 dropped")
	}
	if !write(ipv4(me, "198.51.100.43", packet.ProtoTCP, tcpData(41011, 443, 1001, clientHello(t, "www.popular.example")))) {
		t.Error("TLS to a popular name dropped")
	}
}

// TestFilterNamelessWithoutUnknown: without unknown in the policy, nameless flows pass.
func TestFilterNamelessWithoutUnknown(t *testing.T) {
	_, me, write, _ := destFixture(t, []string{"gambling"})
	if !write(ipv4(me, "198.51.100.40", packet.ProtoTCP, tcpSeg(42000, 443, packet.FlagSYN))) {
		t.Fatal("SYN 443 dropped")
	}
	if !write(ipv4(me, "198.51.100.40", packet.ProtoTCP, tcpData(42000, 443, 1001, []byte("\x00\x01no name here\r\n\r\n")))) {
		t.Error("nameless data dropped without unknown in the policy")
	}
	if !write(ipv4(me, "198.51.100.41", packet.ProtoUDP, udpPayload(42001, 443, bytes.Repeat([]byte{0x41}, 1200)))) {
		t.Error("unreadable UDP 443 dropped without unknown in the policy")
	}
}

// TestFilterNamelessAddressRule: an admin allow rule for the destination addresses exempts a
// nameless web flow from unknown; a rule that allows by port only does not.
func TestFilterNamelessAddressRule(t *testing.T) {
	_, me, write, _ := destFixture(t, []string{"unknown"},
		policy.Rule{ID: "voip-servers", Source: policy.SourceTenant, Priority: 0, Action: policy.ActionAllow, Match: policy.Match{CIDRs: []string{"198.51.100.128/25"}}},
		policy.Rule{ID: "https", Source: policy.SourceTenant, Priority: 0, Action: policy.ActionAllow, Match: policy.Match{Protocols: []string{"tcp"}, Ports: []policy.PortRange{{From: 443}}}})
	nameless := []byte("\x00\x01no name here\r\n\r\n")
	if !write(ipv4(me, "198.51.100.200", packet.ProtoTCP, tcpSeg(43000, 443, packet.FlagSYN))) {
		t.Fatal("SYN dropped")
	}
	if !write(ipv4(me, "198.51.100.200", packet.ProtoTCP, tcpData(43000, 443, 1001, nameless))) {
		t.Error("nameless data to an address the admin allowed dropped")
	}
	if !write(ipv4(me, "198.51.100.200", packet.ProtoUDP, udpPayload(43001, 443, bytes.Repeat([]byte{0x41}, 1200)))) {
		t.Error("unreadable UDP 443 to an address the admin allowed dropped")
	}
	if !write(ipv4(me, "198.51.100.40", packet.ProtoTCP, tcpSeg(43002, 443, packet.FlagSYN))) {
		t.Fatal("SYN dropped")
	}
	if write(ipv4(me, "198.51.100.40", packet.ProtoTCP, tcpData(43002, 443, 1001, nameless))) {
		t.Error("nameless data allowed by a port-only rule passed")
	}
}
