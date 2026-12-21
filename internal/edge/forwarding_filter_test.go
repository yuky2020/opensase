package edge

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

type forwardFilterEnv struct {
	t  *testing.T
	fx *fixture
	d  *device
	me string
	ft *fakeTUN
	f  *Filter
	rd reader
}

func newForwardFilterEnv(t *testing.T, mod func(*Config), setup func(*fixture)) *forwardFilterEnv {
	t.Helper()
	fx := newFixtureCfg(t, mod)
	if setup != nil {
		setup(fx)
	}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatalf("syncPeers: %v", err)
	}
	d := fx.e.reg.get("d1")
	if d == nil {
		t.Fatal("device d1 not registered")
	}
	fx.e.reg.mu.Lock()
	if err := fx.e.reg.allocateLocked(d); err != nil {
		fx.e.reg.mu.Unlock()
		t.Fatalf("allocateLocked: %v", err)
	}
	me := d.ip4.String()
	fx.e.reg.mu.Unlock()

	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	t.Cleanup(func() { _ = f.Close() })
	return &forwardFilterEnv{
		t:  t,
		fx: fx,
		d:  d,
		me: me,
		ft: ft,
		f:  f,
		rd: startReader(f),
	}
}

func (e *forwardFilterEnv) write(pkt []byte) bool {
	e.t.Helper()
	before := e.ft.nWrites()
	if _, err := e.f.Write([][]byte{pkt}, 0); err != nil {
		e.t.Fatalf("filter.Write: %v", err)
	}
	return e.ft.nWrites() > before
}

func (e *forwardFilterEnv) records() []api.FlowRecord {
	e.fx.e.flows.mu.Lock()
	defer e.fx.e.flows.mu.Unlock()
	return append([]api.FlowRecord(nil), e.fx.e.flows.recs...)
}

func (e *forwardFilterEnv) flowKey(pkt []byte) packet.FlowKey {
	e.t.Helper()
	var p packet.Packet
	if err := packet.Parse(pkt, &p); err != nil {
		e.t.Fatalf("packet.Parse: %v", err)
	}
	return p.FlowKey()
}

func TestSynthMapReal(t *testing.T) {
	now := time.Now()
	v4a := netip.MustParseAddr("198.51.100.10")
	v4b := netip.MustParseAddr("198.51.100.20")
	v6a := netip.MustParseAddr("2001:db8::10")
	v6b := netip.MustParseAddr("2001:db8::20")

	t.Run("same synthetic address as assign", func(t *testing.T) {
		m := newSynthMap(SyntheticPrefix, 16, time.Hour)

		ip1, err := m.assign("acme", "app.saas.example", now)
		if err != nil {
			t.Fatalf("assign: %v", err)
		}
		ip2, err := m.assignReal("acme", "app.saas.example", v4a, now)
		if err != nil {
			t.Fatalf("assignReal: %v", err)
		}
		if ip2 != ip1 {
			t.Fatalf("assignReal = %v, want same synthetic address %v as assign", ip2, ip1)
		}

		ip3, err := m.assignReal("acme", "other.saas.example", v4a, now)
		if err != nil {
			t.Fatalf("assignReal(other): %v", err)
		}
		ip4, err := m.assign("acme", "other.saas.example", now)
		if err != nil {
			t.Fatalf("assign(other): %v", err)
		}
		if ip4 != ip3 {
			t.Fatalf("assign = %v, want same synthetic address %v as assignReal", ip4, ip3)
		}
	})

	t.Run("families kept apart and replaced independently", func(t *testing.T) {
		m := newSynthMap(SyntheticPrefix, 16, time.Hour)

		ip, err := m.assignReal("acme", "dual.saas.example", v4a, now)
		if err != nil {
			t.Fatalf("assignReal v4a: %v", err)
		}
		ip6, err := m.assignReal("acme", "dual.saas.example", v6a, now)
		if err != nil {
			t.Fatalf("assignReal v6a: %v", err)
		}
		if ip6 != ip {
			t.Fatalf("assignReal v6a = %v, want %v", ip6, ip)
		}

		check := func(step string, want4, want6 netip.Addr) {
			t.Helper()
			tn, name, got4, ok4 := m.lookupReal(ip, false, now)
			if !ok4 || tn != "acme" || name != "dual.saas.example" || got4 != want4 {
				t.Errorf("%s: lookupReal(v4) = (%q, %q, %v, %v), want (acme, dual.saas.example, %v, true)", step, tn, name, got4, ok4, want4)
			}
			tn, name, got6, ok6 := m.lookupReal(ip, true, now)
			if !ok6 || tn != "acme" || name != "dual.saas.example" || got6 != want6 {
				t.Errorf("%s: lookupReal(v6) = (%q, %q, %v, %v), want (acme, dual.saas.example, %v, true)", step, tn, name, got6, ok6, want6)
			}
		}

		check("initial", v4a, v6a)

		if got, err := m.assignReal("acme", "dual.saas.example", v4b, now); err != nil || got != ip {
			t.Fatalf("assignReal v4b = (%v, %v), want (%v, nil)", got, err, ip)
		}
		check("after replacing ipv4", v4b, v6a)

		if got, err := m.assignReal("acme", "dual.saas.example", v6b, now); err != nil || got != ip {
			t.Fatalf("assignReal v6b = (%v, %v), want (%v, nil)", got, err, ip)
		}
		check("after replacing ipv6", v4b, v6b)
	})

	t.Run("private app and missing family", func(t *testing.T) {
		m := newSynthMap(SyntheticPrefix, 16, time.Hour)

		privIP, err := m.assign("acme", "intranet.acme.internal", now)
		if err != nil {
			t.Fatalf("assign private app: %v", err)
		}
		v4OnlyIP, err := m.assignReal("acme", "v4only.saas.example", v4a, now)
		if err != nil {
			t.Fatalf("assignReal v4only: %v", err)
		}
		v6OnlyIP, err := m.assignReal("acme", "v6only.saas.example", v6a, now)
		if err != nil {
			t.Fatalf("assignReal v6only: %v", err)
		}

		tests := []struct {
			name     string
			ip       netip.Addr
			v6       bool
			wantOK   bool
			wantAddr netip.Addr
		}{
			{"private app v4", privIP, false, false, netip.Addr{}},
			{"private app v6", privIP, true, false, netip.Addr{}},
			{"v4-only lookup v4", v4OnlyIP, false, true, v4a},
			{"v4-only missing v6", v4OnlyIP, true, false, netip.Addr{}},
			{"v6-only missing v4", v6OnlyIP, false, false, netip.Addr{}},
			{"v6-only lookup v6", v6OnlyIP, true, true, v6a},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				_, _, orig, ok := m.lookupReal(tc.ip, tc.v6, now)
				if ok != tc.wantOK || (tc.wantOK && orig != tc.wantAddr) {
					t.Errorf("lookupReal(%v, v6=%v) = (%v, %v), want (%v, %v)", tc.ip, tc.v6, orig, ok, tc.wantAddr, tc.wantOK)
				}
			})
		}
	})
}

func TestSteerAnswer(t *testing.T) {
	fx := newFixture(t)
	fx.e.ipv6 = false
	fx.forwarding = []policy.ForwardingRule{
		{
			ID:       "edge-direct",
			Priority: 10,
			Match:    policy.Match{Domains: []string{"direct.saas.example"}},
			Via:      policy.ForwardingTarget{Kind: policy.ForwardingEdge},
		},
		{
			ID:       "fwd-saas",
			Priority: 20,
			Match:    policy.Match{Domains: []string{"*.saas.example", "*.doubleclick.net"}},
			Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc"},
		},
	}
	fx.apps = []policy.PrivateApp{
		{
			ID:             "priv-app",
			Name:           "Private App",
			Domains:        []string{"private.saas.example"},
			Ports:          []policy.PortRange{{From: 443}},
			ConnectorGroup: "dc",
		},
	}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatalf("syncPeers: %v", err)
	}

	r := fx.e.reg
	r.mu.Lock()
	d := r.devices["d1"]
	if d == nil {
		r.mu.Unlock()
		t.Fatal("device d1 not registered")
	}
	d.offset, d.ip4, d.ip6 = 2, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fd7a:5a5e::2")
	r.reindexLocked()
	r.mu.Unlock()

	fwdIP := netip.MustParseAddr("198.51.100.10")
	plainIP := netip.MustParseAddr("198.51.100.20")
	directIP := netip.MustParseAddr("198.51.100.21")

	upstream := startDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		switch q.Name {
		case "nx.saas.example.":
			m.SetRcode(req, dns.RcodeNameError)
		case "cloak.saas.example.":
			m.Answer = append(m.Answer,
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
					Target: "x.doubleclick.net.",
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "x.doubleclick.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.IPv4(198, 51, 100, 99),
				},
			)
		case "app.saas.example.":
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   fwdIP.AsSlice(),
				})
			case dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
					AAAA: net.ParseIP("2001:db8::10"),
				})
				m.Extra = append(m.Extra, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   fwdIP.AsSlice(),
				})
			case dns.TypeHTTPS:
				m.Answer = append(m.Answer, &dns.HTTPS{
					SVCB: dns.SVCB{
						Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
						Priority: 1,
						Target:   ".",
						Value: []dns.SVCBKeyValue{
							&dns.SVCBAlpn{Alpn: []string{"h2"}},
							&dns.SVCBIPv4Hint{Hint: []net.IP{net.IP(fwdIP.AsSlice())}},
						},
					},
				})
				m.Extra = append(m.Extra,
					&dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   fwdIP.AsSlice(),
					},
					&dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
						AAAA: net.ParseIP("2001:db8::10"),
					},
				)
			case dns.TypeSVCB:
				m.Answer = append(m.Answer, &dns.SVCB{
					Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
					Priority: 1,
					Target:   ".",
					Value: []dns.SVCBKeyValue{
						&dns.SVCBAlpn{Alpn: []string{"h2"}},
						&dns.SVCBIPv4Hint{Hint: []net.IP{net.IP(fwdIP.AsSlice())}},
					},
				})
				m.Extra = append(m.Extra, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   fwdIP.AsSlice(),
				})
			}
		case "plain.example.":
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   plainIP.AsSlice(),
			})
		case "direct.saas.example.":
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   directIP.AsSlice(),
			})
		default:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(198, 51, 100, 88),
			})
		}
		_ = w.WriteMsg(m)
	}))
	edgeDNS := startDNS(t, newResolver(fx.e, upstream))

	client := &dns.Client{Timeout: 2 * time.Second}
	ask := func(t *testing.T, name string, qt uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(name, qt)
		resp, _, err := client.Exchange(m, edgeDNS)
		if err != nil {
			t.Fatalf("query %s %s: %v", name, dns.TypeToString[qt], err)
		}
		return resp
	}
	records := func() []api.FlowRecord {
		fx.e.flows.mu.Lock()
		defer fx.e.flows.mu.Unlock()
		return append([]api.FlowRecord(nil), fx.e.flows.recs...)
	}

	t.Run("forwarded A returns synthetic address", func(t *testing.T) {
		resp := ask(t, "app.saas.example.", dns.TypeA)
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("A answer: rcode=%s answer=%v", dns.RcodeToString[resp.Rcode], resp.Answer)
		}
		a, ok := resp.Answer[0].(*dns.A)
		if !ok {
			t.Fatalf("answer[0] type = %T, want *dns.A", resp.Answer[0])
		}
		gotIP, ok := netip.AddrFromSlice(a.A.To4())
		if !ok || !SyntheticPrefix.Contains(gotIP) {
			t.Fatalf("A = %v, want inside %s", gotIP, SyntheticPrefix)
		}
		if a.Hdr.Ttl != synthTTL {
			t.Errorf("TTL = %d, want %d", a.Hdr.Ttl, synthTTL)
		}
		tn, name, orig, ok := fx.e.synth.lookupReal(gotIP, false, time.Now())
		if !ok || tn != "acme" || name != "app.saas.example" || orig != fwdIP {
			t.Fatalf("lookupReal(%v) = (%q, %q, %v, %v), want (acme, app.saas.example, %v, true)", gotIP, tn, name, orig, ok, fwdIP)
		}
	})

	t.Run("suppressed address-bearing types", func(t *testing.T) {
		tests := []struct {
			name  string
			qtype uint16
		}{
			{"AAAA without ipv6", dns.TypeAAAA},
			{"HTTPS with ipv4hint", dns.TypeHTTPS},
			{"SVCB", dns.TypeSVCB},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				resp := ask(t, "app.saas.example.", tc.qtype)
				if resp.Rcode != dns.RcodeSuccess {
					t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
				}
				if len(resp.Answer) != 0 {
					t.Errorf("answers = %v, want empty", resp.Answer)
				}
				for _, rr := range resp.Extra {
					switch rr.(type) {
					case *dns.A, *dns.AAAA, *dns.HTTPS, *dns.SVCB:
						t.Errorf("unexpected address record in Extra: %v", rr)
					}
				}
			})
		}
	})

	t.Run("nxdomain stays nxdomain", func(t *testing.T) {
		resp := ask(t, "nx.saas.example.", dns.TypeA)
		if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
			t.Fatalf("nxdomain: rcode=%s answer=%v", dns.RcodeToString[resp.Rcode], resp.Answer)
		}
	})

	t.Run("dns policy blocks", func(t *testing.T) {
		tests := []struct {
			name     string
			qname    string
			wantRule string
		}{
			{"blocked name matching forwarding rule", "ads.doubleclick.net.", "dns:ads"},
			{"forwarded name cname to blocked name", "cloak.saas.example.", "dns:ads"},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				before := len(records())
				resp := ask(t, tc.qname, dns.TypeA)
				if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
					t.Fatalf("blocked query: rcode=%s answer=%v", dns.RcodeToString[resp.Rcode], resp.Answer)
				}
				recs := records()
				if len(recs) != before+1 {
					t.Fatalf("flow records = %d, want %d", len(recs), before+1)
				}
				rec := recs[before]
				if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != tc.wantRule || rec.Decision.Layer != "dns" || rec.Flow.Domain != normalize(tc.qname) {
					t.Errorf("block record = %+v %+v, want block %s/dns domain=%s", rec.Flow, rec.Decision, tc.wantRule, normalize(tc.qname))
				}
			})
		}
	})

	t.Run("unsteered names get upstream address", func(t *testing.T) {
		tests := []struct {
			name   string
			qname  string
			wantIP netip.Addr
		}{
			{"no matching rule", "plain.example.", plainIP},
			{"covered by earlier edge rule", "direct.saas.example.", directIP},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				resp := ask(t, tc.qname, dns.TypeA)
				if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
					t.Fatalf("rcode=%s answer=%v", dns.RcodeToString[resp.Rcode], resp.Answer)
				}
				a, ok := resp.Answer[0].(*dns.A)
				if !ok {
					t.Fatalf("answer[0] type = %T, want *dns.A", resp.Answer[0])
				}
				gotIP, ok := netip.AddrFromSlice(a.A.To4())
				if !ok || gotIP != tc.wantIP {
					t.Errorf("A = %v, want upstream %v", gotIP, tc.wantIP)
				}
				if SyntheticPrefix.Contains(gotIP) {
					t.Errorf("unsteered name got synthetic address %v", gotIP)
				}
			})
		}
	})

	t.Run("private app under same name has no real address", func(t *testing.T) {
		resp := ask(t, "private.saas.example.", dns.TypeA)
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("rcode=%s answer=%v", dns.RcodeToString[resp.Rcode], resp.Answer)
		}
		a, ok := resp.Answer[0].(*dns.A)
		if !ok {
			t.Fatalf("answer[0] type = %T, want *dns.A", resp.Answer[0])
		}
		gotIP, ok := netip.AddrFromSlice(a.A.To4())
		if !ok || !SyntheticPrefix.Contains(gotIP) || a.Hdr.Ttl != synthTTL {
			t.Fatalf("private app A = %v ttl=%d, want synthetic ttl=%d", gotIP, a.Hdr.Ttl, synthTTL)
		}
		if tn, name, ok := fx.e.synth.lookup(gotIP, time.Now()); !ok || tn != "acme" || name != "private.saas.example" {
			t.Fatalf("lookup(%v) = (%q, %q, %v), want (acme, private.saas.example, true)", gotIP, tn, name, ok)
		}
		if _, _, orig, ok := fx.e.synth.lookupReal(gotIP, false, time.Now()); ok {
			t.Errorf("lookupReal(v4) = (%v, true), want false for private app", orig)
		}
		if _, _, orig, ok := fx.e.synth.lookupReal(gotIP, true, time.Now()); ok {
			t.Errorf("lookupReal(v6) = (%v, true), want false for private app", orig)
		}
	})
}

func TestFilterSteered(t *testing.T) {
	saasRule := policy.ForwardingRule{
		ID:       "fwd-saas",
		Priority: 10,
		Match:    policy.Match{Domains: []string{"*.saas.example"}},
		Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc"},
	}

	t.Run("tcp syn tracked with real address and domain", func(t *testing.T) {
		env := newForwardFilterEnv(t, nil, func(fx *fixture) {
			fx.forwarding = []policy.ForwardingRule{saasRule}
		})
		realIP := netip.MustParseAddr("192.0.2.50")
		synthIP, err := env.fx.e.synth.assignReal("acme", "app.saas.example", realIP, time.Now())
		if err != nil {
			t.Fatalf("assignReal: %v", err)
		}
		pkt := ipv4(env.me, synthIP.String(), packet.ProtoTCP, tcpSeg(41000, 443, packet.FlagSYN))
		if !env.write(pkt) {
			t.Fatal("steered TCP SYN dropped")
		}
		cn := env.fx.e.ct.get(env.flowKey(pkt))
		if cn == nil {
			t.Fatal("steered flow not tracked in conntrack")
		}
		rec := cn.record(time.Now())
		if rec.Flow.DstIP != realIP.String() || rec.Flow.Domain != "app.saas.example" {
			t.Errorf("tracked flow = %+v, want DstIP=%s Domain=app.saas.example", rec.Flow, realIP)
		}
	})

	t.Run("blocked by tenant cidr, name and country rules", func(t *testing.T) {
		env := newForwardFilterEnv(t, nil, func(fx *fixture) {
			fx.e.cp = &fakeGeoCP{fakeCP: fx.cp, geoDB: testGeoDB(t)}
			fx.rules = []policy.Rule{
				{
					ID:       "block-cidr",
					Source:   policy.SourceTenant,
					Priority: 10,
					Action:   policy.ActionBlock,
					Log:      true,
					Match:    policy.Match{CIDRs: []string{"192.0.2.128/25"}},
				},
				{
					ID:       "block-name",
					Source:   policy.SourceTenant,
					Priority: 11,
					Action:   policy.ActionBlock,
					Log:      true,
					Match:    policy.Match{Domains: []string{"blocked.saas.example"}},
				},
				{
					ID:       "block-ru",
					Source:   policy.SourceTenant,
					Priority: 12,
					Action:   policy.ActionBlock,
					Log:      true,
					Match:    policy.Match{Countries: []string{"RU"}},
				},
			}
			fx.forwarding = []policy.ForwardingRule{saasRule}
		})
		if err := env.fx.e.syncGeo(context.Background(), time.Now()); err != nil {
			t.Fatalf("syncGeo: %v", err)
		}

		tests := []struct {
			name        string
			domain      string
			realIP      string
			snoopDirect bool
			sportSteer  uint16
			sportDirect uint16
			wantRule    string
			wantLayer   string
		}{
			{
				name:        "cidr of real address",
				domain:      "cidr.saas.example",
				realIP:      "192.0.2.200",
				sportSteer:  41010,
				sportDirect: 41011,
				wantRule:    "block-cidr",
				wantLayer:   policy.LayerTenant,
			},
			{
				name:        "rule on name",
				domain:      "blocked.saas.example",
				realIP:      "192.0.2.51",
				snoopDirect: true,
				sportSteer:  41012,
				sportDirect: 41013,
				wantRule:    "block-name",
				wantLayer:   policy.LayerTenant,
			},
			{
				name:        "country of real address",
				domain:      "ru.saas.example",
				realIP:      "198.51.100.20",
				sportSteer:  41014,
				sportDirect: 41015,
				wantRule:    "block-ru",
				wantLayer:   policy.LayerTenant,
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				real := netip.MustParseAddr(tc.realIP)
				synthIP, err := env.fx.e.synth.assignReal("acme", tc.domain, real, time.Now())
				if err != nil {
					t.Fatalf("assignReal: %v", err)
				}

				before := len(env.records())
				if env.write(ipv4(env.me, synthIP.String(), packet.ProtoTCP, tcpSeg(tc.sportSteer, 443, packet.FlagSYN))) {
					t.Fatal("steered flow passed")
				}
				if _, ok := readOne(t, env.rd); !ok {
					t.Fatal("no RST for blocked steered flow")
				}
				recs := env.records()
				if len(recs) != before+1 {
					t.Fatalf("steered records = %d, want %d", len(recs), before+1)
				}
				steeredRec := recs[before]

				if tc.snoopDirect {
					env.fx.e.snoop.add(env.d.id, real, tc.domain, time.Minute, time.Now())
				}
				before = len(env.records())
				if env.write(ipv4(env.me, tc.realIP, packet.ProtoTCP, tcpSeg(tc.sportDirect, 443, packet.FlagSYN))) {
					t.Fatal("direct flow passed")
				}
				if _, ok := readOne(t, env.rd); !ok {
					t.Fatal("no RST for blocked direct flow")
				}
				recs = env.records()
				if len(recs) != before+1 {
					t.Fatalf("direct records = %d, want %d", len(recs), before+1)
				}
				directRec := recs[before]

				if steeredRec.Decision.Action != policy.ActionBlock {
					t.Errorf("steered action = %q, want block", steeredRec.Decision.Action)
				}
				if steeredRec.Decision.RuleID != tc.wantRule || steeredRec.Decision.Layer != tc.wantLayer {
					t.Errorf("steered decision = %+v, want rule=%q layer=%q", steeredRec.Decision, tc.wantRule, tc.wantLayer)
				}
				if steeredRec.Decision.RuleID != directRec.Decision.RuleID || steeredRec.Decision.Layer != directRec.Decision.Layer {
					t.Errorf("steered decision %+v differs from direct decision %+v", steeredRec.Decision, directRec.Decision)
				}
				if steeredRec.Flow.DstIP != tc.realIP || steeredRec.Flow.Domain != tc.domain {
					t.Errorf("steered flow = %+v, want DstIP=%s Domain=%s", steeredRec.Flow, tc.realIP, tc.domain)
				}
			})
		}
	})

	t.Run("builtin deny real addresses", func(t *testing.T) {
		env := newForwardFilterEnv(t, nil, func(fx *fixture) {
			fx.forwarding = []policy.ForwardingRule{saasRule}
		})
		tests := []struct {
			name   string
			domain string
			realIP string
			sport  uint16
		}{
			{"private 10.0.0.5", "priv.saas.example", "10.0.0.5", 41020},
			{"metadata 169.254.169.254", "meta.saas.example", "169.254.169.254", 41021},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				synthIP, err := env.fx.e.synth.assignReal("acme", tc.domain, netip.MustParseAddr(tc.realIP), time.Now())
				if err != nil {
					t.Fatalf("assignReal: %v", err)
				}
				before := len(env.records())
				if env.write(ipv4(env.me, synthIP.String(), packet.ProtoTCP, tcpSeg(tc.sport, 443, packet.FlagSYN))) {
					t.Fatal("steered flow to builtin-denied real address passed")
				}
				if _, ok := readOne(t, env.rd); !ok {
					t.Fatal("no RST for builtin-denied steered flow")
				}
				recs := env.records()
				if len(recs) != before+1 {
					t.Fatalf("records = %d, want %d", len(recs), before+1)
				}
				rec := recs[before]
				if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != RuleBuiltinDeny || rec.Decision.Layer != LayerEdge {
					t.Errorf("decision = %+v, want block %s/%s", rec.Decision, RuleBuiltinDeny, LayerEdge)
				}
				if rec.Flow.DstIP != tc.realIP {
					t.Errorf("DstIP = %q, want %q", rec.Flow.DstIP, tc.realIP)
				}
			})
		}
	})

	t.Run("icmp echo refused", func(t *testing.T) {
		env := newForwardFilterEnv(t, nil, func(fx *fixture) {
			fx.forwarding = []policy.ForwardingRule{saasRule}
		})
		realIP := netip.MustParseAddr("192.0.2.50")
		synthIP, err := env.fx.e.synth.assignReal("acme", "app.saas.example", realIP, time.Now())
		if err != nil {
			t.Fatalf("assignReal: %v", err)
		}
		before := len(env.records())
		if env.write(ipv4(env.me, synthIP.String(), packet.ProtoICMP, icmpMsg(8, 0, 1))) {
			t.Fatal("steered ICMP echo passed")
		}
		if _, ok := readOne(t, env.rd); !ok {
			t.Fatal("no ICMP unreachable for refused steered ICMP")
		}
		recs := env.records()
		if len(recs) != before+1 {
			t.Fatalf("records = %d, want %d", len(recs), before+1)
		}
		rec := recs[before]
		if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != ruleForwardICMP || rec.Decision.Layer != LayerEdge {
			t.Errorf("decision = %+v, want block %s/%s", rec.Decision, ruleForwardICMP, LayerEdge)
		}
	})

	t.Run("udp depends on udp broker", func(t *testing.T) {
		tests := []struct {
			name      string
			udpListen string
			wantPass  bool
			wantRule  string
		}{
			{"udp broker off", "", false, ruleForwardUDP},
			{"udp broker on", DefaultZTNAUDPListen, true, ""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				env := newForwardFilterEnv(t, func(c *Config) {
					c.ZTNAUDPListen = tc.udpListen
				}, func(fx *fixture) {
					fx.forwarding = []policy.ForwardingRule{saasRule}
				})
				realIP := netip.MustParseAddr("192.0.2.50")
				synthIP, err := env.fx.e.synth.assignReal("acme", "app.saas.example", realIP, time.Now())
				if err != nil {
					t.Fatalf("assignReal: %v", err)
				}
				pkt := ipv4(env.me, synthIP.String(), packet.ProtoUDP, udpDgram(41030, 5000))
				before := len(env.records())
				if got := env.write(pkt); got != tc.wantPass {
					t.Fatalf("write = %v, want %v", got, tc.wantPass)
				}
				if !tc.wantPass {
					if _, ok := readOne(t, env.rd); !ok {
						t.Fatal("no ICMP unreachable for refused steered UDP")
					}
					recs := env.records()
					if len(recs) != before+1 {
						t.Fatalf("records = %d, want %d", len(recs), before+1)
					}
					rec := recs[before]
					if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != tc.wantRule || rec.Decision.Layer != LayerEdge {
						t.Errorf("decision = %+v, want block %s/%s", rec.Decision, tc.wantRule, LayerEdge)
					}
					return
				}
				cn := env.fx.e.ct.get(env.flowKey(pkt))
				if cn == nil {
					t.Fatal("forwarded steered UDP flow not tracked in conntrack")
				}
				rec := cn.record(time.Now())
				if rec.Flow.DstIP != realIP.String() || rec.Flow.Domain != "app.saas.example" {
					t.Errorf("tracked UDP flow = %+v, want DstIP=%s Domain=app.saas.example", rec.Flow, realIP)
				}
			})
		}
	})

	t.Run("refused after forwarding rule removed", func(t *testing.T) {
		env := newForwardFilterEnv(t, nil, func(fx *fixture) {
			fx.forwarding = []policy.ForwardingRule{saasRule}
		})
		realIP := netip.MustParseAddr("192.0.2.50")
		synthIP, err := env.fx.e.synth.assignReal("acme", "app.saas.example", realIP, time.Now())
		if err != nil {
			t.Fatalf("assignReal: %v", err)
		}
		if !env.write(ipv4(env.me, synthIP.String(), packet.ProtoTCP, tcpSeg(41040, 443, packet.FlagSYN))) {
			t.Fatal("initial steered TCP SYN dropped")
		}

		env.fx.forwarding = nil
		env.fx.setPeer("d1", 2)
		if err := env.fx.e.syncPeers(context.Background()); err != nil {
			t.Fatalf("syncPeers(v2): %v", err)
		}

		before := len(env.records())
		if env.write(ipv4(env.me, synthIP.String(), packet.ProtoTCP, tcpSeg(41041, 443, packet.FlagSYN))) {
			t.Fatal("new flow to synthetic address passed after forwarding rule was removed")
		}
		if _, ok := readOne(t, env.rd); !ok {
			t.Fatal("no RST for refused flow after forwarding rule removal")
		}
		recs := env.records()
		if len(recs) != before+1 {
			t.Fatalf("records = %d, want %d", len(recs), before+1)
		}
		if recs[before].Decision.Action != policy.ActionBlock {
			t.Errorf("decision = %+v, want block", recs[before].Decision)
		}
	})
}

func TestFilterUnsteered(t *testing.T) {
	env := newForwardFilterEnv(t, nil, func(fx *fixture) {
		fx.forwarding = []policy.ForwardingRule{
			{
				ID:       "conn-block",
				Priority: 10,
				Match:    policy.Match{Domains: []string{"block.saas.example"}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc"},
				Fallback: policy.ForwardingFallbackBlock,
			},
			{
				ID:       "conn-edge",
				Priority: 20,
				Match:    policy.Match{Domains: []string{"fallback.saas.example"}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc"},
				Fallback: policy.ForwardingFallbackEdge,
			},
			{
				ID:       "via-edge",
				Priority: 30,
				Match:    policy.Match{Domains: []string{"direct.saas.example"}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingEdge},
			},
		}
	})

	tests := []struct {
		name        string
		domain      string
		dstIP       string
		sport       uint16
		wantPass    bool
		wantRule    string
		wantEgress  string
		wantFwdRule string
	}{
		{
			name:        "connector fallback block",
			domain:      "block.saas.example",
			dstIP:       "192.0.2.10",
			sport:       42001,
			wantPass:    false,
			wantRule:    ruleForwardUnavailable + "conn-block",
			wantEgress:  "",
			wantFwdRule: "conn-block",
		},
		{
			name:        "connector fallback edge",
			domain:      "fallback.saas.example",
			dstIP:       "192.0.2.11",
			sport:       42002,
			wantPass:    true,
			wantEgress:  egressEdge,
			wantFwdRule: "conn-edge",
		},
		{
			name:        "via edge rule",
			domain:      "direct.saas.example",
			dstIP:       "192.0.2.12",
			sport:       42003,
			wantPass:    true,
			wantEgress:  egressEdge,
			wantFwdRule: "via-edge",
		},
		{
			name:        "no matching rule",
			domain:      "plain.example",
			dstIP:       "192.0.2.13",
			sport:       42004,
			wantPass:    true,
			wantEgress:  "",
			wantFwdRule: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env.fx.e.snoop.add(env.d.id, netip.MustParseAddr(tc.dstIP), tc.domain, time.Minute, time.Now())
			syn := ipv4(env.me, tc.dstIP, packet.ProtoTCP, tcpSeg(tc.sport, 443, packet.FlagSYN))
			before := len(env.records())

			if got := env.write(syn); got != tc.wantPass {
				t.Fatalf("write = %v, want %v", got, tc.wantPass)
			}
			if !tc.wantPass {
				b, ok := readOne(t, env.rd)
				if !ok {
					t.Fatal("no RST for blocked unsteered flow")
				}
				var rp packet.Packet
				if err := packet.Parse(b, &rp); err != nil || rp.Protocol != packet.ProtoTCP || !rp.RST() {
					t.Errorf("reply = %+v (err=%v), want TCP RST", rp, err)
				}
				// Retransmission of the same SYN is rejected again without adding another record.
				if env.write(syn) {
					t.Fatal("retransmitted blocked SYN passed")
				}
				if _, ok := readOne(t, env.rd); !ok {
					t.Fatal("no RST for retransmitted blocked SYN")
				}
				recs := env.records()
				if len(recs) != before+1 {
					t.Fatalf("new flow records = %d, want 1", len(recs)-before)
				}
				rec := recs[before]
				if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != tc.wantRule || rec.Decision.Layer != LayerEdge {
					t.Errorf("decision = %+v, want block %s/%s", rec.Decision, tc.wantRule, LayerEdge)
				}
				if rec.Egress != tc.wantEgress || rec.ForwardRule != tc.wantFwdRule {
					t.Errorf("egress=%q forwardRule=%q, want %q %q", rec.Egress, rec.ForwardRule, tc.wantEgress, tc.wantFwdRule)
				}
				swept := env.fx.e.ct.sweep(time.Now().Add(time.Minute), env.fx.e.owner)
				if len(swept) != 0 {
					t.Errorf("sweep emitted %d records for blocked flow, want 0", len(swept))
				}
				return
			}

			cn := env.fx.e.ct.get(env.flowKey(syn))
			if cn == nil {
				t.Fatal("allowed flow not tracked in conntrack")
			}
			rec := cn.record(time.Now())
			if rec.Decision.Action != policy.ActionAllow {
				t.Errorf("decision = %+v, want allow", rec.Decision)
			}
			if rec.Egress != tc.wantEgress || rec.ForwardRule != tc.wantFwdRule {
				t.Errorf("record egress=%q forwardRule=%q, want %q %q", rec.Egress, rec.ForwardRule, tc.wantEgress, tc.wantFwdRule)
			}

			env.write(ipv4(env.me, tc.dstIP, packet.ProtoTCP, tcpSeg(tc.sport, 443, packet.FlagRST)))
			swept := env.fx.e.ct.sweep(time.Now().Add(time.Minute), env.fx.e.owner)
			if len(swept) != 1 {
				t.Fatalf("sweep emitted %d records, want 1", len(swept))
			}
			if swept[0].Egress != tc.wantEgress || swept[0].ForwardRule != tc.wantFwdRule {
				t.Errorf("swept egress=%q forwardRule=%q, want %q %q", swept[0].Egress, swept[0].ForwardRule, tc.wantEgress, tc.wantFwdRule)
			}
		})
	}
}

func TestWireExit(t *testing.T) {
	env := newForwardFilterEnv(t, nil, func(fx *fixture) {
		fx.forwarding = []policy.ForwardingRule{
			{
				ID:       "group-a",
				Priority: 10,
				Match:    policy.Match{Domains: []string{"a.saas.example"}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc-a"},
				Fallback: policy.ForwardingFallbackBlock,
			},
			{
				ID:       "group-b",
				Priority: 20,
				Match:    policy.Match{Domains: []string{"b.saas.example"}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc-b"},
				Fallback: policy.ForwardingFallbackBlock,
			},
			{
				ID:       "fallback-edge",
				Priority: 30,
				Match:    policy.Match{Domains: []string{"edge.saas.example"}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc-a"},
				Fallback: policy.ForwardingFallbackEdge,
			},
		}
	})

	realSteered := netip.MustParseAddr("192.0.2.40")
	synthA, err := env.fx.e.synth.assignReal("acme", "a.saas.example", realSteered, time.Now())
	if err != nil {
		t.Fatalf("assignReal: %v", err)
	}

	tests := []struct {
		name      string
		dstIP     string
		wantDstIP string
		sni       string
		sport     uint16
		wantBlock bool
		wantRule  string
	}{
		{
			name:      "unsteered connector fallback block",
			dstIP:     "192.0.2.30",
			wantDstIP: "192.0.2.30",
			sni:       "a.saas.example",
			sport:     43001,
			wantBlock: true,
			wantRule:  ruleForwardUnavailable + "group-a",
		},
		{
			name:      "unsteered connector fallback edge",
			dstIP:     "192.0.2.30",
			wantDstIP: "192.0.2.30",
			sni:       "edge.saas.example",
			sport:     43002,
			wantBlock: false,
		},
		{
			name:      "steered same name passes",
			dstIP:     synthA.String(),
			wantDstIP: realSteered.String(),
			sni:       "a.saas.example",
			sport:     43003,
			wantBlock: false,
		},
		{
			name:      "steered other connector group blocked",
			dstIP:     synthA.String(),
			wantDstIP: realSteered.String(),
			sni:       "b.saas.example",
			sport:     43004,
			wantBlock: true,
			wantRule:  ruleForwardUnavailable + "group-b",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			syn := ipv4(env.me, tc.dstIP, packet.ProtoTCP, tcpSeg(tc.sport, 443, packet.FlagSYN))
			if !env.write(syn) {
				t.Fatalf("SYN to %s dropped", tc.dstIP)
			}

			ch := clientHello(t, tc.sni)
			before := len(env.records())
			seq := uint32(1001)
			passed, total := 0, 0
			for rem := ch; len(rem) > 0; {
				n := min(1200, len(rem))
				total++
				if env.write(ipv4(env.me, tc.dstIP, packet.ProtoTCP, tcpData(tc.sport, 443, seq, rem[:n]))) {
					passed++
				}
				seq += uint32(n)
				rem = rem[n:]
			}

			if tc.wantBlock {
				if passed != total-1 {
					t.Errorf("%d of %d segments passed, want all but the completing one (%d)", passed, total, total-1)
				}
				b, ok := readOne(t, env.rd)
				if !ok {
					t.Fatal("no RST for wireExit block")
				}
				var rp packet.Packet
				if err := packet.Parse(b, &rp); err != nil || rp.Protocol != packet.ProtoTCP || !rp.RST() {
					t.Errorf("reply = %+v (err=%v), want TCP RST", rp, err)
				}
				recs := env.records()
				if len(recs) != before+1 {
					t.Fatalf("new flow records = %d, want 1", len(recs)-before)
				}
				rec := recs[before]
				if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != tc.wantRule || rec.Decision.Layer != LayerEdge {
					t.Errorf("decision = %+v, want block %s/%s", rec.Decision, tc.wantRule, LayerEdge)
				}
				if rec.Flow.Domain != tc.sni || rec.Flow.DstIP != tc.wantDstIP {
					t.Errorf("flow = %+v, want Domain=%s DstIP=%s", rec.Flow, tc.sni, tc.wantDstIP)
				}
				// Follow-up data on the blocked flow stays blocked.
				if env.write(ipv4(env.me, tc.dstIP, packet.ProtoTCP, tcpData(tc.sport, 443, seq, []byte("x")))) {
					t.Error("data after wireExit block passed")
				}
				if _, ok := readOne(t, env.rd); !ok {
					t.Error("no RST for data after wireExit block")
				}
				return
			}

			if passed != total {
				t.Errorf("%d of %d segments passed, want all %d", passed, total, total)
			}
			if got := len(env.records()); got != before {
				t.Errorf("unexpected block records: got %d, want %d", got, before)
			}
			cn := env.fx.e.ct.get(env.flowKey(syn))
			if cn == nil {
				t.Fatal("flow missing from conntrack")
			}
			if cn.blocked.Load() {
				t.Error("allowed flow marked blocked")
			}
			rec := cn.record(time.Now())
			if rec.Flow.Domain != tc.sni || rec.Flow.DstIP != tc.wantDstIP {
				t.Errorf("flow = %+v, want Domain=%s DstIP=%s", rec.Flow, tc.sni, tc.wantDstIP)
			}
		})
	}
}

// A name that was steered before the device got a private app under it goes to the app.
func TestSteeredAddrPrivateAppWins(t *testing.T) {
	const name = "app.saas.example"
	for _, tc := range []struct {
		name string
		apps []policy.PrivateApp
		want bool
	}{
		{"no private app", nil, true},
		{"private app under the same name", []policy.PrivateApp{
			{ID: "app", Domains: []string{name}, ConnectorGroup: "dc", Ports: []policy.PortRange{{From: 443}}},
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newForwardFilterEnv(t, nil, func(fx *fixture) {
				fx.apps = tc.apps
				fx.forwarding = []policy.ForwardingRule{{
					ID: "fwd", Priority: 10,
					Match: policy.Match{Domains: []string{"*.saas.example"}},
					Via:   policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "dc"},
				}}
			})
			ip, err := env.fx.e.synth.assignReal("acme", name, netip.MustParseAddr("192.0.2.50"), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			pkt := ipv4(env.me, ip.String(), packet.ProtoTCP, tcpSeg(41050, 443, packet.FlagSYN))
			if !env.write(pkt) {
				t.Fatal("SYN dropped")
			}
			cn := env.fx.e.ct.get(env.flowKey(pkt))
			if cn == nil {
				t.Fatal("flow not tracked")
			}
			if cn.real.IsValid() != tc.want {
				t.Fatalf("steered = %v, want %v", cn.real.IsValid(), tc.want)
			}
		})
	}
}
