package edge

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/categories"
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
