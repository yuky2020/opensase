package edge

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/internal/connector"
	"github.com/yuky2020/opensase/pkg/policy"
)

// TestForwardZoneConnector: a connector of the tenant asks the company server (ADR-0063), end
// to end over the broker link.
func TestForwardZoneConnector(t *testing.T) {
	fx := newFwdBrokerFixture(t, nil)
	var asked atomic.Int64
	server := startDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.IPv4(10, 0, 5, 20)})
		_ = w.WriteMsg(m)
	}))
	zones := []policy.DNSForwarder{{Zone: "corp.test", Servers: []string{server}}}
	fwdStartConnector(t, fx.fixture, "c1", "dc", &connector.DialHandler{
		DNS: func() []policy.DNSForwarder { return zones }, AllowLoopback: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	rs := newResolver(fx.e, "127.0.0.1:1")
	addr := netip.MustParseAddrPort(server)
	ask := func(name string, f policy.CompiledForwarder) (*dns.Msg, error) {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return rs.forwardZone(context.Background(), fx.dev, f, q)
	}
	via := func(group string, servers ...netip.AddrPort) policy.CompiledForwarder {
		return policy.CompiledForwarder{Zone: "corp.test", ConnectorGroup: group, Servers: servers}
	}

	resp, err := ask("srv.corp.test.", via("dc", addr))
	if err != nil || len(resp.Answer) != 1 || !resp.Answer[0].(*dns.A).A.Equal(net.IPv4(10, 0, 5, 20)) {
		t.Fatalf("through the connector: %v %v", resp, err)
	}
	n := asked.Load()
	// The connector refuses a server or a zone that its own configuration does not list.
	if _, err := ask("srv.corp.test.", via("dc", netip.MustParseAddrPort("10.0.0.99:53"))); err == nil {
		t.Error("unlisted server was asked")
	}
	if _, err := ask("other.test.", via("dc", addr)); err == nil {
		t.Error("name outside the zone was asked")
	}
	// Without a live connector the zone fails; the Edge does not ask the server itself.
	rs.anyServer = true
	if _, err := ask("srv.corp.test.", via("none", addr)); !errors.Is(err, errNoConnector) {
		t.Errorf("no connector: %v", err)
	}
	if asked.Load() != n {
		t.Error("a refused query reached the server")
	}
}

// TestForwardZoneDirect: the Edge asks a tenant's server itself only at a public address that
// its own deny list does not cover, whatever -allow-private says.
func TestForwardZoneDirect(t *testing.T) {
	fx := newFixture(t)
	fx.e.guard = newGuard([]netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")}, []netip.Addr{netip.MustParseAddr("8.8.4.4")}, true, true)
	rs := newResolver(fx.e, "127.0.0.1:1")
	for a, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "127.0.0.11": false, "10.0.0.53": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "::1": false, "fd00::53": false, "::ffff:10.0.0.53": false,
		"9.9.9.9": false, // -deny-cidrs
		"8.8.4.4": false, // the Edge's own address
	} {
		if got := rs.serverOK(netip.MustParseAddr(a)); got != want {
			t.Errorf("serverOK(%s) = %v, want %v", a, got, want)
		}
	}
	q := new(dns.Msg)
	q.SetQuestion("srv.corp.test.", dns.TypeA)
	f := policy.CompiledForwarder{Zone: "corp.test", Servers: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.53:53")}}
	if _, err := rs.forwardZone(context.Background(), &device{tenantID: "acme"}, f, q); !errors.Is(err, errPrivateDNSServer) {
		t.Errorf("private server: %v", err)
	}
}
