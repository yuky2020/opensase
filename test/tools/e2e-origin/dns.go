package main

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// testDNS answers names under its zones with one IPv4 address and forwards every other query
// unchanged, so the dev Edge can use it as its upstream: real names resolve as before and
// test names (isolated.test) reach the e2e origin. Test tool only.
type testDNS struct {
	zones   []string // fully qualified, lower case
	answer  netip.Addr
	forward string
	client  *dns.Client
}

func newTestDNS(zones string, answer netip.Addr, forward string) *testDNS {
	t := &testDNS{answer: answer, forward: forward, client: &dns.Client{Timeout: 5 * time.Second}}
	for _, z := range strings.Split(zones, ",") {
		if z = strings.TrimSpace(z); z != "" {
			t.zones = append(t.zones, dns.Fqdn(strings.ToLower(z)))
		}
	}
	return t
}

func (t *testDNS) local(name string) bool {
	name = strings.ToLower(name)
	for _, z := range t.zones {
		if dns.IsSubDomain(z, name) {
			return true
		}
	}
	return false
}

// ServeDNS implements dns.Handler.
func (t *testDNS) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	if t.local(q.Name) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Authoritative = true
		if q.Qtype == dns.TypeA && q.Qclass == dns.ClassINET {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: t.answer.AsSlice()}}
		}
		_ = w.WriteMsg(m)
		return
	}
	resp, err := t.exchange(req, "udp")
	if err == nil && resp.Truncated {
		resp, err = t.exchange(req, "tcp")
	}
	if err != nil {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}
	resp.Id = req.Id
	_ = w.WriteMsg(resp)
}

func (t *testDNS) exchange(req *dns.Msg, network string) (*dns.Msg, error) {
	c := *t.client
	c.Net = network
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	resp, _, err := c.ExchangeContext(ctx, req, t.forward)
	return resp, err
}

// serveTestDNS serves on UDP and TCP at addr until one listener fails.
func serveTestDNS(addr string, h dns.Handler) error {
	errc := make(chan error, 2)
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: addr, Net: network, Handler: h}
		go func() { errc <- srv.ListenAndServe() }()
	}
	slog.Info("serving test dns", "listen", addr)
	return <-errc
}
