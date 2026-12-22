package connector

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Forwarded DNS zones (ADR-0063). The connector sends a query from the Edge to a company DNS
// server only if its own configuration lists that server for a zone that contains the name. It
// parses the query and builds the packet itself, so the Edge cannot use it to send anything
// else to the server.

const (
	dnsServerTimeout = 3 * time.Second
	dnsBusySlots     = 256
)

// allowsDNS reports whether zones list server for name.
func allowsDNS(zones []policy.DNSForwarder, name string, server netip.AddrPort) bool {
	name = normalize(name)
	for _, z := range zones {
		zone := normalize(z.Zone)
		if zone == "" || (name != zone && !strings.HasSuffix(name, "."+zone)) {
			continue
		}
		for _, s := range z.Servers {
			if ap, err := policy.ParseDNSServer(s); err == nil && ap == server {
				return true
			}
		}
	}
	return false
}

// serveDNS handles POST /v1/dns: one DNS query in wire format, answered with the reply of the
// server in the target header.
func (h *DialHandler) serveDNS(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get(api.BrokerHeaderTarget)
	lg := h.log().With("edge", h.EdgeID, "target", target, "device", r.Header.Get(api.BrokerHeaderDevice), "proto", "dns")
	server, err := netip.ParseAddrPort(target)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, dns.MaxMsgSize))
	if err != nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	q := new(dns.Msg)
	if q.Unpack(raw) != nil || q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 ||
		len(q.Answer) > 0 || len(q.Ns) > 0 ||
		q.Question[0].Qtype == dns.TypeAXFR || q.Question[0].Qtype == dns.TypeIXFR {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	var zones []policy.DNSForwarder
	if h.DNS != nil {
		zones = h.DNS()
	}
	if !allowsDNS(zones, q.Question[0].Name, server) || !h.allowedAddr(server.Addr()) {
		lg.Info("dns query refused: server or zone not in connector config")
		http.Error(w, "target not allowed", http.StatusForbidden)
		return
	}
	select {
	case dnsSlots <- struct{}{}:
		defer func() { <-dnsSlots }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	resp, err := exchangeDNS(r.Context(), q, server.String())
	if err != nil {
		lg.Info("dns query failed", "err", err)
		http.Error(w, "query failed", http.StatusBadGateway)
		return
	}
	out, err := resp.Pack()
	if err != nil {
		http.Error(w, "bad reply", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(out) //nolint:gosec // G705: a DNS message to the Edge, not a page
}

// dnsSlots bounds the queries in progress on this connector.
var dnsSlots = make(chan struct{}, dnsBusySlots)

// exchangeDNS asks server over UDP, and over TCP when the reply is truncated.
func exchangeDNS(ctx context.Context, q *dns.Msg, server string) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsServerTimeout)
	defer cancel()
	resp, _, err := (&dns.Client{Net: "udp", Timeout: dnsServerTimeout, UDPSize: dns.DefaultMsgSize}).ExchangeContext(ctx, q, server)
	if err == nil && resp.Truncated {
		resp, _, err = (&dns.Client{Net: "tcp", Timeout: dnsServerTimeout}).ExchangeContext(ctx, q, server)
	}
	return resp, err
}
