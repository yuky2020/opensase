package edge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Forwarded DNS zones (ADR-0063). The tenant chooses the servers, so the Edge never contacts
// an address of its own network for them: a connector of the tenant asks a company server, and
// the Edge itself asks only public ones. A zone that cannot be asked fails; its names are never
// sent to the Edge's upstream resolver.

// dnsConnectorWait bounds one query through one connector.
const dnsConnectorWait = 4 * time.Second

var errPrivateDNSServer = errors.New("edge: a DNS server that is not public needs a connector group")

// forwardZone asks the servers of f, in order, on behalf of d.
func (rs *resolver) forwardZone(ctx context.Context, d *device, f policy.CompiledForwarder, req *dns.Msg) (*dns.Msg, error) {
	err := errNoConnector
	for _, sv := range f.Servers {
		var resp *dns.Msg
		switch {
		case f.ConnectorGroup != "":
			resp, err = rs.e.connectorDNS(ctx, d, f.ConnectorGroup, req, sv)
		case !rs.serverOK(sv.Addr()):
			err = errPrivateDNSServer
		default:
			resp, err = rs.exchange(ctx, d.tenantID, req, sv.String())
		}
		if err == nil && resp != nil {
			return resp, nil
		}
		if errors.Is(err, errNoConnector) || ctx.Err() != nil {
			break
		}
	}
	rs.e.log.Warn("forwarded DNS zone not resolved", "tenant", d.tenantID, "zone", f.Zone, "connectorGroup", f.ConnectorGroup, "err", err)
	return nil, err
}

// serverOK reports whether the Edge itself may ask the DNS server a: a public address that the
// built-in deny list does not cover (the Edge's own addresses, -deny-cidrs).
func (rs *resolver) serverOK(a netip.Addr) bool {
	if rs.anyServer {
		return true
	}
	a = a.Unmap()
	return netset.IsPublic(a) && (rs.e.guard == nil || !rs.e.guard.denies(a))
}

// connectorDNS asks server through a live connector of group. errNoConnector means that none
// could take the query.
func (e *Edge) connectorDNS(ctx context.Context, d *device, group string, q *dns.Msg, server netip.AddrPort) (*dns.Msg, error) {
	raw, err := q.Pack()
	if err != nil {
		return nil, err
	}
	conns := e.hub.pick(d.tenantID, group)
	for _, b := range conns[:min(len(conns), 2)] {
		resp, status, err := connectorDNSOnce(ctx, b, d.id, raw, server)
		switch {
		case err != nil:
			e.log.Warn("DNS query through connector failed", "connector", b.id, "err", err)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		case status == http.StatusNotFound:
			e.log.Warn("connector does not support forwarded DNS zones; update it", "connector", b.id)
			continue
		case status != http.StatusOK:
			return nil, fmt.Errorf("edge: connector %s answered %d for DNS server %s", b.id, status, server)
		}
		m := new(dns.Msg)
		if err := m.Unpack(resp); err != nil {
			return nil, fmt.Errorf("edge: DNS reply through connector: %w", err)
		}
		if !m.Response || len(m.Question) != 1 || normalize(m.Question[0].Name) != normalize(q.Question[0].Name) || m.Question[0].Qtype != q.Question[0].Qtype {
			return nil, errors.New("edge: DNS reply through connector does not match the query")
		}
		return m, nil
	}
	return nil, errNoConnector
}

func connectorDNSOnce(ctx context.Context, b *brokerConn, device string, raw []byte, server netip.AddrPort) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsConnectorWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://connector"+api.BrokerDNSPath, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set(api.BrokerHeaderTarget, server.String())
	req.Header.Set(api.BrokerHeaderDevice, device)
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := b.cc.RoundTrip(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	return body, resp.StatusCode, err
}
