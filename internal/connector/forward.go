package connector

import (
	"net/netip"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Paths of the broker streams. Forwarded names (ADR-0060) have their own paths, so a dial for a
// forwarding rule can never be served by a private app, whose entitlement the Edge did not
// check, and a connector that does not know them answers 404.
const (
	pathDial       = "/v1/dial"
	pathDialUDP    = "/v1/dial-udp"
	pathForward    = "/v1/forward"
	pathForwardUDP = "/v1/forward-udp"
)

// nonPublic lists the unicast ranges a forwarded name must not resolve to: internal
// destinations are private apps, with their own entitlement. It includes the ranges that
// embed or translate to another address (NAT64, 6to4, Teredo, IPv4-compatible).
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:2::/48", "2002::/16",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// matchForward reports whether a forwarding permission covers name and port (UDP ports when
// udp). Empty ports mean no access.
func matchForward(fs []api.ConnectorForward, name string, port uint16, udp bool) bool {
	name = normalize(name)
	if name == "" || port == 0 {
		return false
	}
	for _, f := range fs {
		ports := f.Ports
		if udp {
			ports = f.UDPPorts
		}
		if domainMatch(f.Domains, name) && portMatch(ports, port) {
			return true
		}
	}
	return false
}

// permit reports whether a stream on path may dial host:port, the ID of the private app that
// allows it ("" for a forwarded name) and which resolved addresses it may use.
func (h *DialHandler) permit(path, host string, port uint16) (appID string, addrOK func(netip.Addr) bool, ok bool) {
	switch path {
	case pathForward, pathForwardUDP:
		var fs []api.ConnectorForward
		if h.Forward != nil {
			fs = h.Forward()
		}
		return "", func(a netip.Addr) bool { return isPublic(a) || (h.AllowLoopback && a.Unmap().IsLoopback()) },
			matchForward(fs, host, port, path == pathForwardUDP)
	}
	var apps []policy.PrivateApp
	if h.Apps != nil {
		apps = h.Apps()
	}
	match := MatchApp
	if path == pathDialUDP {
		match = MatchAppUDP
	}
	app, ok := match(apps, host, port)
	return app.ID, h.allowedAddr, ok
}
