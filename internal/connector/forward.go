package connector

import (
	"net/netip"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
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
		return "", func(a netip.Addr) bool { return netset.IsPublic(a) || (h.AllowLoopback && a.Unmap().IsLoopback()) },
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
