package connector

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func prefixBounds(p netip.Prefix) (first, last netip.Addr) {
	p = p.Masked()
	first = p.Addr()
	bits := p.Bits()
	if first.Is4() {
		b := first.As4()
		for i := bits; i < 32; i++ {
			b[i/8] |= byte(1) << (7 - i%8)
		}
		return first, netip.AddrFrom4(b)
	}
	b := first.As16()
	for i := bits; i < 128; i++ {
		b[i/8] |= byte(1) << (7 - i%8)
	}
	return first, netip.AddrFrom16(b)
}

func TestIsPublic(t *testing.T) {
	tests := []struct {
		name string
		addr netip.Addr
		want bool
	}{
		// Public IPv4 and IPv6
		{"public v4 8.8.8.8", netip.MustParseAddr("8.8.8.8"), true},
		{"public v4 1.1.1.1", netip.MustParseAddr("1.1.1.1"), true},
		{"public v6 cloudflare", netip.MustParseAddr("2606:4700:4700::1111"), true},
		{"public v6 google", netip.MustParseAddr("2a00:1450::1"), true},

		// Just outside non-public ranges
		{"below 172.16/12", netip.MustParseAddr("172.15.255.255"), true},
		{"above 172.16/12", netip.MustParseAddr("172.32.0.0"), true},
		{"below 100.64/10", netip.MustParseAddr("100.63.255.255"), true},
		{"above 100.64/10", netip.MustParseAddr("100.128.0.0"), true},
		{"above 10/8", netip.MustParseAddr("11.0.0.0"), true},
		{"below 10/8", netip.MustParseAddr("9.255.255.255"), true},

		// Explicit non-public addresses (guard against removing prefixes from nonPublic)
		{"rfc1918 10/8", netip.MustParseAddr("10.0.0.1"), false},
		{"rfc1918 172.16/12 low", netip.MustParseAddr("172.16.0.1"), false},
		{"rfc1918 172.16/12 high", netip.MustParseAddr("172.31.255.255"), false},
		{"rfc1918 192.168/16", netip.MustParseAddr("192.168.1.1"), false},
		{"cgnat 100.64/10", netip.MustParseAddr("100.64.0.1"), false},
		{"loopback v4", netip.MustParseAddr("127.0.0.1"), false},
		{"link-local v4", netip.MustParseAddr("169.254.169.254"), false},
		{"unspecified v4", netip.MustParseAddr("0.0.0.0"), false},
		{"multicast v4", netip.MustParseAddr("224.0.0.1"), false},
		{"broadcast v4", netip.MustParseAddr("255.255.255.255"), false},
		{"loopback v6", netip.MustParseAddr("::1"), false},
		{"unspecified v6", netip.MustParseAddr("::"), false},
		{"ula v6", netip.MustParseAddr("fd00::1"), false},
		{"link-local v6", netip.MustParseAddr("fe80::1"), false},
		{"multicast v6", netip.MustParseAddr("ff02::1"), false},
		{"nat64", netip.MustParseAddr("64:ff9b::a00:1"), false},
		{"6to4", netip.MustParseAddr("2002:a00:1::"), false},
		{"teredo", netip.MustParseAddr("2001::1"), false},
		{"v4-mapped rfc1918", netip.MustParseAddr("::ffff:10.0.0.1"), false},
		{"v4-mapped loopback", netip.MustParseAddr("::ffff:127.0.0.1"), false},
		{"zoned link-local", netip.MustParseAddr("fe80::1%eth0"), false},
		{"zoned public", netip.MustParseAddr("2606:4700:4700::1111%eth0"), false},
		{"zero addr", netip.Addr{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPublic(tc.addr); got != tc.want {
				t.Fatalf("isPublic(%v) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}

	t.Run("nonPublic prefix bounds", func(t *testing.T) {
		for _, p := range nonPublic {
			t.Run(p.String(), func(t *testing.T) {
				first, last := prefixBounds(p)
				if !p.Contains(first) || !p.Contains(last) {
					t.Fatalf("prefixBounds(%s) = (%s, %s), outside prefix", p, first, last)
				}
				if isPublic(first) {
					t.Errorf("isPublic(%s) [first of %s] = true, want false", first, p)
				}
				if isPublic(last) {
					t.Errorf("isPublic(%s) [last of %s] = true, want false", last, p)
				}
			})
		}
	})
}

func TestMatchForward(t *testing.T) {
	fs := []api.ConnectorForward{
		{
			Domains: []string{"Exact.Example.Net"},
			Ports:   []policy.PortRange{{From: 443}, {From: 8000, To: 8010}},
		},
		{
			Domains:  []string{"*.example.com"},
			Ports:    []policy.PortRange{{From: 443}},
			UDPPorts: []policy.PortRange{{From: 443}, {From: 5000, To: 5010}},
		},
		{
			Domains:  []string{"udp-only.example.net"},
			UDPPorts: []policy.PortRange{{From: 53}},
		},
	}
	tests := []struct {
		name string
		fs   []api.ConnectorForward
		host string
		port uint16
		udp  bool
		want bool
	}{
		{"exact tcp", fs, "exact.example.net", 443, false, true},
		{"exact subdomain rejected", fs, "sub.exact.example.net", 443, false, false},
		{"exact upper case and trailing dot", fs, "EXACT.EXAMPLE.NET.", 443, false, true},
		{"wildcard subdomain tcp", fs, "api.example.com", 443, false, true},
		{"wildcard deep subdomain udp", fs, "a.b.example.com", 443, true, true},
		{"wildcard apex tcp", fs, "example.com", 443, false, true},
		{"wildcard apex udp", fs, "example.com", 5005, true, true},
		{"wildcard upper case and trailing dot", fs, "WWW.EXAMPLE.COM.", 443, true, true},
		{"port range start", fs, "exact.example.net", 8000, false, true},
		{"port range middle", fs, "exact.example.net", 8005, false, true},
		{"port range end", fs, "exact.example.net", 8010, false, true},
		{"port below range", fs, "exact.example.net", 7999, false, false},
		{"port above range", fs, "exact.example.net", 8011, false, false},
		{"udp port in range", fs, "sub.example.com", 5000, true, true},
		{"udp port outside range", fs, "sub.example.com", 5011, true, false},
		{"port zero tcp", fs, "exact.example.net", 0, false, false},
		{"port zero udp", fs, "example.com", 0, true, false},
		{"empty name tcp", fs, "", 443, false, false},
		{"empty name udp", fs, "", 443, true, false},
		{"ports-only rejects udp", fs, "exact.example.net", 443, true, false},
		{"ports-only range rejects udp", fs, "exact.example.net", 8005, true, false},
		{"udp-only matches udp", fs, "udp-only.example.net", 53, true, true},
		{"udp-only rejects tcp", fs, "udp-only.example.net", 53, false, false},
		{"notexample.com does not match wildcard tcp", fs, "notexample.com", 443, false, false},
		{"notexample.com does not match wildcard udp", fs, "notexample.com", 443, true, false},
		{"nil entries", nil, "exact.example.net", 443, false, false},
		{"empty entries", []api.ConnectorForward{}, "example.com", 443, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchForward(tc.fs, tc.host, tc.port, tc.udp); got != tc.want {
				t.Fatalf("matchForward(%q, %d, udp=%v) = %v, want %v", tc.host, tc.port, tc.udp, got, tc.want)
			}
		})
	}
}

func TestForwardHandler(t *testing.T) {
	tcpEcho := listenEcho(t)
	udpEcho := listenUDPEcho(t)
	outside := uint16(1)
	for outside == tcpEcho || outside == udpEcho {
		outside++
	}
	ports := []policy.PortRange{{From: tcpEcho}, {From: udpEcho}}
	baseApps := []policy.PrivateApp{
		{ID: "app", Domains: []string{"app.corp.test"}, Ports: ports, UDPPorts: ports},
	}
	bothApps := []policy.PrivateApp{
		{ID: "app", Domains: []string{"app.corp.test"}, Ports: ports, UDPPorts: ports},
		{ID: "both", Domains: []string{"both.fwd.test"}, Ports: ports, UDPPorts: ports},
	}
	fwd := []api.ConnectorForward{
		{Domains: []string{"*.fwd.test"}, Ports: ports, UDPPorts: ports},
	}
	res := mapResolver{
		"loop.fwd.test":    {netip.MustParseAddr("127.0.0.1")},
		"rfc1918.fwd.test": {netip.MustParseAddr("10.0.0.1")},
		"cgnat.fwd.test":   {netip.MustParseAddr("100.64.0.1")},
		"ll.fwd.test":      {netip.MustParseAddr("169.254.169.254")},
		"ula.fwd.test":     {netip.MustParseAddr("fd00::1")},
		"v4in6.fwd.test":   {netip.MustParseAddr("::ffff:192.168.1.1")},
		"app.corp.test":    {netip.MustParseAddr("127.0.0.1")},
		"both.fwd.test":    {netip.MustParseAddr("10.0.0.1")},
	}

	protos := []struct {
		name        string
		forwardPath string
		dialPath    string
		port        uint16
	}{
		{"tcp", "/v1/forward", "/v1/dial", tcpEcho},
		{"udp", "/v1/forward-udp", "/v1/dial-udp", udpEcho},
	}

	for _, proto := range protos {
		t.Run(proto.name, func(t *testing.T) {
			echoPort := itoa(proto.port)
			outsidePort := itoa(outside)
			tests := []struct {
				name          string
				method        string
				path          string
				target        string
				allowLoopback bool
				inBoth        bool
				nilForward    bool
				want          int
			}{
				{"loopback allowed", http.MethodPost, proto.forwardPath, "loop.fwd.test:" + echoPort, true, false, false, http.StatusOK},
				{"loopback refused", http.MethodPost, proto.forwardPath, "loop.fwd.test:" + echoPort, false, false, false, http.StatusForbidden},
				{"rfc1918 refused", http.MethodPost, proto.forwardPath, "rfc1918.fwd.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"cgnat refused", http.MethodPost, proto.forwardPath, "cgnat.fwd.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"link-local refused", http.MethodPost, proto.forwardPath, "ll.fwd.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"ula refused", http.MethodPost, proto.forwardPath, "ula.fwd.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"v4-mapped rfc1918 refused", http.MethodPost, proto.forwardPath, "v4in6.fwd.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"private app on forward path", http.MethodPost, proto.forwardPath, "app.corp.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"forwarded name on dial path", http.MethodPost, proto.dialPath, "loop.fwd.test:" + echoPort, true, false, false, http.StatusForbidden},
				{"in both apps and forward resolving to rfc1918", http.MethodPost, proto.forwardPath, "both.fwd.test:" + echoPort, true, true, false, http.StatusForbidden},
				{"port outside rule", http.MethodPost, proto.forwardPath, "loop.fwd.test:" + outsidePort, true, false, false, http.StatusForbidden},
				{"bad target", http.MethodPost, proto.forwardPath, "loop.fwd.test", true, false, false, http.StatusBadRequest},
				{"bad target port zero", http.MethodPost, proto.forwardPath, "loop.fwd.test:0", true, false, false, http.StatusBadRequest},
				{"unresolvable name", http.MethodPost, proto.forwardPath, "nx.fwd.test:" + echoPort, true, false, false, http.StatusBadGateway},
				{"get method", http.MethodGet, proto.forwardPath, "loop.fwd.test:" + echoPort, true, false, false, http.StatusNotFound},
				{"forward nil", http.MethodPost, proto.forwardPath, "loop.fwd.test:" + echoPort, true, false, true, http.StatusForbidden},
			}
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					apps := baseApps
					if tc.inBoth {
						apps = bothApps
					}
					h := &DialHandler{
						Apps:          func() []policy.PrivateApp { return apps },
						Resolver:      res,
						AllowLoopback: tc.allowLoopback,
						Log:           quiet,
					}
					if !tc.nilForward {
						h.Forward = func() []api.ConnectorForward { return fwd }
					}
					req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(""))
					req.Header.Set(api.BrokerHeaderTarget, tc.target)
					rr := httptest.NewRecorder()
					h.ServeHTTP(rr, req)
					if rr.Code != tc.want {
						t.Fatalf("status %d, want %d (%s)", rr.Code, tc.want, rr.Body.String())
					}
				})
			}
		})
	}
}
