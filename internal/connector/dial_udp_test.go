package connector

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestMatchAppUDP(t *testing.T) {
	apps := []policy.PrivateApp{
		{ID: "tcp-only", Domains: []string{"web.acme.internal"}, Ports: []policy.PortRange{{From: 80}, {From: 443}}},
		{ID: "dns", Domains: []string{"DNS.Acme.Internal"}, UDPPorts: []policy.PortRange{{From: 53}, {From: 5060, To: 5061}}},
		{ID: "sip", Domains: []string{"*.voip.acme.internal"}, UDPPorts: []policy.PortRange{{From: 5060}}},
	}
	tests := []struct {
		name string
		port uint16
		want string
	}{
		{"dns.acme.internal", 53, "dns"},
		{"DNS.ACME.INTERNAL.", 5061, "dns"},
		{"dns.acme.internal", 5062, ""},
		{"web.acme.internal", 80, ""},
		{"voip.acme.internal", 5060, "sip"},
		{"pbx.voip.acme.internal", 5060, "sip"},
		{"unknown.acme.internal", 53, ""},
		{"dns.acme.internal", 0, ""},
		{"", 53, ""},
	}
	for _, tc := range tests {
		a, ok := MatchAppUDP(apps, tc.name, tc.port)
		got := ""
		if ok {
			got = a.ID
		}
		if got != tc.want {
			t.Errorf("MatchAppUDP(%q, %d) = %q, want %q", tc.name, tc.port, got, tc.want)
		}
	}
}

func TestUDPIdleForPort(t *testing.T) {
	tests := []struct {
		name string
		idle time.Duration
		port uint16
		want time.Duration
	}{
		{"default", 0, 7, udpStreamIdle},
		{"dns port 53", 0, 53, udpDNSStreamIdle},
		{"explicit override", 5 * time.Second, 53, 5 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &DialHandler{Idle: tc.idle}
			if got := h.udpIdle(tc.port); got != tc.want {
				t.Fatalf("udpIdle(%d) = %v, want %v", tc.port, got, tc.want)
			}
		})
	}
}

func listenUDPEcho(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, api.BrokerMaxDatagram+64)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func listenUDPSilent(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestDialUDPHandlerRefusals(t *testing.T) {
	echo := listenUDPEcho(t)
	apps := []policy.PrivateApp{
		{ID: "tcp-only", Domains: []string{"web.corp.test"}, Ports: []policy.PortRange{{From: 80}, {From: echo}}},
		{ID: "udp-app", Domains: []string{"*.udp.corp.test"}, UDPPorts: []policy.PortRange{{From: echo}, {From: 53}}},
	}
	res := mapResolver{
		"web.corp.test":       {netip.MustParseAddr("127.0.0.1")},
		"loop.udp.corp.test":  {netip.MustParseAddr("127.0.0.1")},
		"ll.udp.corp.test":    {netip.MustParseAddr("169.254.169.254")},
		"ll6.udp.corp.test":   {netip.MustParseAddr("fe80::1")},
		"mc.udp.corp.test":    {netip.MustParseAddr("224.0.0.1")},
		"zero.udp.corp.test":  {netip.MustParseAddr("0.0.0.0")},
		"mixed.udp.corp.test": {netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("127.0.0.1")},
	}
	tests := []struct {
		name          string
		method        string
		target        string
		allowLoopback bool
		want          int
	}{
		{"wrong method", http.MethodGet, "loop.udp.corp.test:" + itoa(echo), true, http.StatusNotFound},
		{"tcp-only app", http.MethodPost, "web.corp.test:" + itoa(echo), true, http.StatusForbidden},
		{"unknown name", http.MethodPost, "other.test:" + itoa(echo), true, http.StatusForbidden},
		{"port not in udpPorts", http.MethodPost, "loop.udp.corp.test:81", true, http.StatusForbidden},
		{"bad target", http.MethodPost, "loop.udp.corp.test", true, http.StatusBadRequest},
		{"bad port zero", http.MethodPost, "loop.udp.corp.test:0", true, http.StatusBadRequest},
		{"empty host", http.MethodPost, ":53", true, http.StatusBadRequest},
		{"loopback refused", http.MethodPost, "loop.udp.corp.test:" + itoa(echo), false, http.StatusForbidden},
		{"link-local", http.MethodPost, "ll.udp.corp.test:53", true, http.StatusForbidden},
		{"link-local v6", http.MethodPost, "ll6.udp.corp.test:53", true, http.StatusForbidden},
		{"multicast", http.MethodPost, "mc.udp.corp.test:53", true, http.StatusForbidden},
		{"unspecified", http.MethodPost, "zero.udp.corp.test:53", true, http.StatusForbidden},
		{"unresolvable", http.MethodPost, "nx.udp.corp.test:53", true, http.StatusBadGateway},
		{"allowed", http.MethodPost, "loop.udp.corp.test:" + itoa(echo), true, http.StatusOK},
		{"mixed skips forbidden", http.MethodPost, "mixed.udp.corp.test:" + itoa(echo), true, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &DialHandler{Apps: func() []policy.PrivateApp { return apps }, Resolver: res, AllowLoopback: tc.allowLoopback, Log: quiet}
			req := httptest.NewRequest(tc.method, "/v1/dial-udp", strings.NewReader(""))
			req.Header.Set(api.BrokerHeaderTarget, tc.target)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("status %d, want %d (%s)", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

func TestServeBrokerUDPRoundTrip(t *testing.T) {
	echo := listenUDPEcho(t)
	apps := []policy.PrivateApp{
		{ID: "udp-echo", Domains: []string{"echo.corp.test"}, UDPPorts: []policy.PortRange{{From: echo}}},
		{ID: "tcp-only", Domains: []string{"tcp.corp.test"}, Ports: []policy.PortRange{{From: echo}}},
	}
	h := &DialHandler{
		Apps: func() []policy.PrivateApp { return apps },
		Resolver: mapResolver{
			"echo.corp.test": {netip.MustParseAddr("127.0.0.1")},
			"tcp.corp.test":  {netip.MustParseAddr("127.0.0.1")},
		},
		AllowLoopback: true,
		Log:           quiet,
	}
	edgeSide, connSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ServeBroker(ctx, connSide, h)
	cc, err := (&http2.Transport{}).NewClientConn(edgeSide) //nolint:staticcheck // SA1019: mirrors the edge, which wraps an existing conn
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	dial := func(target string) (*http.Response, *io.PipeWriter) {
		pr, pw := io.Pipe()
		req, _ := http.NewRequest(http.MethodPost, "https://connector/v1/dial-udp", pr)
		req.ContentLength = -1
		req.Header.Set(api.BrokerHeaderTarget, target)
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp, pw
	}

	// TCP-only app must be refused with 403.
	resp, pw := dial("tcp.corp.test:" + itoa(echo))
	_ = pw.Close()
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("tcp-only status = %d, want 403", resp.StatusCode)
	}

	// Round-trip datagrams through UDP echo.
	resp, pw = dial("echo.corp.test:" + itoa(echo))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	payloads := [][]byte{
		[]byte("ping"),
		{},
		[]byte("second datagram with\x00nulls"),
		bytes.Repeat([]byte("A"), api.BrokerMaxDatagram),
	}
	buf := make([]byte, api.BrokerMaxDatagram)
	for i, want := range payloads {
		if err := udpframe.WriteDatagram(pw, want); err != nil {
			t.Fatalf("write[%d]: %v", i, err)
		}
		n, err := udpframe.ReadDatagram(resp.Body, buf)
		if err != nil {
			t.Fatalf("read[%d]: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("echo[%d] len=%d, want len=%d", i, n, len(want))
		}
	}

	_ = pw.Close()
	if _, err := udpframe.ReadDatagram(resp.Body, buf); !errors.Is(err, io.EOF) {
		t.Fatalf("after close: err = %v, want io.EOF", err)
	}
	_ = resp.Body.Close()
}

func TestServeBrokerUDPIdleClose(t *testing.T) {
	silent := listenUDPSilent(t)
	apps := []policy.PrivateApp{
		{ID: "silent", Domains: []string{"silent.corp.test"}, UDPPorts: []policy.PortRange{{From: silent}}},
	}
	h := &DialHandler{
		Apps:          func() []policy.PrivateApp { return apps },
		Resolver:      mapResolver{"silent.corp.test": {netip.MustParseAddr("127.0.0.1")}},
		AllowLoopback: true,
		Idle:          120 * time.Millisecond,
		Log:           quiet,
	}
	done := make(chan struct{})
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		h.ServeHTTP(w, r)
	})

	edgeSide, connSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ServeBroker(ctx, connSide, wrapped)
	cc, err := (&http2.Transport{}).NewClientConn(edgeSide) //nolint:staticcheck // SA1019: mirrors the edge, which wraps an existing conn
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest(http.MethodPost, "https://connector/v1/dial-udp", pr)
	req.ContentLength = -1
	req.Header.Set(api.BrokerHeaderTarget, "silent.corp.test:"+itoa(silent))
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	start := time.Now()
	if err := udpframe.WriteDatagram(pw, []byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, api.BrokerMaxDatagram)
	_, err = udpframe.ReadDatagram(resp.Body, buf)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("idle close read err = %v, want io.EOF", err)
	}
	elapsed := time.Since(start)
	if elapsed < 80*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("idle close took %v, expected around 120ms", elapsed)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not return after idle close")
	}
}
