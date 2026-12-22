package edge

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// streamConn is a CONNECT stream (request body writer, response body reader) as a net.Conn.
type streamConn struct {
	io.Reader
	w io.WriteCloser
	c io.Closer
}

func (s *streamConn) Write(p []byte) (int, error)      { return s.w.Write(p) }
func (s *streamConn) Close() error                     { _ = s.w.Close(); return s.c.Close() }
func (s *streamConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (s *streamConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (s *streamConn) SetDeadline(time.Time) error      { return nil }
func (s *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (s *streamConn) SetWriteDeadline(time.Time) error { return nil }

// egressFixture: an inspect fixture with an attached node "n1" and session "s1" of device d1.
// Session lookups resolve to the upstream test server unless resolve is replaced.
type egressFixture struct {
	*inspectFixture
	node *fakeNode
}

func newEgressFixture(t *testing.T, web policy.WebPolicy) *egressFixture {
	t.Helper()
	z := newInspectFixtureH2(t, web, false)
	z.e.isoResolve = func(context.Context, string, string) ([]netip.Addr, []string, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil, nil
	}
	z.e.isoAddrOK = func(a netip.Addr) bool { return a.IsValid() }
	z.e.insp.redirect = func(netip.AddrPort) netip.AddrPort { return z.dst }
	z.e.iso.setAllowed([]api.EdgeIsolationNode{{NodeID: "n1", CertSerial: "1"}}, time.Minute)
	n := attachNode(t, z.e.iso, "n1", api.IsolationHello{Slots: 2, Free: 2})
	h := z.e.iso
	h.mu.Lock()
	node := h.nodes["n1"]
	s := &isoSession{id: "s1", tenant: "acme", deviceID: "d1", device: z.dev.ip4, node: node,
		answer: make(chan string, 1), start: time.Now()}
	h.sessions[s.id] = s
	node.sessions[s.id] = s
	h.mu.Unlock()
	return &egressFixture{inspectFixture: z, node: n}
}

// connect sends a CONNECT for target on session sid and returns the status and the stream.
func (z *egressFixture) connect(sid, target string) (int, net.Conn) {
	z.t.Helper()
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodConnect, "https://"+target, pr)
	req.Host = target
	if sid != "" {
		req.Header.Set(api.IsolationSessionHeader, sid)
	}
	resp, err := z.node.cc.RoundTrip(req)
	if err != nil {
		z.t.Fatalf("CONNECT %s: %v", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		return resp.StatusCode, nil
	}
	c := &streamConn{Reader: resp.Body, w: pw, c: resp.Body}
	z.t.Cleanup(func() { _ = c.Close() })
	return resp.StatusCode, c
}

// request runs one HTTPS request for host over c, trusting the tenant inspection root.
func (z *egressFixture) request(c net.Conn, sni, method, host, path, body string) (int, string, error) {
	tc := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: z.root, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		return 0, "", err
	}
	if _, err := fmt.Fprintf(tc, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", method, path, host, len(body), body); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func (z *egressFixture) record(rule string) (api.FlowRecord, bool) {
	z.e.flows.mu.Lock()
	defer z.e.flows.mu.Unlock()
	for _, r := range z.e.flows.recs {
		if r.Decision.RuleID == rule {
			return r, true
		}
	}
	return api.FlowRecord{}, false
}

func webWith(action policy.Action, methods ...string) policy.WebPolicy {
	return policy.WebPolicy{Inspect: true, Rules: []policy.WebRule{{ID: "r1", Domains: []string{"example.com"}, Methods: methods, Action: action}}}
}

// TestIsolationEgressRefused: CONNECTs that never reach the web path.
func TestIsolationEgressRefused(t *testing.T) {
	cases := []struct {
		name    string
		sid     string
		target  string
		private bool // the name resolves to a private address
		want    int
		rule    string // flow record expected, "" for none
	}{
		{name: "unknown session", sid: "nope", target: "example.com:443", want: http.StatusForbidden},
		{name: "no session header", target: "example.com:443", want: http.StatusForbidden},
		{name: "port not web", sid: "s1", target: "example.com:22", want: http.StatusBadRequest},
		{name: "literal address", sid: "s1", target: "192.0.2.10:443", want: http.StatusForbidden, rule: ruleIsolationEgress},
		{name: "private address", sid: "s1", target: "example.com:443", private: true, want: http.StatusForbidden, rule: ruleIsolationEgress},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			z := newEgressFixture(t, webWith(policy.ActionAllow))
			if tc.private {
				z.e.isoAddrOK = isolationEgressAddrOK
				z.e.isoResolve = func(context.Context, string, string) ([]netip.Addr, []string, error) {
					return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("10.0.0.5")}, nil, nil
				}
			}
			code, _ := z.connect(tc.sid, tc.target)
			if code != tc.want {
				t.Fatalf("status %d, want %d", code, tc.want)
			}
			if tc.rule != "" {
				r, ok := z.record(tc.rule)
				if !ok || r.Where != "isolation" || r.DeviceID != "d1" {
					t.Fatalf("record %+v %v", r, ok)
				}
			}
			if n := z.hits.Load(); n != 0 {
				t.Fatalf("%d requests reached the site", n)
			}
		})
	}
}

// TestIsolationEgressPolicy: session traffic follows the device's web policy, except that
// isolate and readonly act as allow and ask blocks.
func TestIsolationEgressPolicy(t *testing.T) {
	cases := []struct {
		name   string
		web    policy.WebPolicy
		method string
		body   string
		want   int
		hit    bool
		rule   string
	}{
		{name: "isolate passes", web: webWith(policy.ActionIsolate), method: "GET", want: 200, hit: true},
		{name: "readonly passes a POST", web: webWith(policy.ActionReadOnly), method: "POST", body: "a=1", want: 200, hit: true},
		{name: "block blocks", web: webWith(policy.ActionBlock), method: "GET", want: 403, rule: "url:r1"},
		{name: "allow passes", web: webWith(policy.ActionAllow), method: "GET", want: 200, hit: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			z := newEgressFixture(t, tc.web)
			code, c := z.connect("s1", "example.com:443")
			if code != http.StatusOK {
				t.Fatalf("CONNECT %d", code)
			}
			got, body, err := z.request(c, "example.com", tc.method, "example.com", "/p", tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("status %d %q, want %d", got, body, tc.want)
			}
			if hit := z.hits.Load() > 0; hit != tc.hit {
				t.Fatalf("reached the site: %v, want %v", hit, tc.hit)
			}
			if tc.hit && strings.Contains(body, "opensase-ticket") {
				t.Fatal("a viewer inside the session")
			}
			if tc.rule != "" {
				r, ok := z.record(tc.rule)
				if !ok || r.Where != "isolation" || r.DeviceID != "d1" {
					t.Fatalf("record %+v %v", r, ok)
				}
			}
		})
	}
}

// TestIsolationEgressHostMismatch: the TLS server name must be the CONNECT host.
func TestIsolationEgressHostMismatch(t *testing.T) {
	z := newEgressFixture(t, webWith(policy.ActionAllow))
	code, c := z.connect("s1", "example.com:443")
	if code != http.StatusOK {
		t.Fatalf("CONNECT %d", code)
	}
	if _, _, err := z.request(c, "other.example", "GET", "other.example", "/", ""); err == nil {
		t.Fatal("request with another server name went through")
	}
	if _, ok := z.record(ruleIsolationHostWire); !ok {
		t.Fatal("no host-mismatch record")
	}
	if n := z.hits.Load(); n != 0 {
		t.Fatalf("%d requests reached the site", n)
	}
}

func TestConnectTarget(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port uint16
		ok   bool
	}{
		{"example.com:443", "example.com", 443, true},
		{"Example.COM.:80", "example.com", 80, true},
		{"example.com:8443", "", 0, false},
		{"example.com", "", 0, false},
		{":443", "", 0, false},
	}
	for _, tc := range cases {
		h, p, err := connectTarget(tc.in)
		if (err == nil) != tc.ok || h != tc.host || p != tc.port {
			t.Errorf("connectTarget(%q) = %q %d %v", tc.in, h, p, err)
		}
	}
}

func TestIsolationEgressAddrOK(t *testing.T) {
	for a, want := range map[string]bool{
		"93.184.216.34": true, "2606:2800:220:1::": true,
		"10.1.2.3": false, "192.168.1.1": false, "100.64.0.1": false, "127.0.0.1": false,
		"169.254.1.1": false, "fd00::1": false, "::1": false, "0.0.0.0": false,
	} {
		if got := isolationEgressAddrOK(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
}

// A name that is an alias of a blocked name is blocked in a session too (CNAME cloaking).
func TestIsolationEgressBlocksAliases(t *testing.T) {
	z := newEgressFixture(t, webWith(policy.ActionAllow))
	z.e.isoResolve = func(context.Context, string, string) ([]netip.Addr, []string, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, []string{"cdn.example.net", "ads.doubleclick.net"}, nil
	}
	if code, _ := z.connect("s1", "example.com:443"); code != http.StatusForbidden {
		t.Fatalf("status %d, want %d", code, http.StatusForbidden)
	}
	if r, ok := z.record("dns:ads"); !ok || r.Where != "isolation" {
		t.Fatalf("record %+v %v", r, ok)
	}
	if n := z.hits.Load(); n != 0 {
		t.Fatalf("%d requests reached the site", n)
	}
}
