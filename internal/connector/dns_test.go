package connector

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestAllowsDNS(t *testing.T) {
	zones := []policy.DNSForwarder{
		{Zone: "Corp.Test.", Servers: []string{"10.0.0.53", "10.0.0.54:5353", "fd00::53"}},
		{Zone: "", Servers: []string{"10.0.0.99"}},
	}
	for _, tc := range []struct {
		name, server string
		want         bool
	}{
		{"corp.test.", "10.0.0.53:53", true},
		{"a.b.CORP.test.", "10.0.0.53:53", true},
		{"srv.corp.test.", "10.0.0.54:5353", true},
		{"srv.corp.test.", "[fd00::53]:53", true},
		{"srv.corp.test.", "10.0.0.53:22", false},
		{"srv.corp.test.", "10.0.0.54:53", false},
		{"srv.corp.test.", "10.0.0.55:53", false},
		{"notcorp.test.", "10.0.0.53:53", false},
		{"test.", "10.0.0.53:53", false},
		{"any.example.", "10.0.0.99:53", false}, // an empty zone allows nothing
	} {
		if got := allowsDNS(zones, tc.name, netip.MustParseAddrPort(tc.server)); got != tc.want {
			t.Errorf("allowsDNS(%s, %s) = %v, want %v", tc.name, tc.server, got, tc.want)
		}
	}
}

func TestServeDNS(t *testing.T) {
	long := bytes.Repeat([]byte("x"), 250)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && req.Question[0].Name == "big.corp.test." {
			m.Truncated = true
		} else {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5}, Txt: []string{string(long)}})
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", server)
	if err != nil {
		t.Skip("TCP port taken:", err)
	}
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
	}

	query := func(name string, qt uint16, mod func(*dns.Msg)) []byte {
		m := new(dns.Msg)
		m.SetQuestion(name, qt)
		if mod != nil {
			mod(m)
		}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	zones := func() []policy.DNSForwarder {
		return []policy.DNSForwarder{{Zone: "corp.test", Servers: []string{server, "169.254.169.254"}}}
	}
	for _, tc := range []struct {
		name, target string
		body         []byte
		noLoopback   bool
		want         int
	}{
		{"query", server, query("srv.corp.test.", dns.TypeTXT, nil), false, http.StatusOK},
		{"truncated, over TCP", server, query("big.corp.test.", dns.TypeTXT, nil), false, http.StatusOK},
		{"other zone", server, query("srv.other.test.", dns.TypeTXT, nil), false, http.StatusForbidden},
		{"other server", "127.0.0.1:1", query("srv.corp.test.", dns.TypeTXT, nil), false, http.StatusForbidden},
		{"loopback", server, query("srv.corp.test.", dns.TypeTXT, nil), true, http.StatusForbidden},
		{"link-local", "169.254.169.254:53", query("srv.corp.test.", dns.TypeTXT, nil), false, http.StatusForbidden},
		{"name as target", "dns.corp.test:53", query("srv.corp.test.", dns.TypeTXT, nil), false, http.StatusBadRequest},
		{"not DNS", server, []byte("GET / HTTP/1.1\r\n\r\n"), false, http.StatusBadRequest},
		{"zone transfer", server, query("corp.test.", dns.TypeAXFR, nil), false, http.StatusBadRequest},
		{"update", server, query("corp.test.", dns.TypeSOA, func(m *dns.Msg) { m.Opcode = dns.OpcodeUpdate }), false, http.StatusBadRequest},
		{"response", server, query("corp.test.", dns.TypeA, func(m *dns.Msg) { m.Response = true }), false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dh := &DialHandler{DNS: zones, AllowLoopback: !tc.noLoopback, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			r := httptest.NewRequest(http.MethodPost, api.BrokerDNSPath, bytes.NewReader(tc.body))
			r.Header.Set(api.BrokerHeaderTarget, tc.target)
			w := httptest.NewRecorder()
			dh.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d %s, want %d", w.Code, w.Body, tc.want)
			}
			if tc.want == http.StatusOK {
				m := new(dns.Msg)
				if err := m.Unpack(w.Body.Bytes()); err != nil || len(m.Answer) != 1 {
					t.Fatalf("reply %v %v", m, err)
				}
			}
		})
	}
}
