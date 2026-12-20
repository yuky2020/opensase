package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestEnsureCertsAndServe(t *testing.T) {
	dir := t.TempDir()
	if err := ensureCerts(dir, []string{"example.com", "example.org"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca1, _ := os.ReadFile(filepath.Join(dir, caFile))
	// A second start keeps the CA the Edge already trusts.
	if err := ensureCerts(dir, []string{"example.com"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca2, _ := os.ReadFile(filepath.Join(dir, caFile))
	if string(ca1) != string(ca2) {
		t.Fatal("CA regenerated on restart")
	}
	if fi, err := os.Stat(filepath.Join(dir, caKey)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode: %v %v", fi, err)
	}

	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(handle))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca1)
	for _, name := range []string{"example.com", "example.org"} {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name}}}
		resp, err := c.Post(srv.URL+"/any/path", "text/plain", strings.NewReader("hello"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), "(5 bytes)") {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, b)
		}
	}
	// Names outside the certificate do not verify.
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "pastebin.com"}}}
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("certificate verified for a name it does not hold")
	}
}

func TestEnsureCertsAddsNamesUnderTheSameCA(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	if err := ensureCerts(dir, []string{"example.com"}, now); err != nil {
		t.Fatal(err)
	}
	ca1, _ := os.ReadFile(filepath.Join(dir, caFile))
	leaf1, _ := os.ReadFile(filepath.Join(dir, certFile))
	// Same names: nothing changes.
	if err := ensureCerts(dir, []string{"example.com"}, now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, certFile)); string(b) != string(leaf1) {
		t.Fatal("certificate reissued without a new name")
	}
	// A new name: a new server certificate under the same CA.
	if err := ensureCerts(dir, []string{"example.com", "isolated.test"}, now); err != nil {
		t.Fatal(err)
	}
	ca2, _ := os.ReadFile(filepath.Join(dir, caFile))
	leaf2, _ := os.ReadFile(filepath.Join(dir, certFile))
	if string(ca1) != string(ca2) {
		t.Fatal("CA changed")
	}
	if !certCovers(leaf2, []string{"example.com", "isolated.test"}) {
		t.Fatal("new certificate lacks a name")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca2)
	blk, _ := pem.Decode(leaf2)
	c, _ := x509.ParseCertificate(blk.Bytes)
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: "isolated.test"}); err != nil {
		t.Fatal(err)
	}
}

func TestTestDNS(t *testing.T) {
	// The forward target: answers every A query with 192.0.2.7.
	up := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)}}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	up.NotifyStartedFunc = func() { close(started) }
	go func() { _ = up.ListenAndServe() }()
	<-started
	t.Cleanup(func() { _ = up.Shutdown() })

	h := newTestDNS("test", netip.MustParseAddr("198.51.100.10"), up.PacketConn.LocalAddr().String())
	tests := []struct {
		name  string
		qtype uint16
		want  string // A answer, "" for none
	}{
		{"isolated.test.", dns.TypeA, "198.51.100.10"},
		{"Blocked.TEST.", dns.TypeA, "198.51.100.10"},
		{"isolated.test.", dns.TypeAAAA, ""},
		{"example.com.", dns.TypeA, "192.0.2.7"},
		{"nottest.", dns.TypeA, "192.0.2.7"},
	}
	for _, tc := range tests {
		req := new(dns.Msg)
		req.SetQuestion(tc.name, tc.qtype)
		rec := &dnsRecorder{}
		h.ServeDNS(rec, req)
		if rec.msg == nil || rec.msg.Id != req.Id || rec.msg.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: reply %v", tc.name, rec.msg)
		}
		got := ""
		for _, rr := range rec.msg.Answer {
			if a, ok := rr.(*dns.A); ok {
				got = a.A.String()
			}
		}
		if got != tc.want {
			t.Errorf("%s %d: %q, want %q", tc.name, tc.qtype, got, tc.want)
		}
	}
}

// dnsRecorder is a dns.ResponseWriter that keeps the reply.
type dnsRecorder struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (r *dnsRecorder) WriteMsg(m *dns.Msg) error { r.msg = m; return nil }
