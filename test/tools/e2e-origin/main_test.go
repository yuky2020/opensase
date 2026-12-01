package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
