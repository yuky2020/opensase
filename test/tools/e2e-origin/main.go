// Command e2e-origin is the local HTTPS web server of the dev stack's end-to-end tests. It
// stands in for public sites, so the SNI, TLS inspection, DLP and malware tests do not
// depend on the Internet: clients reach it with curl --connect-to through the tunnel and
// the Edge, as they would a real site.
//
// On first start it creates a test CA and a server certificate for -names in -dir. The Edge
// trusts the CA only for inspected upstream connections (-inspect-upstream-ca); devices get
// it from the test script when a test needs it.
//
// Requests to /bytes?n=N return N zero bytes (1..64 MiB) for throughput load tests.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	caFile   = "ca.pem"
	caKey    = "ca.key"
	certFile = "cert.pem"
	keyFile  = "key.pem"
	maxBody  = 64 << 20
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "e2e-origin:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("e2e-origin", flag.ContinueOnError)
	dir := flags.String("dir", "/state", "directory for the test CA and the server certificate")
	names := flags.String("names", "example.com,example.org", "comma-separated DNS names of the server certificate")
	listen := flags.String("listen", ":443", "HTTPS listen address")
	httpListen := flags.String("http-listen", "", "plain HTTP listen address (skips HTTPS/CA setup when set)")
	httpBody := flags.String("http-body", "", "static text/plain response body for -http-listen")
	udpEcho := flags.String("udp-echo", "", "optional UDP echo listen address (e.g. :7)")
	dnsListen := flags.String("dns-listen", "", "test DNS listen address (e.g. :53): answers -dns-zones with -dns-answer, forwards the rest to -dns-forward")
	dnsZones := flags.String("dns-zones", "test", "comma-separated zones the test DNS answers itself")
	dnsAnswer := flags.String("dns-answer", "", "IPv4 address for names in -dns-zones")
	dnsForward := flags.String("dns-forward", "1.1.1.1:53", "resolver for every other name")
	health := flags.Bool("health", false, "exit 0 when the CA exists and the server accepts connections (container health check)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dnsListen != "" {
		a, err := netip.ParseAddr(*dnsAnswer)
		if err != nil || !a.Is4() {
			return fmt.Errorf("-dns-answer must be an IPv4 address: %q", *dnsAnswer)
		}
		return serveTestDNS(*dnsListen, newTestDNS(*dnsZones, a, *dnsForward))
	}
	if *health {
		if _, err := os.Stat(filepath.Join(*dir, caFile)); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1"+*listen)
		if err != nil {
			return err
		}
		return c.Close()
	}
	if *udpEcho != "" {
		pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", *udpEcho)
		if err != nil {
			return err
		}
		defer func() { _ = pc.Close() }()
		go serveUDPEcho(pc)
		slog.Info("serving udp echo", "listen", *udpEcho)
	}
	if *httpListen != "" {
		h := http.HandlerFunc(handle)
		if *httpBody != "" {
			body := *httpBody
			h = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = io.WriteString(w, body)
			}
		}
		srv := &http.Server{
			Addr:              *httpListen,
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
		}
		slog.Info("serving http", "listen", *httpListen)
		return srv.ListenAndServe()
	}
	if err := ensureCerts(*dir, strings.Split(*names, ","), time.Now()); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(*dir, certFile), filepath.Join(*dir, keyFile))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           http.HandlerFunc(handle),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("serving", "listen", *listen, "names", *names)
	return srv.ListenAndServeTLS("", "")
}

func serveUDPEcho(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(buf[:n], addr)
	}
}

var zeroChunk [32 << 10]byte

// isolatedHost serves isolatedPage for the browser isolation e2e (ADR-0059): a page that keeps
// moving, so the remote browser streams frames, and that loads an image from blocked.test, so
// the Edge records a block for the session's own request.
const (
	isolatedHost = "isolated.test"
	isolatedPage = `<!doctype html><html><head><title>isolated e2e</title><style>
body{margin:0;font:32px sans-serif;background:#123}
#b{width:120px;height:120px;background:#e33;animation:m 1s linear infinite alternate}
@keyframes m{from{transform:translateX(0)}to{transform:translateX(600px)}}
</style></head><body><h1 style="color:#fff">OpenSASE isolated e2e</h1><div id="b"></div>
<img src="https://blocked.test/pixel.png" alt=""></body></html>`
	// filePage keeps moving too, and downloads a file on its own after a few seconds (ADR-0073).
	filePath = "/report.pdf"
	filePage = `<!doctype html><html><head><title>file e2e</title><meta http-equiv="refresh" content="5;url=` + filePath + `"><style>
#b{width:120px;height:120px;background:#3e3;animation:m 1s linear infinite alternate}
@keyframes m{from{transform:translateX(0)}to{transform:translateX(600px)}}
</style></head><body><h1>OpenSASE file e2e</h1><div id="b"></div></body></html>`
	// filePDF is one red page with an action that runs when the file opens. Without a
	// cross-reference table: readers rebuild it.
	filePDF = "%PDF-1.7\n1 0 obj\n<</Type/Catalog/Pages 2 0 R/OpenAction<</S/JavaScript/JS(app.alert\\(1\\))>>>>\nendobj\n" +
		"2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n" +
		"3 0 obj\n<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R>>\nendobj\n" +
		"4 0 obj\n<</Length 28>>stream\n1 0 0 rg 0 0 300 300 re f   \nendstream\nendobj\n" +
		"trailer<</Size 5/Root 1 0 R>>\n%%EOF\n"
)

// handle answers every method and path with 200, after reading the request body, so uploads
// that the Edge lets through complete. For /bytes?n=N it replies with N zero bytes without
// reading the request body.
func handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/bytes" {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if err != nil || n < 1 || n > maxBody {
			http.Error(w, "invalid n", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.WriteHeader(http.StatusOK)
		for rem := n; rem > 0; {
			chunk := min(rem, len(zeroChunk))
			if _, err := w.Write(zeroChunk[:chunk]); err != nil {
				return
			}
			rem -= chunk
		}
		return
	}
	if strings.EqualFold(r.Host, isolatedHost) && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, isolatedPage)
		return
	}
	if strings.EqualFold(r.Host, isolatedHost) && r.URL.Path == "/file" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, filePage)
		return
	}
	if strings.EqualFold(r.Host, isolatedHost) && r.URL.Path == filePath {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="report.pdf"`)
		_, _ = io.WriteString(w, filePDF)
		return
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, maxBody))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// Plain text, never rendered as HTML: echoing the request line is safe here.
	fmt.Fprintf(w, "e2e origin: %s %s %s (%d bytes)\n", r.Proto, r.Method, r.Host, n) //nolint:gosec // G705: text/plain test response
}

// ensureCerts creates the CA and the server certificate in dir unless they exist. When the
// server certificate lacks one of names, it is issued again under the same CA, so the Edge,
// which loaded the CA at start, keeps trusting the origin.
func ensureCerts(dir string, names []string, now time.Time) error {
	if b, err := os.ReadFile(filepath.Join(dir, certFile)); err == nil { //nolint:gosec // G304: the -dir flag of this test tool
		if certCovers(b, names) {
			return nil
		}
		ca, caPriv, err := loadCA(dir)
		if err != nil {
			return err
		}
		return writeLeaf(dir, ca, caPriv, names, now)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "OpenSASE e2e origin test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	// The CA key is kept so a restart, or new names, do not change the CA the Edge loaded.
	if err := writePEM(dir, caFile, "CERTIFICATE", caDER, 0o644); err != nil {
		return err
	}
	if err := writePEM(dir, caKey, "EC PRIVATE KEY", mustEC(caPriv), 0o600); err != nil {
		return err
	}
	return writeLeaf(dir, ca, caPriv, names, now)
}

// writeLeaf issues the server certificate for names; the certificate file is written last,
// its presence marks a complete set.
func writeLeaf(dir string, ca *x509.Certificate, caPriv *ecdsa.PrivateKey, names []string, now time.Time) error {
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &leafPriv.PublicKey, caPriv)
	if err != nil {
		return err
	}
	if err := writePEM(dir, keyFile, "EC PRIVATE KEY", mustEC(leafPriv), 0o600); err != nil {
		return err
	}
	return writePEM(dir, certFile, "CERTIFICATE", leafDER, 0o644)
}

func writePEM(dir, name, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

// certCovers reports whether the PEM certificate b names every one of names.
func certCovers(b []byte, names []string) bool {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	for _, n := range names {
		if c.VerifyHostname(n) != nil {
			return false
		}
	}
	return true
}

// loadCA reads the CA certificate and key written by ensureCerts.
func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, err := os.ReadFile(filepath.Join(dir, caFile)) //nolint:gosec // G304: the -dir flag of this test tool
	if err != nil {
		return nil, nil, err
	}
	kb, err := os.ReadFile(filepath.Join(dir, caKey)) //nolint:gosec // G304: the -dir flag of this test tool
	if err != nil {
		return nil, nil, err
	}
	cblk, _ := pem.Decode(cb)
	kblk, _ := pem.Decode(kb)
	if cblk == nil || kblk == nil {
		return nil, nil, errors.New("e2e-origin: bad CA files")
	}
	ca, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParseECPrivateKey(kblk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return ca, k, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

func mustEC(k *ecdsa.PrivateKey) []byte {
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		panic(err)
	}
	return b
}
