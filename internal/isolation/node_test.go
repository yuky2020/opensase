package isolation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/certreturn"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// fakeCP is a Control Plane with the isolation node endpoints.
type fakeCP struct {
	srv      *httptest.Server
	root     *pki.CA
	url      string // with the root pin
	enrolls  atomic.Int32
	renews   atomic.Int32
	returns  atomic.Int32 // the first one is refused
	validity time.Duration
	edges    []api.IsolationEdge
	hold     atomic.Pointer[chan struct{}] // when set, config polls wait on it (a long poll in flight)
	held     chan struct{}                 // receives once per held poll
	serial   atomic.Pointer[string]        // client certificate serial of the last config poll
}

func newFakeCP(t *testing.T) *fakeCP {
	t.Helper()
	root, err := pki.NewRootCA("test root")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := root.IssueServerCert(pki.ServerCertOptions{Kind: pki.KindControlPlane, IPs: []net.IP{net.IPv4(127, 0, 0, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate = append(cert.Certificate, root.Cert.Raw) // the chain carries the root, as the Control Plane's does
	f := &fakeCP{root: root, validity: time.Hour, edges: []api.IsolationEdge{{EdgeID: "edge-1", Addr: "127.0.0.1:1"}}, held: make(chan struct{}, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/isolation/enroll", func(w http.ResponseWriter, r *http.Request) {
		f.enrolls.Add(1)
		var req api.IsolationEnrollRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.ProvisioningKey != "osi_good" {
			http.Error(w, "bad key", http.StatusForbidden)
			return
		}
		leafPEM, _, err := root.SignIsolationNodeCSR(req.CSR, "node-1", f.validity)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(api.IsolationEnrollResponse{NodeID: "node-1", Cert: leafPEM, CABundle: root.CertPEM()})
	})
	mux.HandleFunc("POST /v1/isolation/renew", func(w http.ResponseWriter, r *http.Request) {
		f.renews.Add(1)
		if len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client cert", http.StatusUnauthorized)
			return
		}
		var req api.RenewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		leafPEM, _, err := root.SignIsolationNodeCSR([]byte(req.CSRPEM), "node-1", 2*f.validity)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(api.RenewResponse{CertificatePEM: string(leafPEM)})
	})
	mux.HandleFunc("POST /v1/isolation/return", func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || r.TLS.NegotiatedProtocol != "http/1.1" {
			http.Error(w, "not a return connection", http.StatusBadRequest)
			return
		}
		if f.returns.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(api.ReturnRefused{Error: "no", Reason: api.ReturnNeedsReadmission})
			return
		}
		var req api.RenewRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		leafPEM, _, err := root.SignIsolationNodeCSR([]byte(req.CSRPEM), "node-1", time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(api.RenewResponse{CertificatePEM: string(leafPEM)})
	})
	mux.HandleFunc("GET /v1/isolation/config", func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client cert", http.StatusUnauthorized)
			return
		}
		serial := r.TLS.PeerCertificates[0].SerialNumber.String()
		f.serial.Store(&serial)
		if h := f.hold.Load(); h != nil {
			f.held <- struct{}{}
			<-*h
		}
		if r.Header.Get("If-None-Match") == `"1"` {
			w.Header().Set("ETag", `"1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"1"`)
		_ = json.NewEncoder(w).Encode(api.IsolationNodeConfig{NodeID: "node-1", Edges: f.edges})
	})
	f.srv = httptest.NewUnstartedServer(mux)
	f.srv.TLS = pqsession.Harden(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert})
	f.srv.TLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.Contains(h.SupportedProtos, api.ReturnALPN) {
			return nil, nil
		}
		return pqsession.Harden(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"http/1.1"}}), nil
	}
	f.srv.EnableHTTP2 = true
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	sum := sha256.Sum256(root.Cert.Raw)
	f.url = f.srv.URL + "#sha256=" + hex.EncodeToString(sum[:])
	return f
}

func testConfig(cp *fakeCP, dir, key string) Config {
	return Config{ControlURL: cp.url, ProvisioningKey: key, StateDir: dir, Image: "img:1",
		Runtime: newFakeRuntime(), Logger: slog.New(slog.DiscardHandler)}
}

func TestEnrolOnceThenReuse(t *testing.T) {
	cp := newFakeCP(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := New(ctx, testConfig(cp, dir, "")); err == nil {
		t.Fatal("started without enrolment or key")
	}
	if _, err := New(ctx, testConfig(cp, dir, "osi_bad")); err == nil {
		t.Fatal("enrolled with a bad key")
	}
	n, err := New(ctx, testConfig(cp, dir, "osi_good"))
	if err != nil {
		t.Fatal(err)
	}
	if n.NodeID() != "node-1" || cp.enrolls.Load() != 2 {
		t.Fatalf("node %q, %d enrolments", n.NodeID(), cp.enrolls.Load())
	}
	for _, name := range []string{fileInfo, fileBundle, fileRoot} {
		st, err := os.Stat(dir + "/" + name)
		if err != nil || st.Mode().Perm() != fileMode {
			t.Fatalf("%s: %v %v", name, st, err)
		}
	}
	// Restart: the stored identity is used, the key is not needed.
	n2, err := New(ctx, testConfig(cp, dir, ""))
	if err != nil || n2.NodeID() != "node-1" || cp.enrolls.Load() != 2 {
		t.Fatalf("restart: %v, %d enrolments", err, cp.enrolls.Load())
	}

	// Config: the Edge list, then not modified.
	cfg, changed, err := n2.pollConfig(ctx)
	if err != nil || !changed || len(cfg.Edges) != 1 || cfg.Edges[0].EdgeID != "edge-1" {
		t.Fatalf("config %+v %v %v", cfg, changed, err)
	}
	if _, changed, err = n2.pollConfig(ctx); err != nil || changed {
		t.Fatalf("second poll: changed=%v %v", changed, err)
	}

	// Renewal: a new key and a later expiry, persisted.
	old := n2.id.leaf()
	if err := n2.renew(ctx); err != nil {
		t.Fatal(err)
	}
	if nw := n2.id.leaf(); nw.SerialNumber.Cmp(old.SerialNumber) == 0 || !nw.NotAfter.After(old.NotAfter) {
		t.Fatal("certificate not renewed")
	}
	n3, err := New(ctx, testConfig(cp, dir, ""))
	if err != nil || n3.id.leaf().SerialNumber.Cmp(n2.id.leaf().SerialNumber) != 0 {
		t.Fatalf("renewed certificate not persisted: %v", err)
	}
}

func TestEnrolPinMismatch(t *testing.T) {
	cp := newFakeCP(t)
	cfg := testConfig(cp, t.TempDir(), "osi_good")
	cfg.ControlURL = cp.srv.URL + "#sha256=" + hex.EncodeToString(make([]byte, 32))
	if _, err := New(context.Background(), cfg); err == nil {
		t.Fatal("enrolled against a server that does not match the pin")
	}
	if cp.enrolls.Load() != 0 {
		t.Fatal("the provisioning key was sent to an unpinned server")
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	cp := newFakeCP(t)
	for name, mut := range map[string]func(*Config){
		"http URL": func(c *Config) { c.ControlURL = "http://cp" },
		"no image": func(c *Config) { c.Image = "" },
		"no rt":    func(c *Config) { c.Runtime = nil },
	} {
		c := testConfig(cp, t.TempDir(), "osi_good")
		mut(&c)
		if _, err := New(context.Background(), c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// After a renewal, the next config poll presents the new certificate even though a long poll
// kept the old connection busy during the renewal: the Control Plane refuses the old serial.
func TestRenewWhileLongPolling(t *testing.T) {
	cp := newFakeCP(t)
	ctx := context.Background()
	n, err := New(ctx, testConfig(cp, t.TempDir(), "osi_good"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.pollConfig(ctx); err != nil { // opens the connection
		t.Fatal(err)
	}
	release := make(chan struct{})
	cp.hold.Store(&release)
	polled := make(chan error, 1)
	go func() {
		_, _, err := n.pollConfig(ctx)
		polled <- err
	}()
	<-cp.held
	if err := n.renew(ctx); err != nil {
		t.Fatal(err)
	}
	cp.hold.Store(nil)
	close(release)
	if err := <-polled; err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.pollConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := *cp.serial.Load(), n.id.leaf().SerialNumber.String(); got != want {
		t.Fatalf("config poll after renewal presented serial %s, want the renewed %s", got, want)
	}
}

func TestReturnWithExpiredCertificate(t *testing.T) {
	cp := newFakeCP(t)
	cp.validity = 1500 * time.Millisecond
	dir := t.TempDir()
	n, err := New(t.Context(), testConfig(cp, dir, "osi_good"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(n.id.leaf().NotAfter) + 50*time.Millisecond)
	if n, err = New(t.Context(), testConfig(cp, dir, "")); err != nil {
		t.Fatalf("start with an expired certificate: %v", err)
	}
	if err := n.renew(t.Context()); !errors.Is(err, certreturn.ErrReadmit) {
		t.Fatalf("needs readmission: %v", err)
	}
	if err := n.returnIfExpired(t.Context()); err != nil {
		t.Fatal(err)
	}
	if time.Now().After(n.id.leaf().NotAfter) || cp.renews.Load() != 0 || cp.returns.Load() != 2 {
		t.Fatal("no new certificate")
	}
	if _, _, err := n.pollConfig(t.Context()); err != nil {
		t.Fatalf("config after the return: %v", err)
	}
}
