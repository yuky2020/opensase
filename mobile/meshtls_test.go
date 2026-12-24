package mobile

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

type meshTestPKI struct {
	root    *pki.CA
	tenants map[string]*pki.CA
}

func newMeshTestPKI(t *testing.T) *meshTestPKI {
	t.Helper()
	root, err := pki.NewRootCA("test mesh root")
	if err != nil {
		t.Fatal(err)
	}
	return &meshTestPKI{
		root:    root,
		tenants: map[string]*pki.CA{},
	}
}

func (p *meshTestPKI) tenant(t *testing.T, tenantID string) *pki.CA {
	t.Helper()
	if ca, ok := p.tenants[tenantID]; ok {
		return ca
	}
	ca, err := p.root.NewTenantCA(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	p.tenants[tenantID] = ca
	return ca
}

func (p *meshTestPKI) issueDeviceCert(t *testing.T, tenantID, deviceID string) (*tls.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: deviceID},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	certPEM, _, err := p.tenant(t, tenantID).SignDeviceCSR(csrPEM, tenantID, deviceID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tlsCert, key, certPEM
}

func (p *meshTestPKI) edgeCert(t *testing.T, edgeID string) tls.Certificate {
	t.Helper()
	certPEM, keyPEM, err := p.root.IssueServerCert(pki.ServerCertOptions{
		Kind:     pki.KindEdge,
		ID:       edgeID,
		DNSNames: []string{"edge"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyPEM)
	tlsCert, err := tls.X509KeyPair(append(certPEM, p.root.CertPEM()...), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert
}

type meshTestDevice struct {
	tenantID string
	deviceID string
	en       *enrollment
	wgPub    [32]byte
}

func (p *meshTestPKI) newDevice(t *testing.T, tenantID, deviceID string) *meshTestDevice {
	t.Helper()
	tlsCert, _, certPEM := p.issueDeviceCert(t, tenantID, deviceID)
	caPEM := append(p.root.CertPEM(), p.tenant(t, tenantID).CertPEM()...)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to build CA pool")
	}
	root, err := parseRootCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	en := &enrollment{
		resp: api.EnrollResponse{
			TenantID:       tenantID,
			DeviceID:       deviceID,
			CertificatePEM: string(certPEM),
			CAPEM:          string(caPEM),
		},
		ca:   pool,
		root: root,
	}
	en.cert.Store(tlsCert)
	k, err := newWGKey()
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	copy(wgPub[:], k.pub)
	return &meshTestDevice{
		tenantID: tenantID,
		deviceID: deviceID,
		en:       en,
		wgPub:    wgPub,
	}
}

func (d *meshTestDevice) serial() string {
	return d.en.leaf().SerialNumber.String()
}

func meshPeerCheckFor(devs ...*meshTestDevice) meshPeerCheck {
	type entry struct {
		serial string
		wgPub  [32]byte
	}
	m := make(map[string]entry, len(devs))
	for _, d := range devs {
		m[d.deviceID] = entry{serial: d.serial(), wgPub: d.wgPub}
	}
	return func(deviceID string) (string, [32]byte, bool) {
		e, ok := m[deviceID]
		return e.serial, e.wgPub, ok
	}
}

func meshTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type acceptRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan acceptRes, 1)
	go func() {
		c, aerr := ln.Accept()
		ch <- acceptRes{conn: c, err: aerr}
	}()

	d := net.Dialer{Timeout: 5 * time.Second}
	cc, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		res := <-ch
		if res.conn != nil {
			_ = res.conn.Close()
		}
		t.Fatal(err)
	}
	res := <-ch
	if res.err != nil {
		_ = cc.Close()
		t.Fatal(res.err)
	}
	t.Cleanup(func() {
		_ = cc.Close()
		_ = res.conn.Close()
	})
	return cc, res.conn
}

func writeRawMeshFrame(conn net.Conn, length uint16, body []byte) error {
	buf := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(buf[:2], length)
	copy(buf[2:], body)
	_, err := conn.Write(buf)
	return err
}

func TestLoadEnrollmentParsesRootCA(t *testing.T) {
	tp := newMeshTestPKI(t)
	ten := tp.tenant(t, "acme")
	_, key, certPEM := tp.issueDeviceCert(t, "acme", "dev-1")

	tests := []struct {
		name   string
		caPEM  []byte
		noRoot bool
	}{
		{
			name:  "root followed by tenant CA",
			caPEM: append(tp.root.CertPEM(), ten.CertPEM()...),
		},
		{
			name:  "tenant CA followed by root",
			caPEM: append(ten.CertPEM(), tp.root.CertPEM()...),
		},
		{
			// Still loads (the tunnel keeps working); only direct mesh links are refused.
			name:   "tenant intermediate CA only without self-signed root",
			caPEM:  ten.CertPEM(),
			noRoot: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			resp := &api.EnrollResponse{
				TenantID:       "acme",
				UserID:         "u1",
				DeviceID:       "dev-1",
				CertificatePEM: string(certPEM),
				CAPEM:          string(tc.caPEM),
			}
			if err := saveEnrollment(dir, key, resp); err != nil {
				t.Fatalf("saveEnrollment: %v", err)
			}
			en, err := loadEnrollment(dir, nil)
			if err != nil {
				t.Fatalf("loadEnrollment: %v", err)
			}
			if tc.noRoot {
				if en.root != nil {
					t.Fatal("root parsed from a bundle without a self-signed root")
				}
				if _, err := meshTLSConfig(true, en, "", func(string) (string, [32]byte, bool) { return "", [32]byte{}, false }); err == nil {
					t.Fatal("meshTLSConfig accepted an enrollment without the provider root")
				}
				return
			}
			if en.ca == nil || en.root == nil {
				t.Fatalf("expected non-nil ca pool and root, got ca=%v root=%v", en.ca, en.root)
			}
			if !en.root.Equal(tp.root.Cert) {
				t.Fatal("parsed root certificate does not match provider root CA")
			}
		})
	}
}

func TestMeshTLSHandshakeAndPSK(t *testing.T) {
	tp := newMeshTestPKI(t)
	devA := tp.newDevice(t, "acme", "dev-a")
	devB := tp.newDevice(t, "acme", "dev-b")
	checkA := meshPeerCheckFor(devB)
	checkB := meshPeerCheckFor(devA)
	const linkID = "link-0123456789abcdef"

	runPair := func(t *testing.T, epoch uint64) (meshLinkKeys, meshLinkKeys) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cConn, sConn := meshTCPPair(t)
		var wg sync.WaitGroup
		wg.Add(1)
		var respKeys meshLinkKeys
		var respErr error
		go func() {
			defer wg.Done()
			defer sConn.Close()
			respKeys, respErr = meshRespond(ctx, sConn, devB.en, devB.wgPub, checkB)
		}()
		initKeys, initErr := meshInitiate(ctx, cConn, devA.en, devB.deviceID, devA.wgPub, linkID, epoch, checkA)
		_ = cConn.Close()
		wg.Wait()
		if initErr != nil {
			clear(initKeys.PSK[:])
			clear(respKeys.PSK[:])
			t.Fatalf("meshInitiate(epoch=%d): %v", epoch, initErr)
		}
		if respErr != nil {
			clear(initKeys.PSK[:])
			clear(respKeys.PSK[:])
			t.Fatalf("meshRespond(epoch=%d): %v", epoch, respErr)
		}
		return initKeys, respKeys
	}

	init0, resp0 := runPair(t, 0)
	defer clear(init0.PSK[:])
	defer clear(resp0.PSK[:])

	var zero [32]byte
	if init0.PSK == zero {
		t.Fatal("derived PSK must not be zero")
	}
	if init0.PSK != resp0.PSK {
		t.Fatal("initiator and responder derived different PSKs")
	}
	if init0.PeerDeviceID != devB.deviceID || init0.PeerWGPub != devB.wgPub || init0.LinkID != linkID || init0.Epoch != 0 {
		t.Fatalf("unexpected initiator keys metadata: peer=%q linkId=%q epoch=%d", init0.PeerDeviceID, init0.LinkID, init0.Epoch)
	}
	if resp0.PeerDeviceID != devA.deviceID || resp0.PeerWGPub != devA.wgPub || resp0.LinkID != linkID || resp0.Epoch != 0 {
		t.Fatalf("unexpected responder keys metadata: peer=%q linkId=%q epoch=%d", resp0.PeerDeviceID, resp0.LinkID, resp0.Epoch)
	}

	// Prove the mesh PSK differs from an Edge-session PSK on the exact same TLS session
	// and WireGuard keys.
	t.Run("differs from Edge-session PSK for same keys", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cConn, sConn := meshTCPPair(t)
		cliCfg, err := meshTLSConfig(false, devA.en, devB.deviceID, checkA)
		if err != nil {
			t.Fatal(err)
		}
		srvCfg, err := meshTLSConfig(true, devB.en, "", checkB)
		if err != nil {
			t.Fatal(err)
		}
		cliTLS := tls.Client(cConn, cliCfg)
		srvTLS := tls.Server(sConn, srvCfg)

		var wg sync.WaitGroup
		wg.Add(1)
		var respKeys meshLinkKeys
		var respErr error
		go func() {
			defer wg.Done()
			defer sConn.Close()
			respKeys, respErr = meshRespondTLS(ctx, srvTLS, devB.en, devB.wgPub, checkB, nil)
		}()
		initKeys, initErr := meshInitiateTLS(ctx, cliTLS, devA.en, devB.deviceID, devA.wgPub, linkID, 0, checkA)
		defer clear(initKeys.PSK[:])
		cs := cliTLS.ConnectionState()
		_ = cConn.Close()
		wg.Wait()
		defer clear(respKeys.PSK[:])
		if initErr != nil || respErr != nil {
			t.Fatalf("handshake failed: init=%v resp=%v", initErr, respErr)
		}
		if initKeys.PSK != respKeys.PSK {
			t.Fatal("initiator and responder PSKs differ")
		}
		edgePSK, err := pqsession.DerivePSK(cs, devA.wgPub[:], devB.wgPub[:], linkID, 0)
		if err != nil {
			t.Fatalf("DerivePSK: %v", err)
		}
		defer clear(edgePSK[:])
		if initKeys.PSK == edgePSK {
			t.Fatal("mesh PSK must differ from Edge-session PSK for the same keys")
		}
	})

	// Epoch rotation: a new handshake with epoch+1 derives a different matching PSK.
	t.Run("new epoch derives different PSK", func(t *testing.T) {
		init1, resp1 := runPair(t, 1)
		defer clear(init1.PSK[:])
		defer clear(resp1.PSK[:])
		if init1.PSK != resp1.PSK {
			t.Fatal("epoch 1 PSKs differ between peers")
		}
		if init1.Epoch != 1 || resp1.Epoch != 1 {
			t.Fatalf("epochs = (%d, %d), want (1, 1)", init1.Epoch, resp1.Epoch)
		}
		if init1.PSK == init0.PSK {
			t.Fatal("epoch 1 PSK must differ from epoch 0 PSK")
		}
	})
}

func TestMeshTLSRejections(t *testing.T) {
	tp := newMeshTestPKI(t)
	devA := tp.newDevice(t, "acme", "dev-a")
	devB := tp.newDevice(t, "acme", "dev-b")
	devOther := tp.newDevice(t, "other", "dev-other")
	edgeCert := tp.edgeCert(t, "edge-1")

	otherKey, err := newWGKey()
	if err != nil {
		t.Fatal(err)
	}
	var wrongWGPub [32]byte
	copy(wrongWGPub[:], otherKey.pub)

	const linkID = "link-0123456789abcdef"

	permissiveTLS := func(server bool, cert *tls.Certificate, alpn []string, classic bool) *tls.Config {
		cfg := &tls.Config{
			Certificates:           []tls.Certificate{*cert},
			NextProtos:             alpn,
			SessionTicketsDisabled: true,
		}
		if classic {
			cfg.MinVersion = tls.VersionTLS13
			cfg.MaxVersion = tls.VersionTLS13
			cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		} else {
			pqsession.Harden(cfg)
		}
		if server {
			cfg.ClientAuth = tls.RequireAnyClientCert
		} else {
			cfg.InsecureSkipVerify = true //nolint:gosec // test-only adversarial peer
		}
		return cfg
	}

	rawClient := func(cert *tls.Certificate, alpn []string, classic bool, afterHS func(tc *tls.Conn) error) func(context.Context, net.Conn) (meshLinkKeys, error) {
		return func(ctx context.Context, conn net.Conn) (meshLinkKeys, error) {
			if dl, ok := ctx.Deadline(); ok {
				_ = conn.SetDeadline(dl)
			}
			tc := tls.Client(conn, permissiveTLS(false, cert, alpn, classic))
			if err := tc.HandshakeContext(ctx); err != nil {
				return meshLinkKeys{}, err
			}
			if afterHS != nil {
				if err := afterHS(tc); err != nil {
					return meshLinkKeys{}, err
				}
			}
			var drain [1]byte
			_, _ = tc.Read(drain[:])
			return meshLinkKeys{}, nil
		}
	}

	rawServer := func(cert *tls.Certificate, alpn []string, afterHS func(tc *tls.Conn) error) func(context.Context, net.Conn) (meshLinkKeys, error) {
		return func(ctx context.Context, conn net.Conn) (meshLinkKeys, error) {
			if dl, ok := ctx.Deadline(); ok {
				_ = conn.SetDeadline(dl)
			}
			tc := tls.Server(conn, permissiveTLS(true, cert, alpn, false))
			if err := tc.HandshakeContext(ctx); err != nil {
				return meshLinkKeys{}, err
			}
			if afterHS != nil {
				if err := afterHS(tc); err != nil {
					return meshLinkKeys{}, err
				}
			}
			var drain [1]byte
			_, _ = tc.Read(drain[:])
			return meshLinkKeys{}, nil
		}
	}

	honestClient := func(peerID string, check meshPeerCheck) func(context.Context, net.Conn) (meshLinkKeys, error) {
		return func(ctx context.Context, conn net.Conn) (meshLinkKeys, error) {
			return meshInitiate(ctx, conn, devA.en, peerID, devA.wgPub, linkID, 0, check)
		}
	}

	honestServer := func(check meshPeerCheck) func(context.Context, net.Conn) (meshLinkKeys, error) {
		return func(ctx context.Context, conn net.Conn) (meshLinkKeys, error) {
			return meshRespond(ctx, conn, devB.en, devB.wgPub, check)
		}
	}

	emptyCheck := func(string) (string, [32]byte, bool) {
		return "", [32]byte{}, false
	}

	var zeroWGPub [32]byte

	tests := []struct {
		name            string
		client          func(context.Context, net.Conn) (meshLinkKeys, error)
		server          func(context.Context, net.Conn) (meshLinkKeys, error)
		expectClientErr bool
		expectServerErr bool
	}{
		{
			name:            "peer of another tenant rejected by initiator",
			client:          honestClient(devOther.deviceID, meshPeerCheckFor(devOther)),
			server:          rawServer(devOther.en.cert.Load(), []string{meshALPN}, nil),
			expectClientErr: true,
		},
		{
			name:            "peer of another tenant rejected by responder",
			client:          rawClient(devOther.en.cert.Load(), []string{meshALPN}, false, nil),
			server:          honestServer(meshPeerCheckFor(devOther)),
			expectServerErr: true,
		},
		{
			name:   "peer cert serial differs from discovery rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, nil),
			server: honestServer(func(id string) (string, [32]byte, bool) {
				return "999999999999", devA.wgPub, id == devA.deviceID
			}),
			expectServerErr: true,
		},
		{
			name: "peer cert serial differs from discovery rejected by initiator",
			client: honestClient(devB.deviceID, func(id string) (string, [32]byte, bool) {
				return "999999999999", devB.wgPub, id == devB.deviceID
			}),
			server:          rawServer(devB.en.cert.Load(), []string{meshALPN}, nil),
			expectClientErr: true,
		},
		{
			name:            "peer not in meshPeerCheck rejected by responder",
			client:          rawClient(devA.en.cert.Load(), []string{meshALPN}, false, nil),
			server:          honestServer(emptyCheck),
			expectServerErr: true,
		},
		{
			name:            "peer not in meshPeerCheck rejected by initiator",
			client:          honestClient(devB.deviceID, emptyCheck),
			server:          rawServer(devB.en.cert.Load(), []string{meshALPN}, nil),
			expectClientErr: true,
		},
		{
			name: "hello DeviceID not matching certificate rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeMeshHello(tc, meshHello{
					DeviceID:    "dev-spoof",
					WGPublicKey: base64.StdEncoding.EncodeToString(devA.wgPub[:]),
					LinkID:      linkID,
					Epoch:       0,
				})
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name:   "hello DeviceID not matching certificate rejected by initiator",
			client: honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server: rawServer(devB.en.cert.Load(), []string{meshALPN}, func(tc *tls.Conn) error {
				in, err := readMeshHello(tc)
				if err != nil {
					return err
				}
				return writeMeshHello(tc, meshHello{
					DeviceID:    "dev-spoof",
					WGPublicKey: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
					LinkID:      in.LinkID,
					Epoch:       in.Epoch,
				})
			}),
			expectClientErr: true,
		},
		{
			name: "hello WG key not matching discovery rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeMeshHello(tc, meshHello{
					DeviceID:    devA.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(wrongWGPub[:]),
					LinkID:      linkID,
					Epoch:       0,
				})
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name: "hello WG key all zeros rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeMeshHello(tc, meshHello{
					DeviceID:    devA.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(zeroWGPub[:]),
					LinkID:      linkID,
					Epoch:       0,
				})
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name:   "hello WG key not matching discovery rejected by initiator",
			client: honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server: rawServer(devB.en.cert.Load(), []string{meshALPN}, func(tc *tls.Conn) error {
				in, err := readMeshHello(tc)
				if err != nil {
					return err
				}
				return writeMeshHello(tc, meshHello{
					DeviceID:    devB.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(wrongWGPub[:]),
					LinkID:      in.LinkID,
					Epoch:       in.Epoch,
				})
			}),
			expectClientErr: true,
		},
		{
			name:   "responder changes LinkID",
			client: honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server: rawServer(devB.en.cert.Load(), []string{meshALPN}, func(tc *tls.Conn) error {
				in, err := readMeshHello(tc)
				if err != nil {
					return err
				}
				return writeMeshHello(tc, meshHello{
					DeviceID:    devB.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
					LinkID:      "tampered-link-id-0123456789",
					Epoch:       in.Epoch,
				})
			}),
			expectClientErr: true,
		},
		{
			name:   "responder changes Epoch",
			client: honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server: rawServer(devB.en.cert.Load(), []string{meshALPN}, func(tc *tls.Conn) error {
				in, err := readMeshHello(tc)
				if err != nil {
					return err
				}
				return writeMeshHello(tc, meshHello{
					DeviceID:    devB.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
					LinkID:      in.LinkID,
					Epoch:       in.Epoch + 1,
				})
			}),
			expectClientErr: true,
		},
		{
			name: "short LinkID rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeMeshHello(tc, meshHello{
					DeviceID:    devA.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(devA.wgPub[:]),
					LinkID:      "short-id",
					Epoch:       0,
				})
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name: "long LinkID rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeMeshHello(tc, meshHello{
					DeviceID:    devA.deviceID,
					WGPublicKey: base64.StdEncoding.EncodeToString(devA.wgPub[:]),
					LinkID:      strings.Repeat("x", meshMaxLinkIDLen+1),
					Epoch:       0,
				})
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name: "oversized message rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeRawMeshFrame(tc, meshMaxMessageBytes+1, []byte("{}"))
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name:   "oversized message rejected by initiator",
			client: honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server: rawServer(devB.en.cert.Load(), []string{meshALPN}, func(tc *tls.Conn) error {
				if _, err := readMeshHello(tc); err != nil {
					return err
				}
				return writeRawMeshFrame(tc, meshMaxMessageBytes+1, []byte("{}"))
			}),
			expectClientErr: true,
		},
		{
			name: "zero-length message rejected by responder",
			client: rawClient(devA.en.cert.Load(), []string{meshALPN}, false, func(tc *tls.Conn) error {
				return writeRawMeshFrame(tc, 0, nil)
			}),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name:   "zero-length message rejected by initiator",
			client: honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server: rawServer(devB.en.cert.Load(), []string{meshALPN}, func(tc *tls.Conn) error {
				if _, err := readMeshHello(tc); err != nil {
					return err
				}
				return writeRawMeshFrame(tc, 0, nil)
			}),
			expectClientErr: true,
		},
		{
			name:            "classic non-ML-KEM TLS client rejected by responder",
			client:          rawClient(devA.en.cert.Load(), []string{meshALPN}, true, nil),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectClientErr: true,
			expectServerErr: true,
		},
		{
			name:            "wrong ALPN rejected by responder",
			client:          rawClient(devA.en.cert.Load(), []string{"http/1.1"}, false, nil),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectClientErr: true,
			expectServerErr: true,
		},
		{
			name:            "missing ALPN rejected by responder",
			client:          rawClient(devA.en.cert.Load(), nil, false, nil),
			server:          honestServer(meshPeerCheckFor(devA)),
			expectServerErr: true,
		},
		{
			name:            "missing ALPN rejected by initiator",
			client:          honestClient(devB.deviceID, meshPeerCheckFor(devB)),
			server:          rawServer(devB.en.cert.Load(), nil, nil),
			expectClientErr: true,
		},
		{
			name:   "Edge certificate presented as client peer rejected",
			client: rawClient(&edgeCert, []string{meshALPN}, false, nil),
			server: honestServer(func(string) (string, [32]byte, bool) {
				return edgeCert.Leaf.SerialNumber.String(), devA.wgPub, true
			}),
			expectServerErr: true,
		},
		{
			name: "Edge certificate presented as server peer rejected",
			client: honestClient("edge-1", func(string) (string, [32]byte, bool) {
				return edgeCert.Leaf.SerialNumber.String(), devB.wgPub, true
			}),
			server:          rawServer(&edgeCert, []string{meshALPN}, nil),
			expectClientErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cConn, sConn := meshTCPPair(t)

			var wg sync.WaitGroup
			wg.Add(1)
			var srvKeys meshLinkKeys
			var srvErr error
			go func() {
				defer wg.Done()
				defer sConn.Close()
				srvKeys, srvErr = tc.server(ctx, sConn)
			}()

			cliKeys, cliErr := tc.client(ctx, cConn)
			_ = cConn.Close()
			wg.Wait()

			cliPSKZero := cliKeys.PSK == zeroWGPub
			srvPSKZero := srvKeys.PSK == zeroWGPub
			clear(cliKeys.PSK[:])
			clear(srvKeys.PSK[:])

			if tc.expectClientErr {
				if cliErr == nil {
					t.Fatal("expected client error, got nil")
				}
				if errors.Is(cliErr, context.DeadlineExceeded) {
					t.Fatalf("client failed with timeout instead of rejection: %v", cliErr)
				}
				if !cliPSKZero {
					t.Fatal("expected zero PSK on client error")
				}
			}
			if tc.expectServerErr {
				if srvErr == nil {
					t.Fatal("expected server error, got nil")
				}
				if errors.Is(srvErr, context.DeadlineExceeded) {
					t.Fatalf("server failed with timeout instead of rejection: %v", srvErr)
				}
				if !srvPSKZero {
					t.Fatal("expected zero PSK on server error")
				}
			}
		})
	}
}

func TestMeshTLSCertificateRenewal(t *testing.T) {
	tp := newMeshTestPKI(t)
	devA := tp.newDevice(t, "acme", "dev-a")
	devB := tp.newDevice(t, "acme", "dev-b")
	const linkID = "link-renew-0123456789"

	var mu sync.RWMutex
	serials := map[string]string{
		devA.deviceID: devA.serial(),
		devB.deviceID: devB.serial(),
	}
	wgPubs := map[string][32]byte{
		devA.deviceID: devA.wgPub,
		devB.deviceID: devB.wgPub,
	}
	dynCheck := func(deviceID string) (string, [32]byte, bool) {
		mu.RLock()
		defer mu.RUnlock()
		s, ok := serials[deviceID]
		return s, wgPubs[deviceID], ok
	}

	// Build both TLS configs once; certificate swaps must be picked up at handshake time
	// through GetClientCertificate and GetCertificate reading enrollment.cert atomically.
	cliCfg, err := meshTLSConfig(false, devA.en, devB.deviceID, dynCheck)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, err := meshTLSConfig(true, devB.en, "", dynCheck)
	if err != nil {
		t.Fatal(err)
	}

	runHandshake := func(epoch uint64) (cliSeenSerial, srvSeenSerial string, cliErr, srvErr error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cConn, sConn := meshTCPPair(t)
		cliTLS := tls.Client(cConn, cliCfg)
		srvTLS := tls.Server(sConn, srvCfg)

		var wg sync.WaitGroup
		wg.Add(1)
		var respKeys meshLinkKeys
		go func() {
			defer wg.Done()
			defer sConn.Close()
			respKeys, srvErr = meshRespondTLS(ctx, srvTLS, devB.en, devB.wgPub, dynCheck, nil)
			if srvErr == nil {
				if pcs := srvTLS.ConnectionState().PeerCertificates; len(pcs) > 0 {
					srvSeenSerial = pcs[0].SerialNumber.String()
				}
			}
		}()
		initKeys, cErr := meshInitiateTLS(ctx, cliTLS, devA.en, devB.deviceID, devA.wgPub, linkID, epoch, dynCheck)
		cliErr = cErr
		if cliErr == nil {
			if pcs := cliTLS.ConnectionState().PeerCertificates; len(pcs) > 0 {
				cliSeenSerial = pcs[0].SerialNumber.String()
			}
		}
		_ = cConn.Close()
		wg.Wait()
		if cliErr == nil && srvErr == nil && initKeys.PSK != respKeys.PSK {
			t.Errorf("epoch %d PSK mismatch between peers", epoch)
		}
		clear(initKeys.PSK[:])
		clear(respKeys.PSK[:])
		return cliSeenSerial, srvSeenSerial, cliErr, srvErr
	}

	oldSerialA := devA.serial()
	oldSerialB := devB.serial()

	cliSeen, srvSeen, cliErr, srvErr := runHandshake(0)
	if cliErr != nil || srvErr != nil {
		t.Fatalf("initial handshake failed: cli=%v srv=%v", cliErr, srvErr)
	}
	if cliSeen != oldSerialB || srvSeen != oldSerialA {
		t.Fatalf("initial serials = (cli saw %s, srv saw %s), want (%s, %s)", cliSeen, srvSeen, oldSerialB, oldSerialA)
	}

	// Swap both devices' atomic certificate pointers to freshly issued certificates.
	newCertA, _, _ := tp.issueDeviceCert(t, "acme", devA.deviceID)
	newCertB, _, _ := tp.issueDeviceCert(t, "acme", devB.deviceID)
	newSerialA := newCertA.Leaf.SerialNumber.String()
	newSerialB := newCertB.Leaf.SerialNumber.String()
	if newSerialA == oldSerialA || newSerialB == oldSerialB {
		t.Fatal("renewed certificate reused serial number")
	}
	devA.en.cert.Store(newCertA)
	devB.en.cert.Store(newCertB)

	// Before discovery updates, the new serials are rejected.
	if _, _, cErr, sErr := runHandshake(1); cErr == nil && sErr == nil {
		t.Fatal("handshake with renewed certs succeeded before discovery serial update")
	}

	// Update discovery with the renewed serials; the reused TLS configs pick up the new certs.
	mu.Lock()
	serials[devA.deviceID] = newSerialA
	serials[devB.deviceID] = newSerialB
	mu.Unlock()

	cliSeen, srvSeen, cliErr, srvErr = runHandshake(1)
	if cliErr != nil || srvErr != nil {
		t.Fatalf("post-renewal handshake failed: cli=%v srv=%v", cliErr, srvErr)
	}
	if cliSeen != newSerialB || srvSeen != newSerialA {
		t.Fatalf("post-renewal serials = (cli saw %s, srv saw %s), want (%s, %s)", cliSeen, srvSeen, newSerialB, newSerialA)
	}
}

func TestMeshShouldInitiate(t *testing.T) {
	tests := []struct {
		name string
		self string
		peer string
		want bool
	}{
		{name: "smaller device ID initiates", self: "dev-a", peer: "dev-b", want: true},
		{name: "larger device ID does not initiate", self: "dev-b", peer: "dev-a", want: false},
		{name: "equal device ID does not initiate", self: "dev-a", peer: "dev-a", want: false},
		{name: "lexicographical comparison", self: "dev-10", peer: "dev-2", want: true},
		{name: "lexicographical reverse", self: "dev-2", peer: "dev-10", want: false},
		{name: "UUID smaller initiates", self: "00000000-0000-0000-0000-000000000001", peer: "00000000-0000-0000-0000-000000000002", want: true},
		{name: "UUID larger does not initiate", self: "00000000-0000-0000-0000-000000000002", peer: "00000000-0000-0000-0000-000000000001", want: false},
		{name: "empty self does not initiate", self: "", peer: "dev-a", want: false},
		{name: "empty peer does not initiate", self: "dev-a", peer: "", want: false},
		{name: "both empty does not initiate", self: "", peer: "", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := meshShouldInitiate(tc.self, tc.peer); got != tc.want {
				t.Fatalf("meshShouldInitiate(%q, %q) = %v, want %v", tc.self, tc.peer, got, tc.want)
			}
		})
	}
}
