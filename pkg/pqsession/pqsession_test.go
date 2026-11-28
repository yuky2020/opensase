package pqsession

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "edge"},
		DNSNames: []string{"edge"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a TLS handshake over a pipe and returns both connection states.
func handshake(t *testing.T, srv, cli *tls.Config) (tls.ConnectionState, tls.ConnectionState, error) {
	t.Helper()
	a, b := net.Pipe()
	s, c := tls.Server(a, srv), tls.Client(b, cli)
	errc := make(chan error, 1)
	go func() { errc <- s.Handshake() }()
	cerr := c.Handshake()
	serr := <-errc
	if cerr != nil {
		return tls.ConnectionState{}, tls.ConnectionState{}, cerr
	}
	if serr != nil {
		return tls.ConnectionState{}, tls.ConnectionState{}, serr
	}
	return s.ConnectionState(), c.ConnectionState(), nil
}

func TestDerivePSKMatchesOnBothSides(t *testing.T) {
	cert := selfSigned(t)
	srv := Harden(&tls.Config{Certificates: []tls.Certificate{cert}})
	cli := Harden(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test only
	ss, cs, err := handshake(t, srv, cli)
	if err != nil {
		t.Fatal(err)
	}
	ck, ek := make([]byte, 32), make([]byte, 32)
	ck[0], ek[0] = 1, 2
	p1, err := DerivePSK(ss, ck, ek, "s1", 0)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := DerivePSK(cs, ck, ek, "s1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if p1 != p2 {
		t.Fatal("PSK differs between client and server")
	}
	p3, _ := DerivePSK(cs, ck, ek, "s1", 1)
	if p3 == p1 {
		t.Fatal("PSK must change with epoch")
	}
	p4, _ := DerivePSK(cs, ek, ck, "s1", 0)
	if p4 == p1 {
		t.Fatal("PSK must be bound to key order")
	}
}

func TestClassicClientRefused(t *testing.T) {
	cert := selfSigned(t)
	srv := Harden(&tls.Config{Certificates: []tls.Certificate{cert}})
	cli := &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}} //nolint:gosec // test only
	if _, _, err := handshake(t, srv, cli); err == nil {
		t.Fatal("handshake with classic-only client must fail")
	}
}

func TestDeriveRejectsClassicState(t *testing.T) {
	_, err := DerivePSK(tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519},
		make([]byte, 32), make([]byte, 32), "s", 0)
	if !errors.Is(err, ErrNotPostQuantum) {
		t.Fatalf("want ErrNotPostQuantum, got %v", err)
	}
}

func TestDeriveMeshPSK(t *testing.T) {
	cert := selfSigned(t)
	srv := Harden(&tls.Config{Certificates: []tls.Certificate{cert}})
	cli := Harden(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test only
	ss, cs, err := handshake(t, srv, cli)
	if err != nil {
		t.Fatal(err)
	}
	initKey, respKey := make([]byte, 32), make([]byte, 32)
	initKey[0], respKey[0] = 1, 2

	p1, err := DeriveMeshPSK(ss, initKey, respKey, "link-1", 0)
	if err != nil {
		t.Fatalf("server DeriveMeshPSK: %v", err)
	}
	p2, err := DeriveMeshPSK(cs, initKey, respKey, "link-1", 0)
	if err != nil {
		t.Fatalf("client DeriveMeshPSK: %v", err)
	}
	if p1 != p2 {
		t.Fatal("mesh PSK differs between initiator and responder")
	}

	edgePSK, err := DerivePSK(cs, initKey, respKey, "link-1", 0)
	if err != nil {
		t.Fatalf("DerivePSK: %v", err)
	}
	if p1 == edgePSK {
		t.Fatal("mesh PSK must differ from Edge-session PSK for the same inputs")
	}

	variants := []struct {
		name    string
		initKey []byte
		respKey []byte
		linkID  string
		epoch   uint64
	}{
		{name: "swapped key order", initKey: respKey, respKey: initKey, linkID: "link-1", epoch: 0},
		{name: "different epoch", initKey: initKey, respKey: respKey, linkID: "link-1", epoch: 1},
		{name: "different link ID", initKey: initKey, respKey: respKey, linkID: "link-2", epoch: 0},
	}
	for _, tt := range variants {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DeriveMeshPSK(cs, tt.initKey, tt.respKey, tt.linkID, tt.epoch)
			if err != nil {
				t.Fatalf("DeriveMeshPSK: %v", err)
			}
			if got == p1 {
				t.Fatalf("mesh PSK must change for %s", tt.name)
			}
		})
	}
}

func TestDeriveMeshPSKRejectsInvalid(t *testing.T) {
	cert := selfSigned(t)
	srv := Harden(&tls.Config{Certificates: []tls.Certificate{cert}})
	cli := Harden(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test only
	_, cs, err := handshake(t, srv, cli)
	if err != nil {
		t.Fatal(err)
	}
	initKey, respKey := make([]byte, 32), make([]byte, 32)
	initKey[0], respKey[0] = 1, 2
	classic := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519}
	var zero [PSKSize]byte

	tests := []struct {
		name    string
		cs      tls.ConnectionState
		initKey []byte
		respKey []byte
		linkID  string
		epoch   uint64
		wantErr error
	}{
		{name: "equal keys", cs: cs, initKey: initKey, respKey: initKey, linkID: "link-1"},
		{name: "empty link ID", cs: cs, initKey: initKey, respKey: respKey, linkID: ""},
		{name: "short initiator key", cs: cs, initKey: initKey[:31], respKey: respKey, linkID: "link-1"},
		{name: "short responder key", cs: cs, initKey: initKey, respKey: respKey[:31], linkID: "link-1"},
		{name: "classic state", cs: classic, initKey: initKey, respKey: respKey, linkID: "link-1", wantErr: ErrNotPostQuantum},
		{name: "classic state checked first", cs: classic, initKey: initKey, respKey: initKey, linkID: "", wantErr: ErrNotPostQuantum},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DeriveMeshPSK(tt.cs, tt.initKey, tt.respKey, tt.linkID, tt.epoch)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("got error %v, want %v", err, tt.wantErr)
			}
			if got != zero {
				t.Fatal("expected zero PSK on error")
			}
		})
	}
}
