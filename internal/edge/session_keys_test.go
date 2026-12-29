package edge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	wgconn "golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"

	"github.com/yuky2020/opensase/pkg/api"
)

func newPub(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func sessionReq(pub []byte) api.SessionRequest {
	return api.SessionRequest{WGPublicKey: base64.StdEncoding.EncodeToString(pub)}
}

// A device must not take over the WireGuard peer of another device or the Edge's own key.
func TestSessionRefusesKeyInUse(t *testing.T) {
	fx := newFixture(t)
	fx.setPeer("d1", 1)
	fx.setPeer("d2", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := fx.sessionServer()
	c1, c2 := fx.deviceCert("acme", "d1"), fx.deviceCert("acme", "d2")
	pub := newPub(t)
	code, first, _ := postSession(t, fx.client(&c1), srv.URL, sessionReq(pub))
	if code != http.StatusOK {
		t.Fatalf("d1: %d", code)
	}
	before, _ := fx.wg.psk(pub)
	for name, k := range map[string][]byte{"d1's key": pub, "the Edge's key": fx.e.wgPub[:]} {
		if code, _, _ := postSession(t, fx.client(&c2), srv.URL, sessionReq(k)); code != http.StatusConflict {
			t.Errorf("d2 with %s: %d, want 409", name, code)
		}
	}
	if after, _ := fx.wg.psk(pub); after != before {
		t.Error("d1's PSK was replaced")
	}
	if code, _, _ := postSession(t, fx.client(&c2), srv.URL, sessionReq(newPub(t))); code != http.StatusOK {
		t.Errorf("d2 with its own key: %d", code)
	}
	// The same device keeps its key: rotation and a new session.
	rot := sessionReq(pub)
	rot.SessionID, rot.Epoch = first.SessionID, 1
	for _, req := range []api.SessionRequest{rot, sessionReq(pub)} {
		if code, _, _ := postSession(t, fx.client(&c1), srv.URL, req); code != http.StatusOK {
			t.Errorf("d1 again with its key, epoch %d: %d", req.Epoch, code)
		}
	}
}

// An allowed-IP update must change an existing peer only: a peer it created would have an
// all-zero PSK, that is a classic-only handshake (ADR-0002).
func TestAllowedIPUpdateNeverCreatesPeer(t *testing.T) {
	d := &device{ip4: netip.MustParseAddr("100.64.0.9"), routes: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}}
	pub := [32]byte(newPub(t))
	for name, write := range map[string]func(*bytes.Buffer){
		"device":   func(b *bytes.Buffer) { writePeerAllowedIPs(b, pub, d, false) },
		"backbone": func(b *bytes.Buffer) { writeBackbonePeerAllowedIPs(b, pub, d.routes) },
	} {
		t.Run(name, func(t *testing.T) {
			dev := wgdevice.NewDevice(newFakeTUN(), wgconn.NewDefaultBind(), wgdevice.NewLogger(wgdevice.LogLevelSilent, ""))
			defer dev.Close()
			apply := func(b *bytes.Buffer) string {
				t.Helper()
				if err := dev.IpcSetOperation(b); err != nil {
					t.Fatal(err)
				}
				var out bytes.Buffer
				if err := dev.IpcGetOperation(&out); err != nil {
					t.Fatal(err)
				}
				return out.String()
			}
			var upd bytes.Buffer
			write(&upd)
			if got := apply(&upd); strings.Contains(got, hex.EncodeToString(pub[:])) {
				t.Fatal("the update created a peer")
			}
			var add bytes.Buffer
			writePeerConfig(&add, pub, [32]byte{7}, &device{ip4: d.ip4}, false)
			apply(&add)
			write(&upd)
			if got := apply(&upd); !strings.Contains(got, "allowed_ip=10.9.0.0/24") || !strings.Contains(got, "preshared_key=07") {
				t.Fatal("the update did not reach the existing peer, or lost its PSK")
			}
		})
	}
}

// Every connection must prove the client key: no server issues session tickets.
func TestNoSessionTickets(t *testing.T) {
	fx := newFixture(t)
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*tls.Config{"broker": fx.e.brokerTLSConfig(), "backbone": fx.e.backboneTLSConfig()} {
		if !cfg.SessionTicketsDisabled {
			t.Errorf("%s: session tickets are on", name)
		}
	}
	srv := fx.sessionServer()
	cert := fx.deviceCert("acme", "d1")
	cache := tls.NewLRUClientSessionCache(4)
	for i, c := range []*tls.Certificate{&cert, nil} {
		h := fx.client(c)
		h.Transport.(*http.Transport).TLSClientConfig.ClientSessionCache = cache
		code, _, _ := postSession(t, h, srv.URL, sessionReq(newPub(t)))
		if (code == http.StatusOK) != (i == 0) {
			t.Errorf("request %d (certificate %v): %d", i, c != nil, code)
		}
	}
}
