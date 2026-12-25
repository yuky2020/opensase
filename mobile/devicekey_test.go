package mobile

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// hwPlatform is a recPlatform with security hardware. The zero value works.
type hwPlatform struct {
	recPlatform
	hwMu      sync.Mutex
	hw        map[string]*ecdsa.PrivateKey
	curve     elliptic.Curve // nil: P-256
	createErr error
	attestErr error  // for keys with a challenge
	challenge []byte // of the last key
	badSig    bool
	signed    int
}

func (p *hwPlatform) CreateDeviceKey(name string, challenge []byte) ([]byte, error) {
	p.hwMu.Lock()
	defer p.hwMu.Unlock()
	if p.createErr != nil {
		return nil, p.createErr
	}
	if len(challenge) > 0 && p.attestErr != nil {
		return nil, p.attestErr
	}
	p.challenge = challenge
	curve := p.curve
	if curve == nil {
		curve = elliptic.P256()
	}
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	if p.hw == nil {
		p.hw = map[string]*ecdsa.PrivateKey{}
	}
	p.hw[name] = k
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Android Keystore Key"}, NotAfter: time.Now().Add(time.Hour)}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
}

func (p *hwPlatform) SignWithDeviceKey(name string, digest []byte) ([]byte, error) {
	p.hwMu.Lock()
	defer p.hwMu.Unlock()
	k := p.hw[name]
	if k == nil {
		return nil, errors.New("no such key")
	}
	p.signed++
	if p.badSig {
		return []byte("bad"), nil
	}
	return ecdsa.SignASN1(rand.Reader, k, digest)
}

func (p *hwPlatform) DeleteDeviceKey(name string) error {
	p.hwMu.Lock()
	defer p.hwMu.Unlock()
	delete(p.hw, name)
	return nil
}

func (p *hwPlatform) set(f func()) {
	p.hwMu.Lock()
	defer p.hwMu.Unlock()
	f()
}

func (p *hwPlatform) names() []string {
	p.hwMu.Lock()
	defer p.hwMu.Unlock()
	var out []string
	for n := range p.hw {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func newHardwareEngine(t *testing.T, fc *fakeCloud, pl Platform) *Engine {
	t.Helper()
	old, _ := newTestEngine(t, fc) // writes the bootstrap CA
	e, err := NewEngine(old.stateDir, pl)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func enrollTest(t *testing.T, e *Engine, fc *fakeCloud) {
	t.Helper()
	if err := e.Enroll(fc.cp.URL, "pk-good", "phone"); err != nil {
		t.Fatal(err)
	}
}

func hardwareName(e *Engine) string {
	if k, ok := e.en.Load().cert.Load().PrivateKey.(*hardwareKey); ok {
		return k.name
	}
	return ""
}

func assertNoSoftwareKey(t *testing.T, e *Engine) {
	t.Helper()
	for _, n := range []string{fileDeviceKey, fileDeviceBundle} {
		b, err := os.ReadFile(e.statePath(n))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Errorf("%s has a private key", n)
		}
	}
}

func TestHardwareKeyLifecycle(t *testing.T) {
	fc := newFakeCloud(t)
	pl := &hwPlatform{}
	e := newHardwareEngine(t, fc, pl)
	enrollTest(t, e, fc)
	if st := status(t, e); st.DeviceKey != "hardware" {
		t.Fatalf("deviceKey %q", st.DeviceKey)
	}
	// Each renewal takes the other name, across restarts, and authenticates with the current key.
	for i, want := range []string{"device-b", "device-a", "device-b"} {
		assertNoSoftwareKey(t, e)
		fc.certTo = time.Duration(i+2) * time.Hour
		if err := e.RenewNow(context.Background()); err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
		if got := hardwareName(e); got != want {
			t.Fatalf("renewal %d: key %q, want %q", i, got, want)
		}
		cur := e.en.Load().leaf()
		var err error
		if e, err = NewEngine(e.stateDir, pl); err != nil {
			t.Fatal(err)
		}
		if hardwareName(e) != want || !e.en.Load().leaf().Equal(cur) {
			t.Fatal("restart did not load the renewed identity")
		}
	}
	if got := pl.names(); len(got) != 2 {
		t.Fatalf("keys %v", got)
	}
	if err := e.Unenroll(); err != nil {
		t.Fatal(err)
	}
	if got := pl.names(); len(got) != 0 {
		t.Fatalf("keys left after unenroll: %v", got)
	}
}

func TestEnrollFallsBackToSoftwareKey(t *testing.T) {
	tests := []struct {
		name string
		pl   Platform
	}{
		{"no key store", nil},
		{"no hardware", &hwPlatform{createErr: errors.New("software only")}},
		{"wrong signatures", &hwPlatform{badSig: true}},
		{"wrong curve", &hwPlatform{curve: elliptic.P384()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fc := newFakeCloud(t)
			e := newHardwareEngine(t, fc, tt.pl)
			enrollTest(t, e, fc)
			if st := status(t, e); st.DeviceKey != "software" {
				t.Fatalf("deviceKey %q", st.DeviceKey)
			}
		})
	}
}

// An existing device moves to hardware at its next renewal, and its key file goes away.
func TestRenewalMovesToHardware(t *testing.T) {
	fc := newFakeCloud(t)
	pl := &hwPlatform{createErr: errors.New("not yet")}
	e := newHardwareEngine(t, fc, pl)
	enrollTest(t, e, fc)
	pl.set(func() { pl.createErr = nil })
	fc.certTo = 2 * time.Hour
	if err := e.RenewNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hardwareName(e) == "" {
		t.Fatal("still a software key")
	}
	assertNoSoftwareKey(t, e)
	if _, err := os.Stat(e.statePath(fileDeviceKey)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("device.key: %v", err)
	}
}

func TestRenewalNeverLeavesHardware(t *testing.T) {
	fc := newFakeCloud(t)
	pl := &hwPlatform{}
	e := newHardwareEngine(t, fc, pl)
	enrollTest(t, e, fc)
	old := e.en.Load().leaf()
	fc.certTo = 2 * time.Hour

	pl.set(func() { pl.createErr = errors.New("hardware busy") })
	if err := e.RenewNow(context.Background()); err == nil || !strings.Contains(err.Error(), "hardware busy") {
		t.Fatalf("err = %v", err)
	}
	if fc.renewals != 0 || !e.en.Load().leaf().Equal(old) || hardwareName(e) != "device-a" {
		t.Fatal("the identity changed")
	}
	// The next try works with the key that was in use all along.
	pl.set(func() { pl.createErr = nil })
	if err := e.RenewNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hardwareName(e) != "device-b" {
		t.Fatalf("key %q", hardwareName(e))
	}
}

// A renewal that the Control Plane refuses leaves the current key usable.
func TestFailedRenewalKeepsHardwareKey(t *testing.T) {
	fc := newFakeCloud(t)
	pl := &hwPlatform{}
	e := newHardwareEngine(t, fc, pl)
	enrollTest(t, e, fc)
	fc.certTo, fc.renewFail = 2*time.Hour, 1
	if err := e.RenewNow(context.Background()); err == nil {
		t.Fatal("renewal succeeded")
	}
	e2, err := NewEngine(e.stateDir, pl)
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.RenewNow(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHardwareKeyLost(t *testing.T) {
	fc := newFakeCloud(t)
	pl := &hwPlatform{}
	e := newHardwareEngine(t, fc, pl)
	enrollTest(t, e, fc)
	if _, err := NewEngine(e.stateDir, nil); !errors.Is(err, errNoKeyStore) {
		t.Fatalf("without a key store: %v", err)
	}
	digest := make([]byte, 32)
	key := e.en.Load().cert.Load().PrivateKey.(*hardwareKey)
	// Another key under the same name, as after a restore of the app's data.
	if _, err := pl.CreateDeviceKey(key.name, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := key.Sign(rand.Reader, digest, crypto.SHA256); err == nil || !strings.Contains(err.Error(), "wrong signature") {
		t.Fatalf("replaced key: %v", err)
	}
	if err := pl.DeleteDeviceKey(key.name); err != nil {
		t.Fatal(err)
	}
	// The user can still see the device as enrolled and unenroll it.
	e2, err := NewEngine(e.stateDir, pl)
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.RenewNow(context.Background()); err == nil {
		t.Fatal("renewed without the key")
	}
	if err := e2.Unenroll(); err != nil {
		t.Fatal(err)
	}
}

func TestHardwareKeySignsSHA256Only(t *testing.T) {
	pl := &hwPlatform{}
	key, _, err := createHardwareKey(pl, "device-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	n := pl.signed
	for _, tt := range []struct {
		size int
		hash crypto.Hash
	}{{48, crypto.SHA384}, {31, crypto.SHA256}, {32, 0}} {
		if _, err := key.Sign(rand.Reader, make([]byte, tt.size), tt.hash); err == nil {
			t.Errorf("signed %d bytes for %v", tt.size, tt.hash)
		}
	}
	if pl.signed != n {
		t.Fatal("the hardware was used")
	}
}

// The key is made with the Control Plane's challenge, and its attestation goes with the CSR.
func TestAttestation(t *testing.T) {
	c1, c2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tests := []struct {
		name       string
		challenge  bool // offered by the Control Plane
		attestErr  error
		wantAttest bool
	}{
		{"attested", true, nil, true},
		{"old Control Plane, or checks are off", false, nil, false},
		{"phone without attestation", true, errors.New("no attestation keys"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fc := newFakeCloud(t)
			pl := &hwPlatform{attestErr: tt.attestErr}
			e := newHardwareEngine(t, fc, pl)
			check := func(what string, a *api.Attestation, want []byte) {
				t.Helper()
				if !tt.wantAttest {
					if a != nil || len(pl.challenge) != 0 {
						t.Fatalf("%s: attestation %+v, challenge %x", what, a, pl.challenge)
					}
					return
				}
				if a == nil || a.Format != api.AttestationAndroidKey || len(a.Chain) != 1 || !bytes.Equal(pl.challenge, want) {
					t.Fatalf("%s: attestation %+v, challenge %x", what, a, pl.challenge)
				}
			}
			if tt.challenge {
				fc.setChallenge(c1)
			}
			enrollTest(t, e, fc)
			if hardwareName(e) != "device-a" {
				t.Fatal("not a hardware key")
			}
			check("enroll", fc.lastEnrollReq.Attestation, c1)
			if tt.challenge {
				fc.setChallenge(c2)
			}
			fc.certTo = 2 * time.Hour
			if err := e.RenewNow(context.Background()); err != nil {
				t.Fatal(err)
			}
			check("renew", fc.lastRenewReq.Attestation, c2)
		})
	}
}

// Without a challenge that should be there, no key is made: the next try gets one.
func TestAttestationChallengeFails(t *testing.T) {
	for _, tt := range []struct {
		name      string
		challenge []byte
		status    int
	}{{"server error", nil, 500}, {"short", []byte("short"), 200}, {"long", make([]byte, 129), 200}} {
		t.Run(tt.name, func(t *testing.T) {
			fc := newFakeCloud(t)
			pl := &hwPlatform{}
			e := newHardwareEngine(t, fc, pl)
			enrollTest(t, e, fc)
			fc.setChallenge(tt.challenge)
			fc.mu.Lock()
			fc.challengeStatus = tt.status
			fc.mu.Unlock()
			if err := e.RenewNow(context.Background()); err == nil || !strings.Contains(err.Error(), "attestation challenge") {
				t.Fatalf("err = %v", err)
			}
			if got := pl.names(); len(got) != 1 || hardwareName(e) != "device-a" {
				t.Fatalf("keys %v", got)
			}
		})
	}
}

// An app without a key store does not ask for a challenge.
func TestNoChallengeWithoutHardware(t *testing.T) {
	fc := newFakeCloud(t)
	fc.setChallenge(make([]byte, 32))
	e := newHardwareEngine(t, fc, nil)
	enrollTest(t, e, fc)
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.challenges != 0 || fc.lastEnrollReq.Attestation != nil {
		t.Fatalf("%d challenges, attestation %+v", fc.challenges, fc.lastEnrollReq.Attestation)
	}
}
