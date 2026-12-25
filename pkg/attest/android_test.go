package attest_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/attest"
	"github.com/yuky2020/opensase/pkg/attest/attesttest"
)

func reason(t *testing.T, err error) attest.Reason {
	t.Helper()
	if err == nil {
		return ""
	}
	var e *attest.Error
	if !errors.As(err, &e) {
		t.Fatalf("not an *attest.Error: %v", err)
	}
	return e.Reason
}

func readChain(t *testing.T, name string) ([][]byte, *ecdsa.PublicKey) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var chain [][]byte
	for {
		var p *pem.Block
		if p, b = pem.Decode(b); p == nil {
			break
		}
		chain = append(chain, p.Bytes)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	return chain, leaf.PublicKey.(*ecdsa.PublicKey)
}

// TestRecordedChains verifies chains of real phones against the pinned roots.
func TestRecordedChains(t *testing.T) {
	roots, err := attest.GoogleRoots()
	if err != nil {
		t.Fatal(err)
	}
	const collector = "com.google.wireless.android.security.attestationverifier.collector=10:39:38:ee:45:37:e5:9e:8e:e7:92:f6:54:50:4f:b8:34:6f:c6:b3:46:d0:bb:c4:41:5f:c3:39:fc:fc:8e:c1"
	const store = "com.android.vending=f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"
	apps, err := attest.ParseApps(collector + ", " + store)
	if err != nil {
		t.Fatal(err)
	}
	v := &attest.Verifier{Roots: roots, Apps: apps}
	at := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	tests := []struct {
		file   string
		now    time.Time
		want   attest.Reason
		level  attest.Level
		boot   attest.BootState
		revoke string // serial number
	}{
		{file: "xperia10-android13-tee.pem", now: at(2026, 12, 24), level: attest.LevelTEE, boot: attest.BootVerified},
		{file: "pixel3-android9-tee.pem", now: at(2026, 12, 24), level: attest.LevelTEE, boot: attest.BootUnverified},
		{file: "pixel3-android9-tee.pem", now: at(2040, 1, 1), level: attest.LevelTEE, boot: attest.BootUnverified}, // factory key, expired certificates
		{file: "pixel3-android9-tee.pem", now: at(2026, 12, 24), revoke: "5014131950868983053", want: attest.ReasonRevoked},
		{file: "pixel9pro-android16-tee-rkp.pem", now: at(2025, 9, 28), want: attest.ReasonKeyUse}, // may also verify
		{file: "pixel9pro-android16-tee-rkp.pem", now: at(2026, 12, 24), want: attest.ReasonExpired},
		{file: "android17-tee-2026-root.pem", now: at(2026, 11, 10), want: attest.ReasonKeyUse},
	}
	for _, tc := range tests {
		chain, key := readChain(t, tc.file)
		var list *attest.StatusList
		if tc.revoke != "" {
			if list, err = attest.ParseStatusList([]byte(`{"entries":{"` + tc.revoke + `":{"status":"REVOKED"}}}`)); err != nil {
				t.Fatal(err)
			}
		}
		res, err := v.Verify(chain, key, list, tc.now)
		if got := reason(t, err); got != tc.want {
			t.Errorf("%s at %s: %v, want %q", tc.file, tc.now.Format(time.DateOnly), err, tc.want)
			continue
		}
		if err == nil && (res.Level != tc.level || res.Boot != tc.boot || len(res.Challenge) == 0) {
			t.Errorf("%s: %+v", tc.file, res)
		}
	}
}

func TestVerify(t *testing.T) {
	phone, err := attesttest.NewPhone(attesttest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := attesttest.NewPhone(attesttest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := &attest.Verifier{Roots: []*x509.Certificate{phone.Root}, Apps: []attest.App{attesttest.App}}
	challenge := []byte("challenge")
	tests := []struct {
		name  string
		key   func(*attesttest.Key)
		chain func([][]byte) [][]byte
		pub   *ecdsa.PublicKey
		want  attest.Reason
		level attest.Level
		boot  attest.BootState
	}{
		{name: "TEE", level: attest.LevelTEE, boot: attest.BootVerified},
		{name: "StrongBox", key: func(k *attesttest.Key) { k.AttestationLevel, k.Level = 2, 2 }, level: attest.LevelStrongBox, boot: attest.BootVerified},
		{name: "own operating system", key: func(k *attesttest.Key) { k.Boot = 1 }, level: attest.LevelTEE, boot: attest.BootSelfSigned},
		{name: "unlocked", key: func(k *attesttest.Key) { k.Locked = false }, level: attest.LevelTEE, boot: attest.BootUnverified},
		{name: "failed boot", key: func(k *attesttest.Key) { k.Boot = 3 }, level: attest.LevelTEE, boot: attest.BootFailed},
		{name: "unknown boot state", key: func(k *attesttest.Key) { k.Boot = 9 }, level: attest.LevelTEE, boot: attest.BootUnverified},
		{name: "software key", key: func(k *attesttest.Key) { k.AttestationLevel, k.Level = 0, 0 }, want: attest.ReasonSoftware},
		{name: "software attestation of a hardware key", key: func(k *attesttest.Key) { k.AttestationLevel = 0 }, want: attest.ReasonSoftware},
		{name: "unknown level", key: func(k *attesttest.Key) { k.AttestationLevel, k.Level = 3, 3 }, want: attest.ReasonSoftware},
		{name: "imported key", key: func(k *attesttest.Key) { k.Origin = 2 }, want: attest.ReasonKeyUse},
		{name: "key for more than signing", key: func(k *attesttest.Key) { k.Purposes = []int{2, 3} }, want: attest.ReasonKeyUse},
		{name: "attestation key", key: func(k *attesttest.Key) { k.Purposes = []int{7} }, want: attest.ReasonKeyUse},
		{name: "wrong package", key: func(k *attesttest.Key) { k.Packages = []string{"evil"} }, want: attest.ReasonApp},
		{name: "wrong signer", key: func(k *attesttest.Key) { k.Signers = [][]byte{make([]byte, 32)} }, want: attest.ReasonApp},
		{name: "one more signer", key: func(k *attesttest.Key) { k.Signers = append(k.Signers, make([]byte, 32)) }, want: attest.ReasonApp},
		{name: "shared user ID", key: func(k *attesttest.Key) { k.Packages = append(k.Packages, "evil") }, want: attest.ReasonApp},
		{name: "no app", key: func(k *attesttest.Key) { k.Packages, k.Signers = nil, nil }, want: attest.ReasonApp},
		{name: "every app", key: func(k *attesttest.Key) { k.AllApps = true }, want: attest.ReasonApp},
		{name: "other key", pub: &key2.PublicKey, want: attest.ReasonWrongKey},
		{name: "no chain", chain: func([][]byte) [][]byte { return nil }, want: attest.ReasonUntrusted},
		{name: "leaf only", chain: func(c [][]byte) [][]byte { return c[:1] }, want: attest.ReasonUntrusted},
		{name: "no root", chain: func(c [][]byte) [][]byte { return c[:3] }, want: attest.ReasonUntrusted},
		{name: "other root", chain: func(c [][]byte) [][]byte { return append(slices.Clone(c[:3]), other.Root.Raw) }, want: attest.ReasonUntrusted},
		{name: "pinned root under another phone's chain", chain: func([][]byte) [][]byte {
			c, err := other.Attest(&key.PublicKey, attesttest.GoodKey(challenge))
			if err != nil {
				t.Fatal(err)
			}
			return append(c[:3], phone.Root.Raw)
		}, want: attest.ReasonUntrusted},
		{name: "garbage", chain: func(c [][]byte) [][]byte { return [][]byte{{1}, {2}, {3}} }, want: attest.ReasonMalformed},
		{name: "too many certificates", chain: func(c [][]byte) [][]byte { return slices.Repeat(c, 3) }, want: attest.ReasonUntrusted},
		{name: "fake description signed by an attested key", chain: func(c [][]byte) [][]byte {
			// key is genuine and attested; it signs a description that says the same of key2.
			ext, err := attesttest.GoodKey(challenge).Extension()
			if err != nil {
				t.Fatal(err)
			}
			parent, err := x509.ParseCertificate(c[0])
			if err != nil {
				t.Fatal(err)
			}
			fake, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, ExtraExtensions: []pkix.Extension{ext}}, parent, &key2.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			return append([][]byte{fake}, c...)
		}, pub: &key2.PublicKey, want: attest.ReasonUntrusted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k := attesttest.GoodKey(challenge)
			if tc.key != nil {
				tc.key(&k)
			}
			chain, err := phone.Attest(&key.PublicKey, k)
			if err != nil {
				t.Fatal(err)
			}
			if tc.chain != nil {
				chain = tc.chain(chain)
			}
			pub := tc.pub
			if pub == nil {
				pub = &key.PublicKey
			}
			res, err := v.Verify(chain, pub, nil, time.Now())
			if got := reason(t, err); got != tc.want {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			if err == nil && (res.Level != tc.level || res.Boot != tc.boot || string(res.Challenge) != string(challenge)) {
				t.Fatalf("%+v", res)
			}
		})
	}

	// Each certificate above the leaf can be revoked.
	chain, err := phone.Attest(&key.PublicKey, attesttest.GoodKey(challenge))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range phone.Serials {
		list, err := attest.ParseStatusList([]byte(`{"entries":{"` + s.Text(16) + `":{"status":"SUSPENDED"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(chain, &key.PublicKey, list, time.Now()); reason(t, err) != attest.ReasonRevoked {
			t.Errorf("serial %x revoked: %v", s, err)
		}
	}
}

func TestVerifyPeriod(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		factory bool
		want    attest.Reason
	}{{false, attest.ReasonExpired}, {true, ""}} {
		p, err := attesttest.NewPhone(attesttest.Options{Factory: tc.factory, NotAfter: time.Now().Add(-time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		chain, err := p.Attest(&key.PublicKey, attesttest.GoodKey([]byte("c")))
		if err != nil {
			t.Fatal(err)
		}
		v := &attest.Verifier{Roots: []*x509.Certificate{p.Root}, Apps: []attest.App{attesttest.App}}
		if _, err := v.Verify(chain, &key.PublicKey, nil, time.Now()); reason(t, err) != tc.want {
			t.Errorf("factory %v: %v, want %q", tc.factory, err, tc.want)
		}
		if _, err := v.Verify(chain, &key.PublicKey, nil, time.Now().AddDate(-20, 0, 0)); reason(t, err) != attest.ReasonExpired {
			t.Errorf("factory %v before its period: %v", tc.factory, err)
		}
	}
}

func TestParseApps(t *testing.T) {
	d := sha256.Sum256([]byte("cert"))
	h := hex.EncodeToString(d[:])
	apps, err := attest.ParseApps(" a.b = " + h + " ,, c=" + h)
	if err != nil || len(apps) != 2 || apps[0] != (attest.App{Package: "a.b", CertSHA256: d}) || apps[1].Package != "c" {
		t.Fatalf("%+v %v", apps, err)
	}
	if apps, err := attest.ParseApps(""); err != nil || apps != nil {
		t.Fatalf("empty: %v %v", apps, err)
	}
	for _, s := range []string{"a", "a=", "a=zz", "a=" + h[2:], "=" + h} {
		if _, err := attest.ParseApps(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestStatusList(t *testing.T) {
	for _, s := range []string{"", "[]", "{}", `{"entries":null}`, `{"entries":[]}`} {
		if _, err := attest.ParseStatusList([]byte(s)); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	l, err := attest.ParseStatusList([]byte(`{"entries":{"cc1a":{"status":"REVOKED"},"66":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}`))
	if err != nil || l.Len() != 2 {
		t.Fatalf("%v %v", l, err)
	}
	for n, want := range map[int64]bool{0xcc1a: true, 0x66: true, 66: false, 0: false} {
		if l.Revoked(big.NewInt(n)) != want {
			t.Errorf("%x: %v", n, !want)
		}
	}
	if (*attest.StatusList)(nil).Revoked(big.NewInt(1)) {
		t.Error("nil list")
	}
}

func FuzzVerify(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	p, err := attesttest.NewPhone(attesttest.Options{})
	if err != nil {
		f.Fatal(err)
	}
	chain, err := p.Attest(&key.PublicKey, attesttest.GoodKey([]byte("c")))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(chain[0])
	v := &attest.Verifier{Roots: []*x509.Certificate{p.Root}, Apps: []attest.App{attesttest.App}}
	f.Fuzz(func(t *testing.T, leaf []byte) {
		res, err := v.Verify([][]byte{leaf, chain[1], chain[2], chain[3]}, &key.PublicKey, nil, time.Now())
		if err == nil && string(res.Challenge) != "c" {
			t.Fatal("a changed leaf was accepted")
		}
	})
}
