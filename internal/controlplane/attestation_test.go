package controlplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/attest"
	"github.com/yuky2020/opensase/pkg/attest/attesttest"
)

type attestEnv struct {
	*env
	phone *attesttest.Phone
	now   time.Time
}

func newAttestEnv(t *testing.T) *attestEnv {
	t.Helper()
	phone, err := attesttest.NewPhone(attesttest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ae := &attestEnv{phone: phone, now: time.Now()}
	ae.env = newEnvCfg(t, func(c *Config) {
		c.AndroidApps = []attest.App{attesttest.App}
		c.AttestationRoots = []*x509.Certificate{phone.Root}
		c.Now = func() time.Time { return ae.now }
	})
	ae.setStatus("", 0)
	return ae
}

// setStatus loads a list with one revoked serial number, downloaded age ago.
func (e *attestEnv) setStatus(revoked string, age time.Duration) {
	e.t.Helper()
	entries := ""
	if revoked != "" {
		entries = `"` + revoked + `":{"status":"REVOKED"}`
	}
	list, err := attest.ParseStatusList([]byte(`{"entries":{` + entries + `}}`))
	if err != nil {
		e.t.Fatal(err)
	}
	e.s.attestStatus.Store(&attestStatus{list: list, at: e.now.Add(-age)})
}

func (e *attestEnv) challenge(c *http.Client, path string, body any) []byte {
	e.t.Helper()
	resp, b := e.do(c, "POST", path, body, nil)
	var ch api.AttestationChallenge
	if resp.StatusCode != 200 || json.Unmarshal(b, &ch) != nil || len(ch.Challenge) != attest.ChallengeSize {
		e.t.Fatalf("%s: %d %s", path, resp.StatusCode, b)
	}
	return ch.Challenge
}

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (e *attestEnv) attest(k *ecdsa.PrivateKey, desc attesttest.Key) *api.Attestation {
	e.t.Helper()
	chain, err := e.phone.Attest(&k.PublicKey, desc)
	if err != nil {
		e.t.Fatal(err)
	}
	return &api.Attestation{Format: api.AttestationAndroidKey, Chain: chain}
}

func (e *attestEnv) enrollWith(provisioningKey string, k *ecdsa.PrivateKey, a *api.Attestation) (api.EnrollResponse, tls.Certificate) {
	e.t.Helper()
	resp, b := e.do(e.admin, "POST", "/v1/enroll", api.EnrollRequest{
		ProvisioningKey: provisioningKey, DeviceName: "pixel", Platform: "android", CSRPEM: newCSR(e.t, k), Attestation: a}, nil)
	var er api.EnrollResponse
	if resp.StatusCode != 200 || json.Unmarshal(b, &er) != nil {
		e.t.Fatalf("enroll: %d %s", resp.StatusCode, b)
	}
	return er, keyPair(e.t, er.CertificatePEM, k)
}

func (e *attestEnv) enrollChallenge(provisioningKey string) []byte {
	e.t.Helper()
	return e.challenge(e.admin, "/v1/enroll/challenge", api.AttestationChallengeRequest{ProvisioningKey: provisioningKey})
}

func (e *attestEnv) device(id string) AdminDevice {
	e.t.Helper()
	var devs []AdminDevice
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/devices", nil, 200), &devs); err != nil {
		e.t.Fatal(err)
	}
	for _, d := range devs {
		if d.ID == id {
			return d
		}
	}
	e.t.Fatalf("no device %s", id)
	return AdminDevice{}
}

func TestEnrollAttestation(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(e *attestEnv)
		desc   func(*attesttest.Key)
		attest func(e *attestEnv, k *ecdsa.PrivateKey, a *api.Attestation) *api.Attestation
		want   api.DeviceKeyInfo
	}{
		{name: "tee", want: api.DeviceKeyInfo{KeyProtection: "tee", VerifiedBoot: "verified", KeyResult: "ok"}},
		{name: "strongbox, unlocked", desc: func(k *attesttest.Key) { k.AttestationLevel, k.Level, k.Locked = 2, 2, false },
			want: api.DeviceKeyInfo{KeyProtection: "strongbox", VerifiedBoot: "unverified", KeyResult: "ok"}},
		{name: "none", attest: func(*attestEnv, *ecdsa.PrivateKey, *api.Attestation) *api.Attestation { return nil },
			want: api.DeviceKeyInfo{KeyProtection: "software"}},
		{name: "software level", desc: func(k *attesttest.Key) { k.AttestationLevel, k.Level = 0, 0 },
			want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "software-key"}},
		{name: "made-up challenge", desc: func(k *attesttest.Key) { k.Challenge = make([]byte, 32) },
			want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "wrong-challenge"}},
		{name: "expired challenge", attest: func(e *attestEnv, _ *ecdsa.PrivateKey, a *api.Attestation) *api.Attestation {
			e.now = e.now.Add(attestChallengeTTL + time.Second)
			return a
		}, want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "wrong-challenge"}},
		{name: "other key", attest: func(e *attestEnv, _ *ecdsa.PrivateKey, a *api.Attestation) *api.Attestation {
			return e.attest(newP256(e.t), attesttest.GoodKey(make([]byte, 32)))
		}, want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "wrong-key"}},
		{name: "unknown format", attest: func(_ *attestEnv, _ *ecdsa.PrivateKey, a *api.Attestation) *api.Attestation {
			return &api.Attestation{Format: "tpm", Chain: a.Chain}
		}, want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "unknown-format"}},
		{name: "revoked", setup: func(e *attestEnv) { e.setStatus(e.phone.Serials[0].Text(16), 0) },
			want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "revoked"}},
		{name: "old status list", setup: func(e *attestEnv) { e.setStatus("", attestStatusMaxAge+time.Hour) },
			want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "no-status-list"}},
		{name: "no status list", setup: func(e *attestEnv) { e.s.attestStatus.Store(nil) },
			want: api.DeviceKeyInfo{KeyProtection: "software", KeyResult: "no-status-list"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newAttestEnv(t)
			if tc.setup != nil {
				tc.setup(e)
			}
			pk := e.setupTenant(1)
			desc := attesttest.GoodKey(e.enrollChallenge(pk))
			if tc.desc != nil {
				tc.desc(&desc)
			}
			k := newP256(t)
			a := e.attest(k, desc)
			if tc.attest != nil {
				a = tc.attest(e, k, a)
			}
			er, _ := e.enrollWith(pk, k, a)
			got := e.device(er.DeviceID).DeviceKeyInfo
			if got.KeyResult != "" && got.KeyCheckedAt.IsZero() {
				t.Error("no time")
			}
			got.KeyCheckedAt = time.Time{}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A challenge works once, and only for the provisioning key it was issued for.
func TestEnrollChallengeOnce(t *testing.T) {
	e := newAttestEnv(t)
	pk := e.setupTenant(3)
	c := e.enrollChallenge(pk)
	for i, want := range []string{"tee", "software"} {
		k := newP256(t)
		er, _ := e.enrollWith(pk, k, e.attest(k, attesttest.GoodKey(c)))
		if got := e.device(er.DeviceID); got.KeyProtection != want {
			t.Fatalf("use %d: %+v", i, got.DeviceKeyInfo)
		}
	}
	e.enrollWith(pk, newP256(t), nil)
	if resp, _ := e.do(e.admin, "POST", "/v1/enroll/challenge", api.AttestationChallengeRequest{ProvisioningKey: pk}, nil); resp.StatusCode != 403 {
		t.Fatalf("used up key: %d", resp.StatusCode)
	}
	if resp, _ := e.do(e.admin, "POST", "/v1/enroll/challenge", api.AttestationChallengeRequest{ProvisioningKey: "x"}, nil); resp.StatusCode != 400 {
		t.Fatalf("no provisioning key: %d", resp.StatusCode)
	}
	if resp, _ := e.do(e.admin, "POST", "/v1/renew/challenge", nil, nil); resp.StatusCode != 401 {
		t.Fatalf("renew challenge without a certificate: %d", resp.StatusCode)
	}
}

func TestRenewAttestation(t *testing.T) {
	e := newAttestEnv(t)
	pk := e.setupTenant(2)
	k := newP256(t)
	er, cert := e.enrollWith(pk, k, e.attest(k, attesttest.GoodKey(e.enrollChallenge(pk))))

	renew := func(cert *tls.Certificate, want int, mod func(k *ecdsa.PrivateKey, d *attesttest.Key) *api.Attestation) {
		t.Helper()
		c := e.client(cert)
		k := newP256(t)
		desc := attesttest.GoodKey(e.challenge(c, "/v1/renew/challenge", nil))
		var a *api.Attestation
		if mod != nil {
			a = mod(k, &desc)
		} else {
			a = e.attest(k, desc)
		}
		resp, b := e.do(c, "POST", "/v1/renew", api.RenewRequest{CSRPEM: newCSR(t, k), Attestation: a}, nil)
		if resp.StatusCode != want {
			t.Fatalf("renew: %d %s, want %d", resp.StatusCode, b, want)
		}
		if want == 200 {
			var rr api.RenewResponse
			if err := json.Unmarshal(b, &rr); err != nil {
				t.Fatal(err)
			}
			*cert = keyPair(t, rr.CertificatePEM, k)
		}
	}
	renew(&cert, 200, nil)
	none := func(*ecdsa.PrivateKey, *attesttest.Key) *api.Attestation { return nil }
	renew(&cert, 422, none)
	renew(&cert, 422, func(k *ecdsa.PrivateKey, d *attesttest.Key) *api.Attestation {
		d.AttestationLevel, d.Level = 0, 0
		return e.attest(k, *d)
	})
	renew(&cert, 422, func(k *ecdsa.PrivateKey, d *attesttest.Key) *api.Attestation {
		d.Challenge = make([]byte, 32)
		return e.attest(k, *d)
	})
	// The refused renewals left the current certificate alone.
	if resp, _ := e.do(e.client(&cert), "GET", "/v1/snapshot", nil, nil); resp.StatusCode != 200 {
		t.Fatalf("snapshot: %d", resp.StatusCode)
	}
	// Without a current list, the device goes on; a certificate on the list ends it.
	e.setStatus("", 30*24*time.Hour)
	renew(&cert, 200, nil)
	e.s.attestStatus.Store(nil)
	renew(&cert, 200, nil)
	e.setStatus(e.phone.Serials[0].Text(16), 0)
	renew(&cert, 422, nil)
	e.setStatus("", 0)
	if d := e.device(er.DeviceID); d.KeyProtection != "tee" || d.KeyMoved || d.KeyResult != "ok" {
		t.Fatalf("%+v", d.DeviceKeyInfo)
	}

	// A software device renews as before, and moves to hardware once.
	er2, cert2 := e.enrollWith(pk, newP256(t), nil)
	renew(&cert2, 200, none)
	if d := e.device(er2.DeviceID); d.KeyProtection != "software" || d.KeyResult != "" {
		t.Fatalf("%+v", d.DeviceKeyInfo)
	}
	// Not with another device's challenge.
	theirs := e.challenge(e.client(&cert), "/v1/renew/challenge", nil)
	renew(&cert2, 200, func(k *ecdsa.PrivateKey, d *attesttest.Key) *api.Attestation {
		d.Challenge = theirs
		return e.attest(k, *d)
	})
	if d := e.device(er2.DeviceID); d.KeyProtection != "software" || d.KeyResult != "wrong-challenge" {
		t.Fatalf("%+v", d.DeviceKeyInfo)
	}
	renew(&cert2, 200, nil)
	if d := e.device(er2.DeviceID); d.KeyProtection != "tee" || !d.KeyMoved {
		t.Fatalf("%+v", d.DeviceKeyInfo)
	}
	renew(&cert2, 422, none)

	// The user's export has it too.
	b := e.adminDo("POST", "/v1/admin/tenants/acme/users/"+er2.UserID+"/export", nil, 200)
	var ex api.UserExport
	if json.Unmarshal(b, &ex) != nil || len(ex.Devices) != 2 || ex.Devices[0].KeyProtection != "tee" || ex.Devices[0].KeyCheckedAt.IsZero() {
		t.Fatalf("export: %s", b)
	}
}

// Without allowed apps nothing is checked: clients get 404 for a challenge and go without.
func TestAttestationOff(t *testing.T) {
	e := newEnv(t)
	pk := e.setupTenant(1)
	if resp, _ := e.do(e.admin, "POST", "/v1/enroll/challenge", api.AttestationChallengeRequest{ProvisioningKey: pk}, nil); resp.StatusCode != 404 {
		t.Fatalf("enroll challenge: %d", resp.StatusCode)
	}
	_, cert := e.enroll(pk)
	if resp, _ := e.do(e.client(&cert), "POST", "/v1/renew/challenge", nil, nil); resp.StatusCode != 404 {
		t.Fatalf("renew challenge: %d", resp.StatusCode)
	}
}

func TestAttestStatusRefresh(t *testing.T) {
	const good = `{"entries":{"ab":{"status":"REVOKED"}}}`
	body, code := good, 200
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	e := newAttestEnv(t)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "status.json")
	reset := func() { e.s.attestStatus.Store(nil) }
	loaded := func() int {
		if st := e.s.attestStatus.Load(); st != nil {
			return st.list.Len()
		}
		return -1
	}

	reset()
	if err := e.s.refreshAttestStatus(ctx, file, srv.URL); err != nil || loaded() != 1 || hits != 1 {
		t.Fatalf("download: %v, %d entries, %d requests", err, loaded(), hits)
	}
	// After a restart the cached copy is used, and not downloaded again right away.
	reset()
	if err := e.s.refreshAttestStatus(ctx, file, srv.URL); err != nil || loaded() != 1 || hits != 1 {
		t.Fatalf("restart: %v, %d entries, %d requests", err, loaded(), hits)
	}
	// A failed or bad download keeps the list and its age.
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		body string
		code int
	}{{good, 503}, {"<html>", 200}, {"{}", 200}} {
		reset()
		body, code = bad.body, bad.code
		if err := e.s.refreshAttestStatus(ctx, file, srv.URL); err == nil || loaded() != 1 {
			t.Fatalf("%+v: %v, %d entries", bad, err, loaded())
		}
		if st := e.s.attestStatus.Load(); time.Since(st.at) < 47*time.Hour {
			t.Fatalf("%+v: age %v", bad, time.Since(st.at))
		}
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != good {
		t.Fatalf("cached copy %q %v", b, err)
	}
	// File only: a replaced file is read again; a missing one is an error.
	if err := os.WriteFile(file, []byte(strings.Replace(good, `{"ab"`, `{"cd":{},"ab"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.s.refreshAttestStatus(ctx, file, ""); err != nil || loaded() != 2 {
		t.Fatalf("file: %v, %d entries", err, loaded())
	}
	if err := e.s.refreshAttestStatus(ctx, file+".none", ""); err == nil {
		t.Fatal("missing file accepted")
	}
}
