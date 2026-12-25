package controlplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/mobile"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/attest/attesttest"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
	"github.com/yuky2020/opensase/pkg/store"
)

const day = 24 * time.Hour

// returnClient is client for a return connection.
func (e *env) returnClient(cert *tls.Certificate) *http.Client {
	cfg := pqsession.Harden(&tls.Config{RootCAs: e.root, ServerName: "localhost", NextProtos: []string{api.ReturnALPN, "http/1.1"}})
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 20 * time.Second}
}

// doReturn asks for a new certificate and checks the status and the reason of a refusal.
func (e *env) doReturn(path string, cert tls.Certificate, code string, want int, reason string) tls.Certificate {
	e.t.Helper()
	k := newP256(e.t)
	resp, body := e.do(e.returnClient(&cert), "POST", path, api.DeviceReturnRequest{RenewRequest: api.RenewRequest{CSRPEM: newCSR(e.t, k)}, Code: code}, nil)
	if resp.StatusCode != want {
		e.t.Fatalf("return: %d want %d: %s", resp.StatusCode, want, body)
	}
	if want != http.StatusOK {
		var ref api.ReturnRefused
		if err := json.Unmarshal(body, &ref); err != nil || ref.Reason != reason || ref.Error == "" {
			e.t.Fatalf("refusal %s (%v), want reason %q", body, err, reason)
		}
		return tls.Certificate{}
	}
	var rr api.RenewResponse
	if err := json.Unmarshal(body, &rr); err != nil {
		e.t.Fatal(err)
	}
	return keyPair(e.t, rr.CertificatePEM, k)
}

func (e *env) snapshotStatus(cert tls.Certificate) int {
	e.t.Helper()
	resp, _ := e.do(e.client(&cert), "GET", "/v1/snapshot", nil, nil)
	return resp.StatusCode
}

func (e *env) auditMethods(tenant string) []string {
	e.t.Helper()
	var out []string
	var es []api.AuditEntry
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/audit?tenant="+tenant, nil, 200), &es); err != nil {
		e.t.Fatal(err)
	}
	for _, a := range es {
		out = append(out, a.Method)
	}
	return out
}

func (c *localClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func newReturnEnv(t *testing.T) (*env, *localClock) {
	t.Helper()
	c := &localClock{t: time.Now()}
	return newEnvCfg(t, func(cfg *Config) { cfg.Now = c.now }), c
}

// A certificate that has really expired: refused by a normal handshake, and accepted on the
// return routes only.
func TestReturnExpiredCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	er, cert := e.enroll(e.setupTenant(1))
	ca, err := e.s.cfg.Authority.TenantCA(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(ca *pki.CA, serial int64, notAfter time.Time) tls.Certificate {
		k := newP256(t)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: er.DeviceID},
			NotBefore: notAfter.Add(-time.Minute), NotAfter: notAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs: []*url.URL{pki.DeviceURI("acme", er.DeviceID)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &k.PublicKey, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: k}
	}
	expired := leaf(ca, 4242, time.Now().Add(-time.Minute))
	if err := e.s.cfg.Store.RenewDeviceCert(t.Context(), er.DeviceID, cert.Leaf.SerialNumber.String(), "4242", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.cfg.Store.ForgetPrevDeviceSerial(t.Context(), er.DeviceID, "4242"); err != nil {
		t.Fatal(err)
	}

	if _, err := e.client(&expired).Get(e.srv.URL + "/v1/snapshot"); err == nil {
		t.Fatal("a normal connection accepted an expired certificate")
	}
	rc := e.returnClient(&expired)
	for _, p := range []string{"/v1/snapshot", "/v1/edges", "/v1/edge/peers", "/v1/connector/config", "/v1/isolation/config"} {
		if resp, _ := e.do(rc, "GET", p, nil, nil); resp.StatusCode != 401 {
			t.Errorf("GET %s on a return connection: %d", p, resp.StatusCode)
		}
	}
	for _, p := range []string{"/v1/renew", "/v1/decide", "/v1/flows", "/v1/device/reauth", "/v1/connector/renew", "/v1/isolation/renew"} {
		if resp, _ := e.do(rc, "POST", p, struct{}{}, nil); resp.StatusCode != 401 {
			t.Errorf("POST %s on a return connection: %d", p, resp.StatusCode)
		}
	}

	// The same names in a certificate that the organisation's CA did not issue.
	otherRoot, _ := pki.NewRootCA("other")
	otherCA, err := otherRoot.NewTenantCA("acme")
	if err != nil {
		t.Fatal(err)
	}
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	betaCA, err := e.s.cfg.Authority.TenantCA(t.Context(), "beta")
	if err != nil {
		t.Fatal(err)
	}
	e.s.pool.Store(e.s.cfg.Authority.ClientCAPool())
	e.doReturn("/v1/device/return", leaf(otherCA, 4242, time.Now().Add(-time.Minute)), "", 401, "")
	e.doReturn("/v1/device/return", leaf(betaCA, 4242, time.Now().Add(-time.Minute)), "", 401, "")
	// The key is proven by the handshake: another key with the right certificate does not connect.
	if _, err := e.returnClient(&tls.Certificate{Certificate: expired.Certificate, PrivateKey: newP256(t)}).Post(e.srv.URL+"/v1/device/return", "application/json", nil); err == nil {
		t.Error("a certificate without its key was accepted")
	}
	if _, err := e.returnClient(nil).Post(e.srv.URL+"/v1/device/return", "application/json", nil); err == nil {
		t.Error("a return connection without a certificate was accepted")
	}
	// The return routes are closed on a normal connection, also with a good certificate.
	edge := e.edgeCert()
	if resp, _ := e.do(e.client(&edge), "POST", "/v1/device/return", struct{}{}, nil); resp.StatusCode != 401 {
		t.Errorf("return on a normal connection: %d", resp.StatusCode)
	}
	if resp, _ := e.do(e.returnClient(&edge), "POST", "/v1/device/return", struct{}{}, nil); resp.StatusCode != 403 {
		t.Errorf("return of an edge: %d", resp.StatusCode)
	}

	// The key must be new.
	resp, _ := e.do(rc, "POST", "/v1/device/return", api.RenewRequest{CSRPEM: newCSR(t, expired.PrivateKey.(*ecdsa.PrivateKey))}, nil)
	if resp.StatusCode != 400 {
		t.Errorf("return with the same key: %d", resp.StatusCode)
	}
	lost := e.doReturn("/v1/device/return", expired, "", 200, "")
	cur := e.doReturn("/v1/device/return", expired, "", 200, "") // the first response was lost
	if id, err := pki.ParseURI(cur.Leaf.URIs[0].String()); err != nil || id.DeviceID != er.DeviceID || id.TenantID != "acme" {
		t.Fatalf("identity after the return: %+v %v", id, err)
	}
	if d := time.Until(cur.Leaf.NotAfter); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("validity %v", d)
	}
	if got := e.snapshotStatus(lost); got != 403 {
		t.Errorf("certificate of the lost response: %d", got)
	}
	if got := e.snapshotStatus(cur); got != 200 {
		t.Fatalf("snapshot after the return: %d", got)
	}
	// Now the old certificate is dead, and using it leaves one entry in the audit log.
	for range 3 {
		e.doReturn("/v1/device/return", expired, "", 403, api.ReturnSuperseded)
	}
	n := 0
	for _, m := range e.auditMethods("acme") {
		if m == "return.superseded" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d audit entries for the superseded certificate, want 1", n)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/devices/"+er.DeviceID+"/revoke", nil, 204)
	e.doReturn("/v1/device/return", cur, "", 403, api.ReturnRevoked)
}

func TestReturnWindowAndReadmission(t *testing.T) {
	t.Parallel()
	e, c := newReturnEnv(t)
	er, cert := e.enroll(e.setupTenant(1))
	base := "/v1/admin/tenants/acme"
	readmit := base + "/devices/" + er.DeviceID + "/readmit"

	if got := string(e.adminDo("GET", base+"/device-return", nil, 200)); !strings.Contains(got, `"windowDays":30`) {
		t.Fatalf("default window: %s", got)
	}
	for _, bad := range []any{api.DeviceReturnSettings{WindowDays: -1}, api.DeviceReturnSettings{WindowDays: 91}, struct{}{}} {
		e.adminDo("PUT", base+"/device-return", bad, 400)
	}
	c.add(30*day + 23*time.Hour) // the certificate lasts one day
	cert = e.doReturn("/v1/device/return", cert, "", 200, "")
	e.snapshotStatus(cert)

	// The certificate dates are real, so the next one expires about 30 days before c.
	c.add(2 * day)
	e.doReturn("/v1/device/return", cert, "", 403, api.ReturnNeedsReadmission)
	dev := func() AdminDevice {
		var ds []AdminDevice
		_ = json.Unmarshal(e.adminDo("GET", base+"/devices", nil, 200), &ds)
		return ds[0]
	}
	if d := dev(); d.ReturnAskedAt.IsZero() || !d.ReadmittedUntil.IsZero() {
		t.Fatalf("device waiting for a readmission: %+v", d.ReturnInfo)
	}
	// Nobody can sign in here: the tenant has no identity provider.
	resp, body := e.do(e.returnClient(&cert), "POST", "/v1/device/return/sign-in", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil)
	if resp.StatusCode != 409 || !strings.Contains(string(body), api.ReturnNeedsReadmission) {
		t.Fatalf("sign-in without a provider: %d %s", resp.StatusCode, body)
	}

	viewer := map[string]string{"Authorization": "Bearer " + e.mintTenantToken("acme", api.TenantRoleViewer)}
	if resp, _ := e.do(e.admin, "POST", readmit, nil, viewer); resp.StatusCode != 403 {
		t.Errorf("readmission by a viewer: %d", resp.StatusCode)
	}
	e.adminDo("POST", base+"/devices/nope/readmit", nil, 404)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/beta/devices/"+er.DeviceID+"/readmit", nil, 404)

	// A readmission ends after 24 hours.
	e.adminDo("POST", readmit, nil, 200)
	if d := dev(); d.ReadmittedUntil.IsZero() {
		t.Fatal("readmission not shown")
	}
	c.add(day + time.Minute)
	e.doReturn("/v1/device/return", cert, "", 403, api.ReturnNeedsReadmission)
	// It is good for one return, which may be repeated if the response was lost.
	e.adminDo("POST", readmit, nil, 200)
	e.doReturn("/v1/device/return", cert, "", 200, "")
	next := e.doReturn("/v1/device/return", cert, "", 200, "")
	if d := dev(); !d.ReturnAskedAt.IsZero() || !d.ReadmittedUntil.IsZero() {
		t.Fatalf("after the return: %+v", d.ReturnInfo)
	}
	c.add(2 * time.Hour)
	e.doReturn("/v1/device/return", cert, "", 403, api.ReturnNeedsReadmission) // too late to repeat
	if got := e.snapshotStatus(next); got != 200 {
		t.Fatalf("snapshot: %d", got)
	}
	e.doReturn("/v1/device/return", next, "", 403, api.ReturnNeedsReadmission) // used up

	// With a window of 0 even a certificate that just expired needs a readmission.
	c.set(time.Now().Add(day + time.Minute))
	e.adminDo("PUT", base+"/device-return", api.DeviceReturnSettings{WindowDays: 0}, 200)
	e.doReturn("/v1/device/return", next, "", 403, api.ReturnNeedsReadmission)
	e.adminDo("PUT", base+"/device-return", api.DeviceReturnSettings{WindowDays: 90}, 200)
	e.doReturn("/v1/device/return", next, "", 200, "")

	e.adminDo("POST", base+"/devices/"+er.DeviceID+"/revoke", nil, 204)
	e.adminDo("POST", readmit, nil, 409)
}

func TestReturnSignIn(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.Devices = true; a.PortalRole = "" })
	other := addLocalUser(t, e, "u2", "bob@acme.example", func(a *store.LocalAccount) { a.Devices = true })
	enroll := func() (string, tls.Certificate) {
		t.Helper()
		c.add(30 * time.Second)
		_, _, tok := getPage(t, e, "/v1/enroll/local/acme/start?return_to=opensase%3A%2F%2Fenroll")
		resp, body := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed))
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if loc.Query().Get("code") == "" {
			t.Fatalf("enrol: %d %s", resp.StatusCode, body)
		}
		er, cert := e.enroll(loc.Query().Get("code"))
		return er.DeviceID, cert
	}
	id, cert := enroll()
	_, cert2 := enroll()
	c.add(60 * day)
	e.doReturn("/v1/device/return", cert, "", 403, api.ReturnNeedsSignIn)
	e.doReturn("/v1/device/return", cert, "made-up", 403, api.ReturnNeedsSignIn)

	signIn := func(cert tls.Certificate, email string, seed []byte) url.Values {
		t.Helper()
		c.add(30 * time.Second)
		resp, body := e.do(e.returnClient(&cert), "POST", "/v1/device/return/sign-in", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil)
		var rr api.ReauthResponse
		if resp.StatusCode != 200 || json.Unmarshal(body, &rr) != nil {
			t.Fatalf("sign-in request: %d %s", resp.StatusCode, body)
		}
		u, _ := url.Parse(rr.URL)
		_, _, tok := getPage(t, e, u.RequestURI())
		r2, page := postForm(t, e, "acme", tok, email, localTestPassword, codeNow(e, seed))
		loc, err := url.Parse(r2.Header.Get("Location"))
		if err != nil || r2.StatusCode != http.StatusSeeOther {
			t.Fatalf("sign-in: %d %s", r2.StatusCode, page)
		}
		return loc.Query()
	}
	if q := signIn(cert, "bob@acme.example", other); q.Get("result") != "denied" || q.Has("code") {
		t.Fatalf("sign-in of another user: %v", q)
	}
	before, _ := e.s.cfg.Store.GetDevice(t.Context(), id)
	q := signIn(cert, "ana@acme.example", seed)
	code := q.Get("code")
	if q.Get("result") != "ok" || code == "" {
		t.Fatalf("sign-in of the owner: %v", q)
	}
	// The sign-in alone changes nothing, and its code is only for the device that asked.
	if d, _ := e.s.cfg.Store.GetDevice(t.Context(), id); !d.AuthAt.Equal(before.AuthAt) {
		t.Error("the sign-in time moved before the return")
	}
	e.doReturn("/v1/device/return", cert, "", 403, api.ReturnNeedsSignIn)
	e.doReturn("/v1/device/return", cert2, code, 403, api.ReturnNeedsSignIn)
	c.add(returnCodeTTL + time.Second)
	e.doReturn("/v1/device/return", cert, code, 403, api.ReturnNeedsSignIn) // expired

	code = signIn(cert, "ana@acme.example", seed).Get("code")
	e.doReturn("/v1/device/return", cert, code, 200, "")
	next := e.doReturn("/v1/device/return", cert, code, 200, "") // the response was lost
	if d, _ := e.s.cfg.Store.GetDevice(t.Context(), id); !d.AuthAt.After(before.AuthAt) {
		t.Error("the sign-in time did not move with the return")
	}
	if got := e.snapshotStatus(next); got != 200 {
		t.Fatalf("snapshot: %d", got)
	}
	e.doReturn("/v1/device/return", next, code, 403, api.ReturnNeedsSignIn) // used up

	// A user who is no longer active.
	if err := e.s.cfg.Store.PutSCIMUser(t.Context(), store.SCIMUser{ID: "u1", TenantID: "acme", Email: "ana@acme.example"}); err != nil {
		t.Fatal(err)
	}
	e.doReturn("/v1/device/return", next, "", 403, api.ReturnRevoked)
}

func TestReturnConnectorAndIsolationNode(t *testing.T) {
	t.Parallel()
	e, c := newReturnEnv(t)
	e.setupTenant(1)
	con := e.createConnector("acme", "c1", "default")
	_, ccert := e.enrollConnector(con.ProvisioningKey)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-1"}, 201)
	node := e.createIsolationNode("n1", "edge-1")
	_, ncert := e.enrollIsolationNode(node.ProvisioningKey)

	for _, tc := range []struct {
		name, path, wrong, config, readmit string
		cert                               tls.Certificate
	}{
		{"connector", "/v1/connector/return", "/v1/isolation/return", "/v1/connector/config", "/v1/admin/tenants/acme/connectors/" + con.Connector.ID + "/readmit", ccert},
		{"isolation node", "/v1/isolation/return", "/v1/device/return", "/v1/isolation/config", "/v1/admin/isolation-nodes/" + node.Node.ID + "/readmit", ncert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			c.set(start.Add(20 * day))
			e.doReturn(tc.wrong, tc.cert, "", 403, "")
			cert := e.doReturn(tc.path, tc.cert, "", 200, "")
			if resp, body := e.do(e.client(&cert), "GET", tc.config, nil, nil); resp.StatusCode != 200 {
				t.Fatalf("config after the return: %d %s", resp.StatusCode, body)
			}
			e.doReturn(tc.path, tc.cert, "", 403, api.ReturnSuperseded)
			c.set(start.Add(200 * day))
			e.doReturn(tc.path, cert, "", 403, api.ReturnNeedsReadmission)
			e.adminDo("POST", tc.readmit, nil, 200)
			e.doReturn(tc.path, cert, "", 200, "")
		})
	}
	c.set(time.Now())
	pending := e.createConnector("acme", "c2", "default")
	e.adminDo("POST", "/v1/admin/tenants/acme/connectors/"+pending.Connector.ID+"/readmit", nil, 404) // never enrolled
}

// A device whose key is in hardware returns only with a new attested key.
func TestReturnAttestation(t *testing.T) {
	t.Parallel()
	e := newAttestEnv(t)
	e.setStatus("", 0)
	pk := e.setupTenant(1)
	k := newP256(t)
	er, cert := e.enrollWith(pk, k, e.attest(k, attesttest.GoodKey(e.enrollChallenge(pk))))
	if d := e.device(er.DeviceID); d.KeyProtection == api.KeySoftware {
		t.Fatalf("enrolled key: %+v", d.DeviceKeyInfo)
	}
	e.doReturn("/v1/device/return", cert, "", 422, api.ReturnHardwareKey)
	rc := e.returnClient(&cert)
	nk := newP256(t)
	a := e.attest(nk, attesttest.GoodKey(e.challenge(rc, "/v1/device/return/challenge", nil)))
	resp, body := e.do(rc, "POST", "/v1/device/return", api.RenewRequest{CSRPEM: newCSR(t, nk), Attestation: a}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("return with an attested key: %d %s", resp.StatusCode, body)
	}
	if d := e.device(er.DeviceID); d.KeyProtection == api.KeySoftware {
		t.Fatalf("key after the return: %+v", d.DeviceKeyInfo)
	}
}

// A whole office returns at once from one address, and refusals have a limit per identity.
func TestReturnMany(t *testing.T) {
	t.Parallel()
	const n = 100 // more than the per-address limit of failed enrolments
	e, c := newReturnEnv(t)
	pk := e.setupTenant(n)
	certs := make([]tls.Certificate, n)
	for i := range certs {
		_, certs[i] = e.enroll(pk)
	}
	c.add(10 * day)
	var wg sync.WaitGroup
	for _, cert := range certs {
		wg.Go(func() {
			resp, body := e.do(e.returnClient(&cert), "POST", "/v1/device/return", api.RenewRequest{CSRPEM: newCSR(t, newP256(t))}, nil)
			if resp.StatusCode != 200 {
				t.Errorf("return: %d %s", resp.StatusCode, body)
			}
		})
	}
	wg.Wait()

	c.add(200 * day)
	rc := e.returnClient(&certs[0])
	for i := range returnRateLimit + 1 {
		want := 403
		if i == returnRateLimit {
			want = 429
		}
		if resp, body := e.do(rc, "POST", "/v1/device/return", api.RenewRequest{}, nil); resp.StatusCode != want {
			t.Fatalf("refusal %d: %d %s", i, resp.StatusCode, body)
		}
	}
	e.doReturn("/v1/device/return", certs[1], "", 403, api.ReturnNeedsReadmission)
}

// Two returns at the same time with one certificate: one certificate wins, and the device can
// always go on.
func TestReturnConcurrent(t *testing.T) {
	t.Parallel()
	e, c := newReturnEnv(t)
	er, cert := e.enroll(e.setupTenant(1))
	c.add(5 * day)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			resp, body := e.do(e.returnClient(&cert), "POST", "/v1/device/return", api.RenewRequest{CSRPEM: newCSR(t, newP256(t))}, nil)
			if resp.StatusCode != 200 && resp.StatusCode != 409 {
				t.Errorf("return: %d %s", resp.StatusCode, body)
			}
		})
	}
	wg.Wait()
	if d, err := e.s.cfg.Store.GetDevice(context.Background(), er.DeviceID); err != nil || d.PrevCertSerial != cert.Leaf.SerialNumber.String() {
		t.Fatalf("previous serial %q, %v", d.PrevCertSerial, err)
	}
	if got := e.snapshotStatus(e.doReturn("/v1/device/return", cert, "", 200, "")); got != 200 {
		t.Fatalf("snapshot: %d", got)
	}
}

// The real device core against the real Control Plane: it returns by itself within the window,
// and says that a sign-in is needed after it.
func TestReturnOfTheDeviceCore(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sum := sha256.Sum256(e.s.cfg.Authority.Root.Cert.Raw)
	dir := t.TempDir()
	core, err := mobile.NewEngine(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Enroll(e.srv.URL+"#sha256="+hex.EncodeToString(sum[:]), e.setupTenant(1), "laptop"); err != nil {
		t.Fatal(err)
	}
	var st struct {
		DeviceID, Error, CertExpiresAt string
		NeedsSignIn                    bool
	}
	status := func(c *mobile.Engine) {
		t.Helper()
		st.Error, st.NeedsSignIn = "", false
		if err := json.Unmarshal([]byte(c.Status()), &st); err != nil {
			t.Fatal(err)
		}
	}
	status(core)
	ca, err := e.s.cfg.Authority.TenantCA(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	// restart starts the core again with an expired certificate, the last one that was issued.
	restart := func(serial int64) *mobile.Engine {
		t.Helper()
		d, err := e.s.cfg.Store.GetDevice(t.Context(), st.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		k := newP256(t)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: st.DeviceID},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(-2 * time.Second),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			URIs: []*url.URL{pki.DeviceURI("acme", st.DeviceID)},
		}, ca.Cert, &k.PublicKey, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.s.cfg.Store.RenewDeviceCert(t.Context(), st.DeviceID, d.CertSerial, strconv.FormatInt(serial, 10), nil); err != nil {
			t.Fatal(err)
		}
		if err := e.s.cfg.Store.ForgetPrevDeviceSerial(t.Context(), st.DeviceID, strconv.FormatInt(serial, 10)); err != nil {
			t.Fatal(err)
		}
		kb, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		b = append(b, ca.CertPEM()...)
		if err := os.WriteFile(filepath.Join(dir, "device.pem"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := mobile.NewEngine(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	core = restart(7001)
	if err := core.RenewNow(t.Context()); err != nil {
		t.Fatalf("return within the window: %v", err)
	}
	id := st.DeviceID
	if status(core); st.DeviceID != id || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	if until, err := time.Parse(time.RFC3339, st.CertExpiresAt); err != nil || time.Until(until) < 23*time.Hour {
		t.Fatalf("certificate valid until %s", st.CertExpiresAt)
	}
	if err := core.RenewNow(t.Context()); err != nil {
		t.Fatalf("normal renewal after the return: %v", err)
	}

	e.adminDo("PUT", "/v1/admin/tenants/acme/device-return", api.DeviceReturnSettings{WindowDays: 0}, 200)
	core = restart(7002)
	if err := core.RenewNow(t.Context()); err == nil {
		t.Fatal("returned after the window")
	}
	if status(core); st.Error == "" || strings.Contains(st.Error, "enroll") {
		t.Fatalf("status after the window %+v", st)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/devices/"+id+"/readmit", nil, 200)
	if err := core.RenewNow(t.Context()); err != nil {
		t.Fatalf("return after the readmission: %v", err)
	}
	if status(core); st.Error != "" {
		t.Fatalf("status after the readmission %+v", st)
	}
}
