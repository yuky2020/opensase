package controlplane

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

func fetchVerifiedSnapshot(t *testing.T, e *env, dev *http.Client) *policy.Snapshot {
	t.Helper()
	resp, body := e.do(dev, http.MethodGet, "/v1/snapshot", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/snapshot: %d %s", resp.StatusCode, body)
	}
	var envl policy.Envelope
	if err := json.Unmarshal(body, &envl); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	snap, err := policy.Verify(&envl, e.keys)
	if err != nil {
		t.Fatalf("verify snapshot: %v", err)
	}
	return snap
}

func decodeSAMLRedirectRequest(t *testing.T, rawURL string) saml.AuthnRequest {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse redirect URL: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("decode SAMLRequest base64: %v", err)
	}
	zr := flate.NewReader(bytes.NewReader(raw))
	defer func() { _ = zr.Close() }()
	xmlBytes, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("inflate SAMLRequest: %v", err)
	}
	var req saml.AuthnRequest
	if err := xml.Unmarshal(xmlBytes, &req); err != nil {
		t.Fatalf("unmarshal AuthnRequest: %v", err)
	}
	return req
}

func TestEnrollAuthAtAndSnapshot(t *testing.T) {
	t.Run("static key leaves AuthAt zero", func(t *testing.T) {
		e := newEnv(t)
		key := e.setupTenant(1)
		er, cert := e.enroll(key)
		dev, err := e.s.cfg.Store.GetDevice(context.Background(), er.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		if !dev.AuthAt.IsZero() {
			t.Fatalf("static device AuthAt = %v, want zero", dev.AuthAt)
		}
		snap := fetchVerifiedSnapshot(t, e, e.client(&cert))
		if !snap.AuthAt.IsZero() {
			t.Fatalf("static snapshot AuthAt = %v, want zero", snap.AuthAt)
		}
	})

	t.Run("OIDC enrollment records auth_time and falls back to iat", func(t *testing.T) {
		idp := newFakeIDP(t)
		idp.customEmail = "carol@acme.example"
		e := newEnv(t)
		e.setupTenant(1)
		e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/oidc", api.TenantOIDC{
			Issuer:     idp.server.URL,
			ClientID:   "app",
			GroupRoles: map[string]string{"admins": "admin"},
		}, http.StatusOK)
		cli := noRedirectClient(e)

		// 1. Explicit auth_time claim is copied to the device and snapshot.
		wantAuth := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Minute)
		ts := wantAuth.Unix()
		idp.mu.Lock()
		idp.authTime = &ts
		idp.mu.Unlock()

		startResp, _ := e.do(cli, http.MethodGet, "/v1/enroll/oidc/acme/start?return_to="+url.QueryEscape("http://127.0.0.1:53111/cb")+"&state=s1", nil, nil)
		if startResp.StatusCode != http.StatusFound {
			t.Fatalf("start: %d", startResp.StatusCode)
		}
		idpResp, err := cli.Get(startResp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		_ = idpResp.Body.Close()
		if idp.authQuery().Get("max_age") == "" {
			t.Errorf("enrollment authorize URL omitted max_age")
		}
		cb, _ := url.Parse(idpResp.Header.Get("Location"))
		cbResp, _ := e.do(cli, http.MethodGet, "/v1/auth/oidc/callback?"+cb.RawQuery, nil, nil)
		if cbResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback: %d", cbResp.StatusCode)
		}
		dest, _ := url.Parse(cbResp.Header.Get("Location"))
		er, cert := e.enroll(dest.Query().Get("code"))
		snap := fetchVerifiedSnapshot(t, e, e.client(&cert))
		if !snap.AuthAt.Equal(wantAuth) {
			t.Fatalf("snapshot AuthAt = %v, want %v (device %s)", snap.AuthAt, wantAuth, er.DeviceID)
		}

		// 2. When auth_time is missing, iat is used instead.
		idp.mu.Lock()
		idp.authTime = nil
		idp.mu.Unlock()
		before := time.Now().UTC().Truncate(time.Second)

		startResp2, _ := e.do(cli, http.MethodGet, "/v1/enroll/oidc/acme/start?return_to="+url.QueryEscape("http://127.0.0.1:53111/cb")+"&state=s2", nil, nil)
		idpResp2, err := cli.Get(startResp2.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		_ = idpResp2.Body.Close()
		cb2, _ := url.Parse(idpResp2.Header.Get("Location"))
		cbResp2, _ := e.do(cli, http.MethodGet, "/v1/auth/oidc/callback?"+cb2.RawQuery, nil, nil)
		if cbResp2.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback2: %d", cbResp2.StatusCode)
		}
		dest2, _ := url.Parse(cbResp2.Header.Get("Location"))
		_, cert2 := e.enroll(dest2.Query().Get("code"))
		after := time.Now().UTC().Truncate(time.Second).Add(time.Second)
		snap2 := fetchVerifiedSnapshot(t, e, e.client(&cert2))
		if snap2.AuthAt.Before(before) || snap2.AuthAt.After(after) {
			t.Fatalf("fallback iat snapshot AuthAt = %v, want in [%v, %v]", snap2.AuthAt, before, after)
		}
	})

	t.Run("SAML enrollment records AuthnInstant", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		wantAuth := now.Add(-4 * time.Minute)
		idp := newFakeSAMLIdP(t, now)
		e := newEnvCfg(t, func(cfg *Config) {
			cfg.Now = func() time.Time { return now }
		})
		e.setupTenant(1)
		var configured api.TenantSAML
		_ = json.Unmarshal(e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{
			IDPMetadataXML: idp.metadataXML(t, now),
			GroupAttribute: "groups",
			GroupRoles:     map[string]string{"admins": api.TenantRoleAdmin},
		}, http.StatusOK), &configured)

		cli := noRedirectClient(e)
		_, relayState := startSAMLLogin(t, e, cli, "/v1/enroll/saml/acme/start?return_to="+url.QueryEscape("opensase://enroll")+"&state=s1")
		samlResp := idp.buildResponse(t, samlRespOpts{
			now:           now,
			authnInstant:  wantAuth,
			inResponseTo:  relayState,
			destination:   configured.ACSURL,
			audience:      configured.EntityID,
			nameID:        "dave@acme.example",
			email:         "dave@acme.example",
			displayName:   "Dave",
			groups:        []string{"eng"},
			signAssertion: true,
		})
		acsResp, body := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
			"SAMLResponse": {samlResp},
			"RelayState":   {relayState},
		})
		if acsResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("SAML enroll ACS: %d %s", acsResp.StatusCode, body)
		}
		dest, err := url.Parse(acsResp.Header.Get("Location"))
		if err != nil || dest.Query().Get("code") == "" {
			t.Fatalf("SAML enroll redirect: %q %v", acsResp.Header.Get("Location"), err)
		}
		_, cert := e.enroll(dest.Query().Get("code"))
		snap := fetchVerifiedSnapshot(t, e, e.client(&cert))
		if !snap.AuthAt.Equal(wantAuth) {
			t.Fatalf("SAML snapshot AuthAt = %v, want %v", snap.AuthAt, wantAuth)
		}
	})
}

func TestDeviceReauthValidationAndRateLimit(t *testing.T) {
	var mu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}
	setNow := func(tm time.Time) {
		mu.Lock()
		curNow = tm
		mu.Unlock()
	}

	idp := newFakeIDP(t)
	e := newEnvCfg(t, func(cfg *Config) {
		cfg.Now = getNow
	})
	key := e.setupTenant(1)
	er, cert := e.enroll(key)
	dev := e.client(&cert)

	// Requires device mTLS.
	if resp, _ := e.do(e.admin, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without device cert: got %d, want 401", resp.StatusCode)
	}

	// Invalid returnTo values are rejected with 400.
	badReturnTos := []string{
		"",
		"opensase://enroll",
		"opensase://reauth?result=ok",
		"opensase://reauth/extra",
		"https://evil.example/cb",
		"http://evil.example:8080/cb",
		"http://127.0.0.1/cb",
		"http://127.0.0.1:8080/cb?x=1",
		"http://127.0.0.1:8080/cb#frag",
		"http://user@127.0.0.1:8080/cb",
	}
	for _, bad := range badReturnTos {
		resp, _ := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: bad}, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("returnTo %q: got %d, want 400", bad, resp.StatusCode)
		}
	}

	// 409 when tenant has neither OIDC nor SAML.
	if resp, _ := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("without IdP: got %d, want 409", resp.StatusCode)
	}

	// Configure OIDC.
	e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/oidc", api.TenantOIDC{
		Issuer:     idp.server.URL,
		ClientID:   "app",
		GroupRoles: map[string]string{"admins": "admin"},
	}, http.StatusOK)

	// 6 requests per hour succeed (both opensase://reauth and loopback http).
	validReturnTos := []string{
		"opensase://reauth",
		"http://127.0.0.1:53111/callback",
		"http://[::1]:53112/callback",
		"http://localhost:53113/callback",
		"opensase://reauth",
		"opensase://reauth",
	}
	for i, rt := range validReturnTos {
		resp, body := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: rt}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d (%s): got %d %s, want 200", i+1, rt, resp.StatusCode, body)
		}
		var rr api.ReauthResponse
		if err := json.Unmarshal(body, &rr); err != nil {
			t.Fatalf("decode ReauthResponse: %v", err)
		}
		if !strings.Contains(rr.URL, "/v1/device/reauth/start?id=") || strings.Contains(rr.URL, idp.server.URL) {
			t.Fatalf("unexpected start URL %q (must be Control Plane start URL without IdP details)", rr.URL)
		}
		if !rr.ExpiresAt.Equal(getNow().Add(reauthTTL)) {
			t.Fatalf("ExpiresAt = %v, want %v", rr.ExpiresAt, getNow().Add(reauthTTL))
		}
	}

	// 7th request within the same hour hits 429.
	if resp, _ := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("7th request in hour: got %d, want 429", resp.StatusCode)
	}

	// Advancing clock past 1 hour resets the window.
	setNow(getNow().Add(time.Hour + time.Second))
	if resp, body := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("after 1h window: got %d %s, want 200", resp.StatusCode, body)
	}

	// Device with no owning user gets 409.
	reqNoOwner := httptest.NewRequest(http.MethodPost, "/v1/device/reauth", strings.NewReader(`{"returnTo":"opensase://reauth"}`))
	reqNoOwner = reqNoOwner.WithContext(context.WithValue(reqNoOwner.Context(), keyPeer, peer{
		device: store.Device{ID: er.DeviceID, TenantID: "acme", UserID: ""},
	}))
	recNoOwner := httptest.NewRecorder()
	e.s.handleDeviceReauth(recNoOwner, reqNoOwner)
	if recNoOwner.Code != http.StatusConflict {
		t.Fatalf("device without owning user: got %d, want 409", recNoOwner.Code)
	}

	// Device whose owning user has no email also gets 409.
	if err := e.s.cfg.Store.CreateUser(context.Background(), store.User{ID: "u-noemail", TenantID: "acme", Email: "", Name: "NoEmail"}); err != nil {
		t.Fatal(err)
	}
	var pk2 api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u-noemail", MaxUses: 1, ValidFor: 3600}, http.StatusCreated), &pk2)
	_, cert2 := e.enroll(pk2.Key)
	dev2 := e.client(&cert2)
	if resp, _ := e.do(dev2, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("device whose owner has no email: got %d, want 409", resp.StatusCode)
	}
}

func TestDeviceReauthOIDCFlow(t *testing.T) {
	idp := newFakeIDP(t)
	e := newEnv(t)
	key := e.setupTenant(1)
	er, cert := e.enroll(key) // setupTenant creates user u1 with email u1@acme
	dev := e.client(&cert)
	cli := noRedirectClient(e)

	e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/oidc", api.TenantOIDC{
		Issuer:     idp.server.URL,
		ClientID:   "app",
		GroupRoles: map[string]string{"admins": "admin"},
	}, http.StatusOK)

	initialSnap := fetchVerifiedSnapshot(t, e, dev)
	if !initialSnap.AuthAt.IsZero() {
		t.Fatalf("initial AuthAt = %v, want zero", initialSnap.AuthAt)
	}

	runOIDCReauth := func(t *testing.T, returnTo string) (*http.Response, string) {
		t.Helper()
		resp, body := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: returnTo}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /v1/device/reauth: %d %s", resp.StatusCode, body)
		}
		var rr api.ReauthResponse
		if err := json.Unmarshal(body, &rr); err != nil {
			t.Fatal(err)
		}
		startURL, err := url.Parse(rr.URL)
		if err != nil {
			t.Fatal(err)
		}
		startResp, startBody := e.do(cli, http.MethodGet, startURL.RequestURI(), nil, nil)
		if startResp.StatusCode != http.StatusFound {
			t.Fatalf("GET reauth/start: %d %s", startResp.StatusCode, startBody)
		}
		idpResp, err := cli.Get(startResp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		_ = idpResp.Body.Close()
		q := idp.authQuery()
		if q.Get("prompt") != "login" || q.Get("max_age") != "0" {
			t.Fatalf("IdP authorize query missing forced auth: prompt=%q max_age=%q", q.Get("prompt"), q.Get("max_age"))
		}
		if !strings.HasSuffix(q.Get("redirect_uri"), "/v1/auth/oidc/callback") {
			t.Fatalf("unexpected redirect_uri %q", q.Get("redirect_uri"))
		}
		cb, err := url.Parse(idpResp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		cbResp, _ := e.do(cli, http.MethodGet, "/v1/auth/oidc/callback?"+cb.RawQuery, nil, nil)
		return cbResp, cb.RawQuery
	}

	// 1. Owner mismatch -> denied, snapshot unchanged.
	freshTS := time.Now().UTC().Truncate(time.Second).Add(-1 * time.Minute).Unix()
	idp.mu.Lock()
	idp.customEmail = "mallory@acme"
	idp.authTime = &freshTS
	idp.mu.Unlock()
	cbResp, _ := runOIDCReauth(t, "opensase://reauth")
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "opensase://reauth?result=denied" {
		t.Fatalf("owner mismatch: status=%d location=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	if snap := fetchVerifiedSnapshot(t, e, dev); snap.Version != initialSnap.Version || !snap.AuthAt.IsZero() {
		t.Fatalf("owner mismatch changed snapshot: %+v", snap)
	}

	// 2. Missing auth_time -> denied.
	idp.mu.Lock()
	idp.customEmail = "u1@acme"
	idp.authTime = nil
	idp.mu.Unlock()
	cbResp, _ = runOIDCReauth(t, "opensase://reauth")
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "opensase://reauth?result=denied" {
		t.Fatalf("missing auth_time: status=%d location=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}

	// 3. Stale auth_time (> 10 minutes old) -> denied.
	staleTS := time.Now().UTC().Truncate(time.Second).Add(-15 * time.Minute).Unix()
	idp.mu.Lock()
	idp.customEmail = "u1@acme"
	idp.authTime = &staleTS
	idp.mu.Unlock()
	cbResp, _ = runOIDCReauth(t, "http://127.0.0.1:53120/callback")
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "http://127.0.0.1:53120/callback?result=denied" {
		t.Fatalf("stale auth_time: status=%d location=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	if snap := fetchVerifiedSnapshot(t, e, dev); snap.Version != initialSnap.Version {
		t.Fatalf("stale auth_time bumped snapshot version: %d -> %d", initialSnap.Version, snap.Version)
	}

	// 4. Success: updates devices.auth_at, bumps snapshot version, wakes long-poll, audits device.reauth.
	wantAuth := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
	wantTS := wantAuth.Unix()
	idp.mu.Lock()
	idp.customEmail = "U1@ACME" // case-insensitive match
	idp.authTime = &wantTS
	idp.mu.Unlock()

	pollCh := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/snapshot?wait=10", nil)
		req.Header.Set("If-None-Match", etag(initialSnap.Version))
		r, err := dev.Do(req)
		if err != nil {
			pollCh <- 0
			return
		}
		_ = r.Body.Close()
		pollCh <- r.StatusCode
	}()
	time.Sleep(150 * time.Millisecond)

	cbResp, rawQuery := runOIDCReauth(t, "opensase://reauth")
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != "opensase://reauth?result=ok" {
		t.Fatalf("success reauth: status=%d location=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	if cbResp.Header.Get("Cache-Control") != "no-store" || cbResp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("missing security headers: cache=%q referrer=%q", cbResp.Header.Get("Cache-Control"), cbResp.Header.Get("Referrer-Policy"))
	}

	select {
	case code := <-pollCh:
		if code != http.StatusOK {
			t.Fatalf("long-poll status = %d, want 200", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not wake up after reauth")
	}

	updatedSnap := fetchVerifiedSnapshot(t, e, dev)
	if updatedSnap.Version <= initialSnap.Version {
		t.Fatalf("snapshot version did not increase: %d <= %d", updatedSnap.Version, initialSnap.Version)
	}
	if !updatedSnap.AuthAt.Equal(wantAuth) {
		t.Fatalf("updated snapshot AuthAt = %v, want %v", updatedSnap.AuthAt, wantAuth)
	}

	// The user's identity at the provider is stored (ADR-0066).
	if id, err := e.s.cfg.Store.GetUserIdentity(context.Background(), "acme", er.UserID); err != nil || id.Issuer != idp.server.URL || id.Subject == "" {
		t.Fatalf("stored identity %+v %v", id, err)
	}

	// Replaying the same callback is refused (take-once).
	replayResp, _ := e.do(cli, http.MethodGet, "/v1/device/reauth/callback?"+rawQuery, nil, nil)
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback: got %d, want 400", replayResp.StatusCode)
	}

	// Audit entry device.reauth was recorded.
	var entries []api.AuditEntry
	_ = json.Unmarshal(e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/audit?limit=20", nil, http.StatusOK), &entries)
	foundAudit := false
	for _, ae := range entries {
		if ae.Method == "device.reauth" && strings.Contains(ae.Path, "device="+er.DeviceID) && ae.Status == http.StatusOK {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("device.reauth audit entry not found in %+v", entries)
	}
}

func TestDeviceReauthSAMLFlow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	idp := newFakeSAMLIdP(t, now)
	e := newEnvCfg(t, func(cfg *Config) {
		cfg.Now = func() time.Time { return now }
	})
	key := e.setupTenant(1)
	er, cert := e.enroll(key)
	dev := e.client(&cert)
	cli := noRedirectClient(e)

	var configured api.TenantSAML
	_ = json.Unmarshal(e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{
		IDPMetadataXML: idp.metadataXML(t, now),
		GroupAttribute: "groups",
		GroupRoles:     map[string]string{"admins": api.TenantRoleAdmin},
	}, http.StatusOK), &configured)

	initialSnap := fetchVerifiedSnapshot(t, e, dev)

	startSAMLReauth := func(t *testing.T, returnTo string) (relayState string) {
		t.Helper()
		resp, body := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: returnTo}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /v1/device/reauth: %d %s", resp.StatusCode, body)
		}
		var rr api.ReauthResponse
		if err := json.Unmarshal(body, &rr); err != nil {
			t.Fatal(err)
		}
		startURL, err := url.Parse(rr.URL)
		if err != nil {
			t.Fatal(err)
		}
		loc, rs := startSAMLLogin(t, e, cli, startURL.RequestURI())
		authnReq := decodeSAMLRedirectRequest(t, loc)
		if authnReq.ForceAuthn == nil || !*authnReq.ForceAuthn {
			t.Fatalf("SAML reauth AuthnRequest ForceAuthn = %v, want true", authnReq.ForceAuthn)
		}
		return rs
	}

	// 1. Owner mismatch -> denied.
	rs := startSAMLReauth(t, "opensase://reauth")
	respXML := idp.buildResponse(t, samlRespOpts{
		now:           now,
		authnInstant:  now.Add(-time.Minute),
		inResponseTo:  rs,
		destination:   configured.ACSURL,
		audience:      configured.EntityID,
		nameID:        "other@acme",
		email:         "other@acme",
		signAssertion: true,
	})
	acsResp, _ := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
		"SAMLResponse": {respXML},
		"RelayState":   {rs},
	})
	if acsResp.StatusCode != http.StatusSeeOther || acsResp.Header.Get("Location") != "opensase://reauth?result=denied" {
		t.Fatalf("SAML owner mismatch: status=%d location=%q", acsResp.StatusCode, acsResp.Header.Get("Location"))
	}

	// 2. Stale AuthnInstant (> 10 minutes old) -> denied.
	rs = startSAMLReauth(t, "http://127.0.0.1:53130/cb")
	respXML = idp.buildResponse(t, samlRespOpts{
		now:           now,
		authnInstant:  now.Add(-15 * time.Minute),
		inResponseTo:  rs,
		destination:   configured.ACSURL,
		audience:      configured.EntityID,
		nameID:        "u1@acme",
		email:         "u1@acme",
		signAssertion: true,
	})
	acsResp, _ = postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
		"SAMLResponse": {respXML},
		"RelayState":   {rs},
	})
	if acsResp.StatusCode != http.StatusSeeOther || acsResp.Header.Get("Location") != "http://127.0.0.1:53130/cb?result=denied" {
		t.Fatalf("SAML stale AuthnInstant: status=%d location=%q", acsResp.StatusCode, acsResp.Header.Get("Location"))
	}
	if snap := fetchVerifiedSnapshot(t, e, dev); snap.Version != initialSnap.Version {
		t.Fatalf("SAML stale AuthnInstant bumped snapshot version")
	}

	// 3. Success: updates auth_at, bumps snapshot version, audits device.reauth.
	wantAuth := now.Add(-2 * time.Minute)
	rs = startSAMLReauth(t, "opensase://reauth")
	respXML = idp.buildResponse(t, samlRespOpts{
		now:           now,
		authnInstant:  wantAuth,
		inResponseTo:  rs,
		destination:   configured.ACSURL,
		audience:      configured.EntityID,
		nameID:        "u1@acme",
		email:         "u1@acme",
		signAssertion: true,
	})
	acsResp, body := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
		"SAMLResponse": {respXML},
		"RelayState":   {rs},
	})
	if acsResp.StatusCode != http.StatusSeeOther || acsResp.Header.Get("Location") != "opensase://reauth?result=ok" {
		t.Fatalf("SAML reauth success: status=%d location=%q body=%s", acsResp.StatusCode, acsResp.Header.Get("Location"), body)
	}

	updatedSnap := fetchVerifiedSnapshot(t, e, dev)
	if updatedSnap.Version <= initialSnap.Version {
		t.Fatalf("SAML reauth snapshot version did not increase: %d <= %d", updatedSnap.Version, initialSnap.Version)
	}
	if !updatedSnap.AuthAt.Equal(wantAuth) {
		t.Fatalf("SAML reauth snapshot AuthAt = %v, want %v", updatedSnap.AuthAt, wantAuth)
	}

	// Replay refused.
	replayResp, _ := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
		"SAMLResponse": {respXML},
		"RelayState":   {rs},
	})
	if replayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SAML reauth replay: got %d, want 403", replayResp.StatusCode)
	}

	var entries []api.AuditEntry
	_ = json.Unmarshal(e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/audit?limit=20", nil, http.StatusOK), &entries)
	foundAudit := false
	for _, ae := range entries {
		if ae.Method == "device.reauth" && strings.Contains(ae.Path, "device="+er.DeviceID) && ae.Status == http.StatusOK {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("SAML device.reauth audit entry not found in %+v", entries)
	}
}

// A client that asks for a code completes the sign-in itself: until then nothing changes, and
// afterwards the device cannot start the other kind of sign-in any more.
func TestDeviceReauthWithCode(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.Devices = true; a.PortalRole = "" })
	enroll := func() (string, *http.Client) {
		t.Helper()
		c.add(30 * time.Second)
		_, _, tok := getPage(t, e, "/v1/enroll/local/acme/start?return_to=opensase%3A%2F%2Fenroll")
		resp, body := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed))
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if loc.Query().Get("code") == "" {
			t.Fatalf("enrol: %d %s", resp.StatusCode, body)
		}
		er, cert := e.enroll(loc.Query().Get("code"))
		return er.DeviceID, e.client(&cert)
	}
	id, dev := enroll()
	_, other := enroll()
	authAt := func() time.Time {
		t.Helper()
		d, err := e.s.cfg.Store.GetDevice(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return d.AuthAt
	}
	signIn := func(withCode bool) url.Values {
		t.Helper()
		c.add(30 * time.Second)
		resp, body := e.do(dev, "POST", "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth", Code: withCode}, nil)
		var rr api.ReauthResponse
		if resp.StatusCode != 200 || json.Unmarshal(body, &rr) != nil {
			t.Fatalf("start: %d %s", resp.StatusCode, body)
		}
		u, _ := url.Parse(rr.URL)
		_, _, tok := getPage(t, e, u.RequestURI())
		r2, page := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed))
		loc, err := url.Parse(r2.Header.Get("Location"))
		if err != nil || r2.StatusCode != http.StatusSeeOther {
			t.Fatalf("sign-in: %d %s", r2.StatusCode, page)
		}
		return loc.Query()
	}
	complete := func(cl *http.Client, code string, want int) {
		t.Helper()
		if resp, body := e.do(cl, "POST", "/v1/device/reauth/complete", api.ReauthComplete{Code: code}, nil); resp.StatusCode != want {
			t.Fatalf("complete: %d %s, want %d", resp.StatusCode, body, want)
		}
	}

	// An older client: the browser finishes the sign-in.
	before := authAt()
	if q := signIn(false); q.Get("result") != "ok" || q.Has("code") || !authAt().After(before) {
		t.Fatalf("sign-in without a code: %v", q)
	}

	before = authAt()
	q := signIn(true)
	code := q.Get("code")
	if q.Get("result") != "ok" || code == "" || !authAt().Equal(before) {
		t.Fatalf("sign-in with a code: %v, %v", q, authAt())
	}
	complete(dev, "", 403)
	complete(dev, "made-up", 403)
	complete(other, code, 403) // another device
	if !authAt().Equal(before) {
		t.Fatal("a wrong code changed the sign-in time")
	}
	version := fetchVerifiedSnapshot(t, e, dev).Version
	complete(dev, code, 204)
	complete(dev, code, 403) // used
	if snap := fetchVerifiedSnapshot(t, e, dev); snap.Version <= version || !snap.AuthAt.Equal(authAt()) || !snap.AuthAt.After(before) {
		t.Fatalf("snapshot %d at %v", snap.Version, snap.AuthAt)
	}
	if resp, body := e.do(dev, "POST", "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil); resp.StatusCode != 409 {
		t.Fatalf("sign-in without a code afterwards: %d %s", resp.StatusCode, body)
	}

	// A code lasts five minutes.
	code = signIn(true).Get("code")
	c.add(5*time.Minute + time.Second)
	complete(dev, code, 403)

	// Only a device completes a sign-in.
	if resp, _ := e.do(e.admin, "POST", "/v1/device/reauth/complete", api.ReauthComplete{Code: code}, nil); resp.StatusCode != 401 {
		t.Fatalf("complete without a certificate: %d", resp.StatusCode)
	}
}
