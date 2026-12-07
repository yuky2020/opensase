package controlplane

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func makeTestSelfSignedCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-siem"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(certPEM)
}

func TestExportValidation(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	_, validCAPEM := makeTestSelfSignedCert(t)

	tests := []struct {
		name string
		req  api.ExportDestination
		want int
	}{
		{
			name: "empty name",
			req:  api.ExportDestination{Name: "   ", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "name over 64 chars",
			req:  api.ExportDestination{Name: strings.Repeat("a", 65), Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "unknown kind",
			req:  api.ExportDestination{Name: "S3", Kind: "s3", Streams: []string{api.ExportStreamFlows}},
			want: http.StatusBadRequest,
		},
		{
			name: "empty streams",
			req:  api.ExportDestination{Name: "No streams", Kind: api.ExportKindWebhook, URL: "https://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "unknown stream",
			req:  api.ExportDestination{Name: "Bad stream", Kind: api.ExportKindWebhook, Streams: []string{"metrics"}, URL: "https://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "duplicate streams",
			req:  api.ExportDestination{Name: "Dup stream", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows, api.ExportStreamFlows}, URL: "https://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog missing port",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog port zero",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example:0"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog port out of range",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example:70000"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog empty host",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: ":6514"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog bad caPem",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example:6514", CAPEM: "not a cert"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog caPem too large",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example:6514", CAPEM: strings.Repeat(validCAPEM, 200)},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog with webhook url",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example:6514", URL: "https://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "syslog with webhook authorization",
			req:  api.ExportDestination{Name: "Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows}, Address: "siem.example:6514", Authorization: "Bearer x"},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook http url rejected",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "http://siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook url missing host",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https:///hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook url with credentials",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://user:pass@siem.example/hook"},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook url over 2048 chars",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/" + strings.Repeat("a", 2040)},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook authorization over 4096 bytes",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook", Authorization: strings.Repeat("x", 4097)},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook authorization with newline",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook", Authorization: "Bearer ok\r\nX-Injected: yes"},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook signing secret too short",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook", SigningSecret: "short-15-bytes!"},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook signing secret too long",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook", SigningSecret: strings.Repeat("s", 257)},
			want: http.StatusBadRequest,
		},
		{
			name: "webhook with syslog address",
			req:  api.ExportDestination{Name: "Hook", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows}, URL: "https://siem.example/hook", Address: "siem.example:6514"},
			want: http.StatusBadRequest,
		},
		{
			name: "valid syslog with custom CA",
			req:  api.ExportDestination{Name: "Corp Syslog", Kind: api.ExportKindSyslog, Streams: []string{api.ExportStreamFlows, api.ExportStreamAudit}, Enabled: true, Address: "siem.example:6514", CAPEM: validCAPEM},
			want: http.StatusCreated,
		},
		{
			name: "valid webhook with secrets",
			req:  api.ExportDestination{Name: "Splunk HEC", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamAudit}, Enabled: true, URL: "https://hec.example:8088/services/collector", Authorization: "Splunk token-123", SigningSecret: "0123456789abcdef"},
			want: http.StatusCreated,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := e.do(e.admin, http.MethodPost, "/v1/admin/tenants/acme/exports", tc.req, map[string]string{"Authorization": "Bearer " + testToken})
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d want %d: %s", resp.StatusCode, tc.want, body)
			}
		})
	}
}

func TestExportCRUDSecretsRolesAndLimit(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)

	mint := func(tenant, role string) api.AdminTokenCreated {
		t.Helper()
		var c api.AdminTokenCreated
		raw := e.adminDo("POST", "/v1/admin/tenants/"+tenant+"/admin-tokens", api.AdminTokenRequest{Name: tenant + "-" + role, Role: role}, 201)
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal token: %v", err)
		}
		return c
	}

	viewerTok := mint("acme", api.TenantRoleViewer).Token
	editorTok := mint("acme", api.TenantRolePolicyEditor).Token
	adminTok := mint("acme", api.TenantRoleAdmin).Token
	betaAdminTok := mint("beta", api.TenantRoleAdmin).Token

	as := func(tok, method, path string, body any) (int, []byte) {
		resp, b := e.do(e.admin, method, path, body, map[string]string{"Authorization": "Bearer " + tok})
		return resp.StatusCode, b
	}

	const (
		authVal   = "Bearer super-secret-auth-header"
		secretVal = "my-super-secret-signing-key-12345"
	)

	// Create webhook destination and check secrets are never returned.
	createReq := api.ExportDestination{
		Name:          "Primary Webhook",
		Kind:          api.ExportKindWebhook,
		Streams:       []string{api.ExportStreamFlows, api.ExportStreamAudit},
		Enabled:       true,
		URL:           "https://siem.example/events",
		Authorization: authVal,
		SigningSecret: secretVal,
	}
	raw := e.adminDo("POST", "/v1/admin/tenants/acme/exports", createReq, 201)
	if bytes.Contains(raw, []byte(authVal)) || bytes.Contains(raw, []byte(secretVal)) {
		t.Fatalf("POST response leaked secrets: %s", raw)
	}
	var created api.ExportDestination
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.ID, "exp_") || len(created.ID) != 36 {
		t.Fatalf("unexpected id %q", created.ID)
	}
	if !created.HasAuthorization || !created.HasSigningSecret || created.Authorization != "" || created.SigningSecret != "" {
		t.Fatalf("unexpected secret flags in POST response: %+v", created)
	}

	// GET list and GET one never return secrets and include status.
	for _, path := range []string{"/v1/admin/tenants/acme/exports", "/v1/admin/tenants/acme/exports/" + created.ID} {
		gotRaw := e.adminDo("GET", path, nil, 200)
		if bytes.Contains(gotRaw, []byte(authVal)) || bytes.Contains(gotRaw, []byte(secretVal)) {
			t.Fatalf("GET %s leaked secrets: %s", path, gotRaw)
		}
	}
	var one api.ExportDestination
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/exports/"+created.ID, nil, 200), &one); err != nil {
		t.Fatal(err)
	}
	if one.Status == nil || !one.HasAuthorization || !one.HasSigningSecret {
		t.Fatalf("GET one = %+v", one)
	}

	// PUT with empty secrets preserves stored secrets.
	putKeep := api.ExportDestination{
		Name:    "Renamed Webhook",
		Kind:    api.ExportKindWebhook,
		Streams: []string{api.ExportStreamFlows},
		Enabled: true,
		URL:     "https://siem.example/v2",
	}
	keepRaw := e.adminDo("PUT", "/v1/admin/tenants/acme/exports/"+created.ID, putKeep, 200)
	if bytes.Contains(keepRaw, []byte(authVal)) || bytes.Contains(keepRaw, []byte(secretVal)) {
		t.Fatalf("PUT response leaked secrets: %s", keepRaw)
	}
	var kept api.ExportDestination
	_ = json.Unmarshal(keepRaw, &kept)
	if !kept.HasAuthorization || !kept.HasSigningSecret {
		t.Fatalf("PUT with empty secrets did not keep them: %+v", kept)
	}
	stored, err := e.s.cfg.Store.GetExportDestination(context.Background(), "acme", created.ID)
	if err != nil || stored.Authorization != authVal || stored.SigningSecret != secretVal {
		t.Fatalf("stored secrets changed unexpectedly: %+v, %v", stored, err)
	}

	// PUT with ClearAuthorization / ClearSigningSecret removes them.
	putClear := putKeep
	putClear.ClearAuthorization = true
	putClear.ClearSigningSecret = true
	var cleared api.ExportDestination
	_ = json.Unmarshal(e.adminDo("PUT", "/v1/admin/tenants/acme/exports/"+created.ID, putClear, 200), &cleared)
	if cleared.HasAuthorization || cleared.HasSigningSecret {
		t.Fatalf("PUT clear did not clear flags: %+v", cleared)
	}
	stored, err = e.s.cfg.Store.GetExportDestination(context.Background(), "acme", created.ID)
	if err != nil || stored.Authorization != "" || stored.SigningSecret != "" {
		t.Fatalf("stored secrets not cleared: %+v, %v", stored, err)
	}

	// PUT cannot change kind.
	changeKind := api.ExportDestination{
		Name:    "Now Syslog",
		Kind:    api.ExportKindSyslog,
		Streams: []string{api.ExportStreamFlows},
		Address: "siem.example:6514",
	}
	e.adminDo("PUT", "/v1/admin/tenants/acme/exports/"+created.ID, changeKind, 400)

	// Role enforcement and tenant isolation.
	sample := api.ExportDestination{
		Name:    "Extra",
		Kind:    api.ExportKindSyslog,
		Streams: []string{api.ExportStreamFlows},
		Address: "siem.example:6514",
	}
	roleCases := []struct {
		desc   string
		tok    string
		method string
		path   string
		body   any
		want   int
	}{
		{"viewer GET list", viewerTok, http.MethodGet, "/v1/admin/tenants/acme/exports", nil, http.StatusOK},
		{"viewer GET one", viewerTok, http.MethodGet, "/v1/admin/tenants/acme/exports/" + created.ID, nil, http.StatusOK},
		{"viewer POST", viewerTok, http.MethodPost, "/v1/admin/tenants/acme/exports", sample, http.StatusForbidden},
		{"viewer PUT", viewerTok, http.MethodPut, "/v1/admin/tenants/acme/exports/" + created.ID, putKeep, http.StatusForbidden},
		{"viewer DELETE", viewerTok, http.MethodDelete, "/v1/admin/tenants/acme/exports/" + created.ID, nil, http.StatusForbidden},
		{"viewer test", viewerTok, http.MethodPost, "/v1/admin/tenants/acme/exports/" + created.ID + "/test", nil, http.StatusForbidden},
		{"policy-editor GET list", editorTok, http.MethodGet, "/v1/admin/tenants/acme/exports", nil, http.StatusOK},
		{"policy-editor POST", editorTok, http.MethodPost, "/v1/admin/tenants/acme/exports", sample, http.StatusForbidden},
		{"policy-editor PUT", editorTok, http.MethodPut, "/v1/admin/tenants/acme/exports/" + created.ID, putKeep, http.StatusForbidden},
		{"other tenant GET list", betaAdminTok, http.MethodGet, "/v1/admin/tenants/acme/exports", nil, http.StatusNotFound},
		{"other tenant GET one", betaAdminTok, http.MethodGet, "/v1/admin/tenants/acme/exports/" + created.ID, nil, http.StatusNotFound},
		{"other tenant POST", betaAdminTok, http.MethodPost, "/v1/admin/tenants/acme/exports", sample, http.StatusNotFound},
		{"other tenant DELETE", betaAdminTok, http.MethodDelete, "/v1/admin/tenants/acme/exports/" + created.ID, nil, http.StatusNotFound},
		{"tenant admin GET", adminTok, http.MethodGet, "/v1/admin/tenants/acme/exports", nil, http.StatusOK},
	}
	for _, rc := range roleCases {
		if code, b := as(rc.tok, rc.method, rc.path, rc.body); code != rc.want {
			t.Errorf("%s: got %d want %d: %s", rc.desc, code, rc.want, b)
		}
	}

	// Fill up to MaxExportDestinations (4); 5th returns 409 Conflict.
	for i := 2; i <= api.MaxExportDestinations; i++ {
		d := sample
		d.Name = "Syslog " + string(rune('0'+i))
		e.adminDo("POST", "/v1/admin/tenants/acme/exports", d, 201)
	}
	conflictBody := e.adminDo("POST", "/v1/admin/tenants/acme/exports", sample, 409)
	if !strings.Contains(string(conflictBody), "at most 4 export destinations per tenant") {
		t.Fatalf("unexpected 409 body: %s", conflictBody)
	}

	// DELETE removes destination; subsequent GET/DELETE return 404.
	if code, b := as(adminTok, http.MethodDelete, "/v1/admin/tenants/acme/exports/"+created.ID, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE: got %d want 204: %s", code, b)
	}
	e.adminDo("GET", "/v1/admin/tenants/acme/exports/"+created.ID, nil, 404)
	e.adminDo("DELETE", "/v1/admin/tenants/acme/exports/"+created.ID, nil, 404)
}

func TestExportTestEndpoint(t *testing.T) {
	var fail atomic.Bool
	var mu sync.Mutex
	var gotBody []byte
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("SECRET_DOWNSTREAM_BODY"))
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = b
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	e := newEnv(t)
	e.setupTenant(1)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	e.s.exportRootCAs = pool
	e.s.exportGuard = func(netip.Addr) error { return nil }

	var created api.ExportDestination
	raw := e.adminDo("POST", "/v1/admin/tenants/acme/exports", api.ExportDestination{
		Name:    "Test Hook",
		Kind:    api.ExportKindWebhook,
		Streams: []string{api.ExportStreamFlows},
		Enabled: false,
		URL:     ts.URL + "/ingest",
	}, 201)
	_ = json.Unmarshal(raw, &created)

	// Success case (even while disabled).
	var res api.ExportTestResult
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/exports/"+created.ID+"/test", nil, 200), &res)
	if !res.OK || res.Error != "" {
		t.Fatalf("test success = %+v", res)
	}
	mu.Lock()
	bodyCopy := append([]byte(nil), gotBody...)
	mu.Unlock()
	var ev api.ExportEvent
	if err := json.Unmarshal(bytes.TrimSpace(bodyCopy), &ev); err != nil {
		t.Fatalf("unmarshal test event %q: %v", bodyCopy, err)
	}
	if ev.Type != "test" || ev.Tenant != "acme" || ev.ID != 0 || !strings.Contains(string(ev.Event), "OpenSASE log export test") {
		t.Fatalf("unexpected test event: %+v (%s)", ev, ev.Event)
	}

	// Failure case returns 200 with sanitised error and never leaks response body.
	fail.Store(true)
	resRaw := e.adminDo("POST", "/v1/admin/tenants/acme/exports/"+created.ID+"/test", nil, 200)
	if bytes.Contains(resRaw, []byte("SECRET_DOWNSTREAM_BODY")) {
		t.Fatalf("test error leaked response body: %s", resRaw)
	}
	res = api.ExportTestResult{}
	_ = json.Unmarshal(resRaw, &res)
	if res.OK || res.Error != "HTTP 503" {
		t.Fatalf("test failure = %+v, want OK=false Error=HTTP 503", res)
	}

	// Unknown ID returns 404.
	e.adminDo("POST", "/v1/admin/tenants/acme/exports/exp_missing/test", nil, 404)
}
