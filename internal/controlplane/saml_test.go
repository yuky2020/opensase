package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

type fakeSAMLIdP struct {
	key      *rsa.PrivateKey
	cert     *x509.Certificate
	entityID string
	ssoURL   string
}

type staticSPProvider struct {
	meta *saml.EntityDescriptor
}

func (p staticSPProvider) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if p.meta != nil && p.meta.EntityID == id {
		return p.meta, nil
	}
	return nil, os.ErrNotExist
}

func newFakeSAMLIdP(t *testing.T, now time.Time) *fakeSAMLIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate fake IdP key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "fake-saml-idp"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create fake IdP cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse fake IdP cert: %v", err)
	}
	return &fakeSAMLIdP{
		key:      key,
		cert:     cert,
		entityID: "https://idp.example.com/metadata",
		ssoURL:   "https://idp.example.com/sso",
	}
}

func (f *fakeSAMLIdP) idpObject(now time.Time, spMeta *saml.EntityDescriptor) *saml.IdentityProvider {
	metaURL, _ := url.Parse(f.entityID)
	ssoURL, _ := url.Parse(f.ssoURL)
	return &saml.IdentityProvider{
		Key:                     f.key,
		Certificate:             f.cert,
		MetadataURL:             *metaURL,
		SSOURL:                  *ssoURL,
		SignatureMethod:         dsig.RSASHA256SignatureMethod,
		Clock:                   dsig.NewFakeClockAt(now),
		ServiceProviderProvider: staticSPProvider{meta: spMeta},
	}
}

func (f *fakeSAMLIdP) metadataXML(t *testing.T, now time.Time) string {
	t.Helper()
	raw, err := xml.Marshal(f.idpObject(now, nil).Metadata())
	if err != nil {
		t.Fatalf("marshal IdP metadata: %v", err)
	}
	return string(raw)
}

func (f *fakeSAMLIdP) signingContext(t *testing.T, sigMethod string) *dsig.SigningContext {
	t.Helper()
	if sigMethod == "" {
		sigMethod = dsig.RSASHA256SignatureMethod
	}
	pair := tls.Certificate{
		Certificate: [][]byte{f.cert.Raw},
		PrivateKey:  f.key,
		Leaf:        f.cert,
	}
	sc := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(pair))
	sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := sc.SetSignatureMethod(sigMethod); err != nil {
		t.Fatalf("SetSignatureMethod(%s): %v", sigMethod, err)
	}
	return sc
}

type samlRespOpts struct {
	now                  time.Time
	issueInstant         time.Time
	authnInstant         time.Time
	notBefore            time.Time
	notOnOrAfter         time.Time
	subjectNotOnOrAfter  time.Time
	inResponseTo         string
	assertionInRespTo    string
	omitInResponseTo     bool
	destination          string
	audience             string
	nameID               string
	email                string
	displayName          string
	groups               []string
	groupAttr            string
	signResponse         bool
	signAssertion        bool
	sigMethod            string
	extraAssertionBefore *etree.Element
	extraAssertionAfter  *etree.Element
	appendAfterSign      *etree.Element
}

func randomSAMLID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return "id-" + hex.EncodeToString(b[:])
}

func (f *fakeSAMLIdP) buildAssertionEl(t *testing.T, opts samlRespOpts) *etree.Element {
	t.Helper()
	issue := opts.issueInstant
	if issue.IsZero() {
		issue = opts.now
	}
	authn := opts.authnInstant
	if authn.IsZero() {
		authn = opts.now
	}
	nb := opts.notBefore
	if nb.IsZero() {
		nb = opts.now.Add(-time.Minute)
	}
	noa := opts.notOnOrAfter
	if noa.IsZero() {
		noa = opts.now.Add(5 * time.Minute)
	}
	subjNOA := opts.subjectNotOnOrAfter
	if subjNOA.IsZero() {
		subjNOA = noa
	}
	inRespTo := opts.assertionInRespTo
	if inRespTo == "" && !opts.omitInResponseTo {
		inRespTo = opts.inResponseTo
	}
	groupAttr := opts.groupAttr
	if groupAttr == "" {
		groupAttr = "groups"
	}

	var attrs []saml.Attribute
	if opts.email != "" {
		attrs = append(attrs, saml.Attribute{
			Name: "mail",
			Values: []saml.AttributeValue{{
				Type:  "xs:string",
				Value: opts.email,
			}},
		})
	}
	if opts.displayName != "" {
		attrs = append(attrs, saml.Attribute{
			Name: "displayName",
			Values: []saml.AttributeValue{{
				Type:  "xs:string",
				Value: opts.displayName,
			}},
		})
	}
	if len(opts.groups) > 0 {
		vals := make([]saml.AttributeValue, 0, len(opts.groups))
		for _, g := range opts.groups {
			vals = append(vals, saml.AttributeValue{Type: "xs:string", Value: g})
		}
		attrs = append(attrs, saml.Attribute{
			Name:   groupAttr,
			Values: vals,
		})
	}

	a := &saml.Assertion{
		ID:           randomSAMLID(t),
		IssueInstant: issue,
		Version:      "2.0",
		Issuer: saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  f.entityID,
		},
		Subject: &saml.Subject{
			NameID: &saml.NameID{
				Format: string(saml.EmailAddressNameIDFormat),
				Value:  opts.nameID,
			},
			SubjectConfirmations: []saml.SubjectConfirmation{
				{
					Method: samlBearerMethod,
					SubjectConfirmationData: &saml.SubjectConfirmationData{
						InResponseTo: inRespTo,
						NotOnOrAfter: subjNOA,
						Recipient:    opts.destination,
					},
				},
			},
		},
		Conditions: &saml.Conditions{
			NotBefore:    nb,
			NotOnOrAfter: noa,
			AudienceRestrictions: []saml.AudienceRestriction{
				{Audience: saml.Audience{Value: opts.audience}},
			},
		},
		AuthnStatements: []saml.AuthnStatement{
			{
				AuthnInstant: authn,
				AuthnContext: saml.AuthnContext{
					AuthnContextClassRef: &saml.AuthnContextClassRef{
						Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
					},
				},
			},
		},
		AttributeStatements: []saml.AttributeStatement{{Attributes: attrs}},
	}

	el := a.Element()
	if opts.signAssertion {
		sc := f.signingContext(t, opts.sigMethod)
		signed, err := sc.SignEnveloped(el)
		if err != nil {
			t.Fatalf("SignEnveloped(assertion): %v", err)
		}
		sigEl := signed.Child[len(signed.Child)-1].(*etree.Element)
		a.Signature = sigEl
		el = a.Element()
	}
	return el
}

func (f *fakeSAMLIdP) buildResponse(t *testing.T, opts samlRespOpts) string {
	t.Helper()
	issue := opts.issueInstant
	if issue.IsZero() {
		issue = opts.now
	}
	inRespTo := opts.inResponseTo
	if opts.omitInResponseTo {
		inRespTo = ""
	}
	resp := &saml.Response{
		ID:           randomSAMLID(t),
		InResponseTo: inRespTo,
		Version:      "2.0",
		IssueInstant: issue,
		Destination:  opts.destination,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  f.entityID,
		},
		Status: saml.Status{
			StatusCode: saml.StatusCode{Value: saml.StatusSuccess},
		},
	}

	assertionEl := f.buildAssertionEl(t, opts)
	addChildren := func(parent *etree.Element) {
		if opts.extraAssertionBefore != nil {
			parent.AddChild(opts.extraAssertionBefore.Copy())
		}
		parent.AddChild(assertionEl.Copy())
		if opts.extraAssertionAfter != nil {
			parent.AddChild(opts.extraAssertionAfter.Copy())
		}
	}

	respEl := resp.Element()
	addChildren(respEl)
	if opts.signResponse {
		sc := f.signingContext(t, opts.sigMethod)
		signed, err := sc.SignEnveloped(respEl)
		if err != nil {
			t.Fatalf("SignEnveloped(response): %v", err)
		}
		children := signed.ChildElements()
		resp.Signature = children[len(children)-1]
		respEl = resp.Element()
		addChildren(respEl)
	}
	if opts.appendAfterSign != nil {
		respEl.AddChild(opts.appendAfterSign.Copy())
	}

	doc := etree.NewDocument()
	doc.SetRoot(respEl)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatalf("WriteToBytes: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func postSAMLForm(t *testing.T, e *env, cli *http.Client, path string, vals url.Values) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(vals.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func startSAMLLogin(t *testing.T, e *env, cli *http.Client, path string) (redirectURL, relayState string) {
	t.Helper()
	resp, body := e.do(cli, http.MethodGet, path, nil, nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("GET %s: status %d (%s)", path, resp.StatusCode, string(body))
	}
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse login redirect %q: %v", loc, err)
	}
	rs := u.Query().Get("RelayState")
	if rs == "" || u.Query().Get("SAMLRequest") == "" || u.Query().Get("SigAlg") == "" || u.Query().Get("Signature") == "" {
		t.Fatalf("redirect missing SAML HTTP-Redirect parameters: %s", loc)
	}
	return loc, rs
}

func TestSAMLAdminConfigAndMutualExclusion(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	idp := newFakeSAMLIdP(t, now)
	metaXML := idp.metadataXML(t, now)

	// Serve IdP metadata over HTTPS to test idpMetadataUrl fetching.
	metaSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata.xml":
			w.Header().Set("Content-Type", "application/samlmetadata+xml")
			_, _ = w.Write([]byte(metaXML))
		case "/huge.xml":
			_, _ = w.Write([]byte(strings.Repeat("a", samlMaxMetadataBytes+10)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(metaSrv.Close)

	e := newEnvCfg(t, func(cfg *Config) {
		cfg.ListClient = metaSrv.Client()
	})
	e.setupTenant(1)

	var viewerCred, editorCred api.AdminTokenCreated
	_ = json.Unmarshal(e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/admin-tokens", api.AdminTokenRequest{Name: "v", Role: api.TenantRoleViewer}, http.StatusCreated), &viewerCred)
	_ = json.Unmarshal(e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/admin-tokens", api.AdminTokenRequest{Name: "pe", Role: api.TenantRolePolicyEditor}, http.StatusCreated), &editorCred)

	validReq := api.TenantSAML{
		IDPMetadataXML: metaXML,
		GroupAttribute: "groups",
		GroupRoles:     map[string]string{"admins": api.TenantRoleAdmin, "viewers": api.TenantRoleViewer},
	}

	// Non-admin roles cannot PUT SAML.
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"viewer", viewerCred.Token},
		{"policy-editor", editorCred.Token},
	} {
		t.Run("forbid_put_"+tc.name, func(t *testing.T) {
			resp, _ := e.do(e.admin, http.MethodPut, "/v1/admin/tenants/acme/saml", validReq, map[string]string{"Authorization": "Bearer " + tc.token})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("PUT saml as %s: status %d, want 403", tc.name, resp.StatusCode)
			}
		})
	}

	// The test endpoint describes the metadata and stores nothing.
	var tested samlTestResult
	b := e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/saml/test", samlTestRequest{IDPMetadataURL: metaSrv.URL + "/metadata.xml"}, http.StatusOK)
	if err := json.Unmarshal(b, &tested); err != nil {
		t.Fatal(err)
	}
	if tested.EntityID == "" || tested.SSOURL == "" || len(tested.Certificates) != 1 || tested.Certificates[0].Expired {
		t.Fatalf("saml test: %+v", tested)
	}
	e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/saml/test", samlTestRequest{IDPMetadataXML: metaXML}, http.StatusOK)
	e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/saml/test", samlTestRequest{}, http.StatusBadRequest)
	e.adminDo(http.MethodPost, "/v1/admin/tenants/acme/saml/test", samlTestRequest{IDPMetadataURL: metaSrv.URL + "/none"}, http.StatusBadRequest)
	e.adminDo(http.MethodGet, "/v1/admin/tenants/acme/saml", nil, http.StatusNotFound)
	if resp, _ := e.do(e.admin, http.MethodPost, "/v1/admin/tenants/acme/saml/test", samlTestRequest{IDPMetadataXML: metaXML}, map[string]string{"Authorization": "Bearer " + editorCred.Token}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("saml test as policy-editor: %d", resp.StatusCode)
	}

	// PUT validation table.
	noRedirectMeta := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`
	noCertMeta := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`
	noIDPDescMeta := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"></EntityDescriptor>`

	badCases := []struct {
		name string
		req  api.TenantSAML
	}{
		{"neither xml nor url", api.TenantSAML{GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"both xml and url", api.TenantSAML{IDPMetadataXML: metaXML, IDPMetadataURL: metaSrv.URL + "/metadata.xml", GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"non-https url", api.TenantSAML{IDPMetadataURL: "http://idp.example.com/metadata.xml", GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"invalid xml", api.TenantSAML{IDPMetadataXML: "<not-xml", GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"missing IDPSSODescriptor", api.TenantSAML{IDPMetadataXML: noIDPDescMeta, GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"missing redirect SSO", api.TenantSAML{IDPMetadataXML: noRedirectMeta, GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"missing signing cert", api.TenantSAML{IDPMetadataXML: noCertMeta, GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
		{"empty groupAttribute", api.TenantSAML{IDPMetadataXML: metaXML, GroupRoles: map[string]string{"g": "admin"}}},
		{"empty groupRoles", api.TenantSAML{IDPMetadataXML: metaXML, GroupAttribute: "groups", GroupRoles: map[string]string{}}},
		{"invalid group role", api.TenantSAML{IDPMetadataXML: metaXML, GroupAttribute: "groups", GroupRoles: map[string]string{"g": "owner"}}},
		{"oversized remote metadata", api.TenantSAML{IDPMetadataURL: metaSrv.URL + "/huge.xml", GroupAttribute: "groups", GroupRoles: map[string]string{"g": "admin"}}},
	}
	for _, tc := range badCases {
		t.Run("bad_put_"+tc.name, func(t *testing.T) {
			resp, _ := e.do(e.admin, http.MethodPut, "/v1/admin/tenants/acme/saml", tc.req, map[string]string{"Authorization": "Bearer " + testToken})
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("PUT saml (%s): status %d, want 400", tc.name, resp.StatusCode)
			}
		})
	}

	// Default publicListClient refuses private/loopback metadata URLs.
	ePub := newEnv(t)
	ePub.setupTenant(1)
	respPriv, _ := ePub.do(ePub.admin, http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{
		IDPMetadataURL: metaSrv.URL + "/metadata.xml",
		GroupAttribute: "groups",
		GroupRoles:     map[string]string{"g": "admin"},
	}, map[string]string{"Authorization": "Bearer " + testToken})
	if respPriv.StatusCode != http.StatusBadRequest {
		t.Fatalf("loopback metadata URL with publicListClient: status %d, want 400", respPriv.StatusCode)
	}

	// First PUT via URL generates SP RSA-3072 key/cert and returns read-only fields.
	var created api.TenantSAML
	_ = json.Unmarshal(e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{
		IDPMetadataURL: metaSrv.URL + "/metadata.xml",
		GroupAttribute: "groups",
		GroupRoles:     map[string]string{"admins": api.TenantRoleAdmin, "viewers": api.TenantRoleViewer},
	}, http.StatusOK), &created)
	if created.IDPEntityID != idp.entityID || created.EntityID != e.srv.URL+"/v1/auth/saml/acme/metadata" ||
		created.ACSURL != e.srv.URL+"/v1/auth/saml/acme/acs" || created.MetadataURL != created.EntityID ||
		!strings.Contains(created.SPCertificate, "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected created SAML config: %+v", created)
	}

	// Verify stored SP key is RSA-3072 and cert CN is opensase-sp-acme.
	stored, err := e.s.cfg.Store.GetTenantSAML(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	spKey, spCert, err := parseSAMLSPKeyPair(stored.SPKey, stored.SPCert)
	if err != nil {
		t.Fatal(err)
	}
	if spKey.N.BitLen() != 3072 {
		t.Fatalf("SP key bits = %d, want 3072", spKey.N.BitLen())
	}
	if spCert.Subject.CommonName != "opensase-sp-acme" {
		t.Fatalf("SP cert CN = %q, want opensase-sp-acme", spCert.Subject.CommonName)
	}

	// Second PUT preserves the SP key pair and certificate.
	var updated api.TenantSAML
	_ = json.Unmarshal(e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", validReq, http.StatusOK), &updated)
	if updated.SPCertificate != created.SPCertificate {
		t.Fatal("SP certificate changed on second PUT")
	}

	// Viewer can GET SAML config (without private key).
	getRaw := e.doAuth(viewerCred.Token, http.MethodGet, "/v1/admin/tenants/acme/saml", nil, http.StatusOK)
	if strings.Contains(string(getRaw), "PRIVATE KEY") {
		t.Fatal("GET SAML response leaked private key")
	}

	// Non-admin roles cannot DELETE SAML.
	for _, tok := range []string{viewerCred.Token, editorCred.Token} {
		resp, _ := e.do(e.admin, http.MethodDelete, "/v1/admin/tenants/acme/saml", nil, map[string]string{"Authorization": "Bearer " + tok})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("DELETE saml non-admin: status %d, want 403", resp.StatusCode)
		}
	}

	// Mutual exclusion: PUT OIDC while SAML is configured -> 409 Conflict.
	oidcReq := api.TenantOIDC{
		Issuer:     "https://oidc.example.com",
		ClientID:   "client-1",
		GroupRoles: map[string]string{"admins": api.TenantRoleAdmin},
	}
	respConflict, _ := e.do(e.admin, http.MethodPut, "/v1/admin/tenants/acme/oidc", oidcReq, map[string]string{"Authorization": "Bearer " + testToken})
	if respConflict.StatusCode != http.StatusConflict {
		t.Fatalf("PUT oidc with saml active: status %d, want 409", respConflict.StatusCode)
	}

	// Delete SAML, configure OIDC, then PUT SAML -> 409 Conflict.
	e.adminDo(http.MethodDelete, "/v1/admin/tenants/acme/saml", nil, http.StatusNoContent)
	e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/oidc", oidcReq, http.StatusOK)
	respConflict2, _ := e.do(e.admin, http.MethodPut, "/v1/admin/tenants/acme/saml", validReq, map[string]string{"Authorization": "Bearer " + testToken})
	if respConflict2.StatusCode != http.StatusConflict {
		t.Fatalf("PUT saml with oidc active: status %d, want 409", respConflict2.StatusCode)
	}
}

func TestSAMLSignInEnrollAndSecurityChecks(t *testing.T) {
	var clockMu sync.Mutex
	curNow := time.Now().UTC().Truncate(time.Second)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		defer clockMu.Unlock()
		curNow = ts
	}

	idp := newFakeSAMLIdP(t, curNow)
	e := newEnvCfg(t, func(cfg *Config) {
		cfg.Now = getNow
	})
	e.setupTenant(1)

	e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{
		IDPMetadataXML: idp.metadataXML(t, curNow),
		GroupAttribute: "groups",
		GroupRoles: map[string]string{
			"sec-admins": api.TenantRoleAdmin,
			"editors":    api.TenantRolePolicyEditor,
			"viewers":    api.TenantRoleViewer,
		},
	}, http.StatusOK)

	cli := noRedirectClient(e)
	spEntityID := e.srv.URL + "/v1/auth/saml/acme/metadata"
	acsURL := e.srv.URL + "/v1/auth/saml/acme/acs"

	// 1. Metadata endpoint returns application/samlmetadata+xml with EntityID and ACS.
	metaResp, spMetaBytes := e.do(cli, http.MethodGet, "/v1/auth/saml/acme/metadata", nil, nil)
	if metaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET metadata: status %d", metaResp.StatusCode)
	}
	if ct := metaResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/samlmetadata+xml") {
		t.Fatalf("metadata Content-Type = %q", ct)
	}
	var spMeta saml.EntityDescriptor
	if err := xml.Unmarshal(spMetaBytes, &spMeta); err != nil {
		t.Fatalf("unmarshal SP metadata: %v", err)
	}
	if spMeta.EntityID != spEntityID {
		t.Fatalf("SP metadata entityID = %q, want %q", spMeta.EntityID, spEntityID)
	}

	// 2. OIDC login & enroll start redirect to SAML when tenant uses SAML.
	oidcLoginResp, _ := e.do(cli, http.MethodGet, "/v1/auth/oidc/acme/login", nil, nil)
	if oidcLoginResp.StatusCode != http.StatusFound || oidcLoginResp.Header.Get("Location") != "/v1/auth/saml/acme/login" {
		t.Fatalf("oidc login redirect = %d %q", oidcLoginResp.StatusCode, oidcLoginResp.Header.Get("Location"))
	}
	enrollQuery := "return_to=" + url.QueryEscape("http://127.0.0.1:53123/cb") + "&state=st1"
	oidcEnrollResp, _ := e.do(cli, http.MethodGet, "/v1/enroll/oidc/acme/start?"+enrollQuery, nil, nil)
	if oidcEnrollResp.StatusCode != http.StatusFound || oidcEnrollResp.Header.Get("Location") != "/v1/enroll/saml/acme/start?"+enrollQuery {
		t.Fatalf("oidc enroll start redirect = %d %q", oidcEnrollResp.StatusCode, oidcEnrollResp.Header.Get("Location"))
	}

	// 3. Valid signin via crewjam/saml IdentityProvider (signed + encrypted assertion, highest role wins).
	t.Run("valid_signin_encrypted_and_role_mapping", func(t *testing.T) {
		now := getNow()
		authnAt := now.Add(-30 * time.Second).UTC()
		loginLoc, relayState := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")

		idpObj := idp.idpObject(now, &spMeta)
		httpReq := httptest.NewRequest(http.MethodGet, loginLoc, nil)
		idpReq, err := saml.NewIdpAuthnRequest(idpObj, httpReq)
		if err != nil {
			t.Fatalf("NewIdpAuthnRequest: %v", err)
		}
		if err := idpReq.Validate(); err != nil {
			t.Fatalf("IdpAuthnRequest.Validate (checks SP redirect signature): %v", err)
		}
		sess := &saml.Session{
			ID:         "sess-1",
			CreateTime: authnAt,
			ExpireTime: now.Add(time.Hour),
			Index:      "idx-1",
			NameID:     "alice@acme.example",
			UserName:   "alice@acme.example",
			UserEmail:  "alice@acme.example",
			CustomAttributes: []saml.Attribute{
				{
					Name:   "mail",
					Values: []saml.AttributeValue{{Type: "xs:string", Value: "alice@acme.example"}},
				},
				{
					Name: "groups",
					Values: []saml.AttributeValue{
						{Type: "xs:string", Value: "viewers"},
						{Type: "xs:string", Value: "sec-admins"},
					},
				},
			},
		}
		if err := (saml.DefaultAssertionMaker{}).MakeAssertion(idpReq, sess); err != nil {
			t.Fatalf("MakeAssertion: %v", err)
		}
		form, err := idpReq.PostBinding()
		if err != nil {
			t.Fatalf("PostBinding: %v", err)
		}
		if form.RelayState != relayState {
			t.Fatalf("form RelayState = %q, want %q", form.RelayState, relayState)
		}

		acsResp, acsBody := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
			"SAMLResponse": {form.SAMLResponse},
			"RelayState":   {form.RelayState},
		})
		if acsResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("ACS valid signin: status %d (%s)", acsResp.StatusCode, string(acsBody))
		}
		dest := acsResp.Header.Get("Location")
		if !strings.HasPrefix(dest, "/admin/#/oidc-signin?token=") {
			t.Fatalf("unexpected redirect location: %q", dest)
		}
		tok, _ := url.QueryUnescape(strings.TrimPrefix(dest, "/admin/#/oidc-signin?token="))
		if !strings.HasPrefix(tok, "osa_") {
			t.Fatalf("expected osa_ token, got %q", tok)
		}
		var whoami api.AdminIdentity
		_ = json.Unmarshal(e.doAuth(tok, http.MethodGet, "/v1/admin/whoami", nil, http.StatusOK), &whoami)
		if whoami.TenantID != "acme" || whoami.TenantRole != api.TenantRoleAdmin {
			t.Fatalf("whoami = %+v, want acme/admin", whoami)
		}

		// Audit entry records saml.login and authnInstant without leaking tokens or assertions.
		audits, err := e.s.cfg.Store.ListAudit(context.Background(), store.AuditFilter{TenantID: "acme"})
		if err != nil {
			t.Fatal(err)
		}
		wantInstant := "authnInstant=" + authnAt.Format(time.RFC3339)
		foundAudit := false
		for _, a := range audits {
			if a.Method == "saml.login" && a.Actor == "alice@acme.example" && strings.Contains(a.Path, wantInstant) {
				foundAudit = true
			}
			if strings.Contains(a.Path, tok) || strings.Contains(a.Path, "Assertion") {
				t.Fatalf("audit leaked secret or assertion: %+v", a)
			}
		}
		if !foundAudit {
			t.Fatalf("expected saml.login audit with %s, got %+v", wantInstant, audits)
		}

		// Reused RelayState / replay must be refused with 403.
		replayResp, _ := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
			"SAMLResponse": {form.SAMLResponse},
			"RelayState":   {form.RelayState},
		})
		if replayResp.StatusCode != http.StatusForbidden {
			t.Fatalf("replayed RelayState: status %d, want 403", replayResp.StatusCode)
		}
	})

	// 4. Valid enrollment via SAML issues a single-use provisioning key and refreshes groups.
	t.Run("valid_enroll", func(t *testing.T) {
		now := getNow()
		_, rs := startSAMLLogin(t, e, cli, "/v1/enroll/saml/acme/start?"+enrollQuery)
		samlResp := idp.buildResponse(t, samlRespOpts{
			now:           now,
			inResponseTo:  rs,
			destination:   acsURL,
			audience:      spEntityID,
			nameID:        "bob@acme.example",
			email:         "bob@acme.example",
			displayName:   "Bob Builder",
			groups:        []string{"engineering", "everyone"},
			signResponse:  true,
			signAssertion: true,
		})
		acsResp, acsBody := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
			"SAMLResponse": {samlResp},
			"RelayState":   {rs},
		})
		if acsResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("ACS enroll: status %d (%s)", acsResp.StatusCode, string(acsBody))
		}
		dest, err := url.Parse(acsResp.Header.Get("Location"))
		if err != nil || dest.Host != "127.0.0.1:53123" || dest.Query().Get("state") != "st1" || !strings.HasPrefix(dest.Query().Get("code"), provisioningKeyPrefix) {
			t.Fatalf("unexpected enroll redirect: %v (%v)", dest, err)
		}
		er, _ := e.enroll(dest.Query().Get("code"))
		u, err := e.s.cfg.Store.UserByEmail(context.Background(), "acme", "bob@acme.example")
		if err != nil || er.UserID != u.ID {
			t.Fatalf("enrolled user %q, store %+v (%v)", er.UserID, u, err)
		}
		if g, _ := e.s.cfg.Store.UserGroups(context.Background(), u.ID); len(g) != 2 || g[0] != "engineering" {
			t.Fatalf("user groups = %v", g)
		}
		// Provisioning key is single-use.
		resp2, _ := e.do(e.client(nil), http.MethodPost, "/v1/enroll", api.EnrollRequest{
			ProvisioningKey: dest.Query().Get("code"),
			DeviceName:      "second-try",
			Platform:        "linux",
			CSRPEM:          "x",
		}, nil)
		if resp2.StatusCode == http.StatusOK {
			t.Fatal("enroll provisioning key accepted twice")
		}
	})

	// 5. Within 2-minute clock skew (1m30s past NotOnOrAfter) is accepted.
	t.Run("within_two_minute_clock_skew", func(t *testing.T) {
		now := getNow()
		_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
		samlResp := idp.buildResponse(t, samlRespOpts{
			now:                 now,
			notBefore:           now.Add(-5 * time.Minute),
			notOnOrAfter:        now.Add(-90 * time.Second),
			subjectNotOnOrAfter: now.Add(-90 * time.Second),
			inResponseTo:        rs,
			destination:         acsURL,
			audience:            spEntityID,
			nameID:              "viewer@acme.example",
			groups:              []string{"viewers"},
			signAssertion:       true,
		})
		acsResp, acsBody := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
			"SAMLResponse": {samlResp},
			"RelayState":   {rs},
		})
		if acsResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("within 2m skew: status %d (%s), want 303", acsResp.StatusCode, string(acsBody))
		}
	})

	// 6. Security refusal cases (table-driven).
	type failCase struct {
		name     string
		build    func(t *testing.T) (relayState, samlResponse string)
		wantCode int
	}
	failCases := []failCase{
		{
			name:     "unknown_relay_state",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				resp := idp.buildResponse(t, samlRespOpts{
					now:           now,
					inResponseTo:  "id-never-issued",
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "alice@acme.example",
					groups:        []string{"sec-admins"},
					signResponse:  true,
					signAssertion: true,
				})
				return "id-never-issued", resp
			},
		},
		{
			name:     "expired_relay_state",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				startTime := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				later := startTime.Add(samlRequestTTL + time.Minute)
				setNow(later)
				t.Cleanup(func() { setNow(startTime) })
				resp := idp.buildResponse(t, samlRespOpts{
					now:           later,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "alice@acme.example",
					groups:        []string{"sec-admins"},
					signResponse:  true,
					signAssertion: true,
				})
				return rs, resp
			},
		},
		{
			name:     "in_response_to_mismatch",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:           now,
					inResponseTo:  "id-wrong-request",
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "alice@acme.example",
					groups:        []string{"sec-admins"},
					signResponse:  true,
					signAssertion: true,
				})
				return rs, resp
			},
		},
		{
			name:     "idp_initiated_no_in_response_to",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:              now,
					omitInResponseTo: true,
					destination:      acsURL,
					audience:         spEntityID,
					nameID:           "alice@acme.example",
					groups:           []string{"sec-admins"},
					signResponse:     true,
					signAssertion:    true,
				})
				return rs, resp
			},
		},
		{
			name:     "wrong_audience",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      "https://other-sp.example.com/metadata",
					nameID:        "alice@acme.example",
					groups:        []string{"sec-admins"},
					signResponse:  true,
					signAssertion: true,
				})
				return rs, resp
			},
		},
		{
			name:     "expired_assertion_beyond_two_minute_skew",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				// 2m30s past NotOnOrAfter: within crewjam/saml's 3m default MaxClockSkew,
				// but must be refused by our strict 2-minute clock skew check.
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:                 now,
					notBefore:           now.Add(-5 * time.Minute),
					notOnOrAfter:        now.Add(-150 * time.Second),
					subjectNotOnOrAfter: now.Add(-150 * time.Second),
					inResponseTo:        rs,
					destination:         acsURL,
					audience:            spEntityID,
					nameID:              "alice@acme.example",
					groups:              []string{"sec-admins"},
					signResponse:        true,
					signAssertion:       true,
				})
				return rs, resp
			},
		},
		{
			name:     "unsigned_response_and_assertion",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "alice@acme.example",
					groups:        []string{"sec-admins"},
					signResponse:  false,
					signAssertion: false,
				})
				return rs, resp
			},
		},
		{
			name:     "signature_wrapping_unsigned_assertion_before_signed",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				injected := idp.buildAssertionEl(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "evil-admin@acme.example",
					groups:        []string{"sec-admins"},
					signAssertion: false,
				})
				resp := idp.buildResponse(t, samlRespOpts{
					now:                  now,
					inResponseTo:         rs,
					destination:          acsURL,
					audience:             spEntityID,
					nameID:               "viewer@acme.example",
					groups:               []string{"viewers"},
					signResponse:         false,
					signAssertion:        true,
					extraAssertionBefore: injected,
				})
				return rs, resp
			},
		},
		{
			name:     "signature_wrapping_unsigned_assertion_after_signed",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				injected := idp.buildAssertionEl(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "evil-admin@acme.example",
					groups:        []string{"sec-admins"},
					signAssertion: false,
				})
				resp := idp.buildResponse(t, samlRespOpts{
					now:                 now,
					inResponseTo:        rs,
					destination:         acsURL,
					audience:            spEntityID,
					nameID:              "viewer@acme.example",
					groups:              []string{"viewers"},
					signResponse:        false,
					signAssertion:       true,
					extraAssertionAfter: injected,
				})
				return rs, resp
			},
		},
		{
			name:     "signature_wrapping_injected_into_signed_response",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				injected := idp.buildAssertionEl(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "evil-admin@acme.example",
					groups:        []string{"sec-admins"},
					signAssertion: false,
				})
				resp := idp.buildResponse(t, samlRespOpts{
					now:             now,
					inResponseTo:    rs,
					destination:     acsURL,
					audience:        spEntityID,
					nameID:          "viewer@acme.example",
					groups:          []string{"viewers"},
					signResponse:    true,
					signAssertion:   true,
					appendAfterSign: injected,
				})
				return rs, resp
			},
		},
		{
			name:     "sha1_signature_refused",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "alice@acme.example",
					groups:        []string{"sec-admins"},
					signResponse:  true,
					signAssertion: true,
					sigMethod:     dsig.RSASHA1SignatureMethod,
				})
				return rs, resp
			},
		},
		{
			name:     "no_mapped_role_denied",
			wantCode: http.StatusForbidden,
			build: func(t *testing.T) (string, string) {
				now := getNow()
				_, rs := startSAMLLogin(t, e, cli, "/v1/auth/saml/acme/login")
				resp := idp.buildResponse(t, samlRespOpts{
					now:           now,
					inResponseTo:  rs,
					destination:   acsURL,
					audience:      spEntityID,
					nameID:        "nobody@acme.example",
					groups:        []string{"unmapped-group"},
					signResponse:  true,
					signAssertion: true,
				})
				return rs, resp
			},
		},
		{
			name:     "body_too_large",
			wantCode: http.StatusRequestEntityTooLarge,
			build: func(t *testing.T) (string, string) {
				return "id-oversized", strings.Repeat("A", samlMaxACSBodyBytes+1024)
			},
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			rs, samlResp := tc.build(t)
			acsResp, acsBody := postSAMLForm(t, e, cli, "/v1/auth/saml/acme/acs", url.Values{
				"SAMLResponse": {samlResp},
				"RelayState":   {rs},
			})
			if acsResp.StatusCode != tc.wantCode {
				t.Fatalf("%s: status %d, want %d (body=%s)", tc.name, acsResp.StatusCode, tc.wantCode, string(acsBody))
			}
			// Generic error page must never expose assertion XML or internal signature details.
			if strings.Contains(string(acsBody), "Assertion") || strings.Contains(string(acsBody), "Signature") {
				t.Fatalf("%s: response leaked internal details: %s", tc.name, string(acsBody))
			}
		})
	}
}
