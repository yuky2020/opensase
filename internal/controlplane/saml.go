package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/go-chi/chi/v5"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

const (
	samlRequestTTL           = 10 * time.Minute
	samlMaxMetadataBytes     = 1 << 20 // 1 MiB
	samlMetadataFetchTimeout = 10 * time.Second
	samlMaxACSBodyBytes      = 256 << 10 // 256 KiB
	samlMaxClockSkew         = 2 * time.Minute
	samlSPKeyBits            = 3072
	samlSPCertValidity       = 10 * 365 * 24 * time.Hour

	samlBearerMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // G101: a SAML URN, not a credential
)

type samlEnrollRelay struct {
	ReturnTo string `json:"returnTo"`
	State    string `json:"state,omitempty"`
}

func (s *Server) samlSPURLs(r *http.Request, tenant string) (entityID, metadataURL, acsURL string) {
	base := s.publicBaseURL(r)
	escaped := url.PathEscape(tenant)
	metadataURL = base + "/v1/auth/saml/" + escaped + "/metadata"
	entityID = metadataURL
	acsURL = base + "/v1/auth/saml/" + escaped + "/acs"
	return entityID, metadataURL, acsURL
}

func generateSAMLSPKeyPair(tenant string, now time.Time) (keyDER, certDER []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, samlSPKeyBits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate SP RSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("generate SP cert serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "opensase-sp-" + tenant},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(samlSPCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create SP certificate: %w", err)
	}
	keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal SP private key: %w", err)
	}
	return keyDER, certDER, nil
}

func parseSAMLSPKeyPair(keyDER, certDER []byte) (*rsa.PrivateKey, *x509.Certificate, error) {
	rawKey, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse SP private key: %w", err)
	}
	rsaKey, ok := rawKey.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("SP private key is not RSA")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse SP certificate: %w", err)
	}
	return rsaKey, cert, nil
}

func certDERToPEM(certDER []byte) string {
	if len(certDER) == 0 {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
}

func parseAndValidateIDPMetadata(raw []byte) (*saml.EntityDescriptor, error) {
	if len(raw) == 0 {
		return nil, errors.New("IdP metadata XML is empty")
	}
	if len(raw) > samlMaxMetadataBytes {
		return nil, errors.New("IdP metadata XML exceeds 1 MiB")
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err != nil {
		return nil, fmt.Errorf("invalid SAML EntityDescriptor XML: %w", err)
	}
	ed.EntityID = strings.TrimSpace(ed.EntityID)
	if ed.EntityID == "" {
		return nil, errors.New("IdP metadata EntityDescriptor has empty entityID")
	}
	if len(ed.IDPSSODescriptors) == 0 {
		return nil, errors.New("IdP metadata has no IDPSSODescriptor")
	}
	for _, desc := range ed.IDPSSODescriptors {
		hasRedirectSSO := false
		for _, ep := range desc.SingleSignOnServices {
			if ep.Binding != saml.HTTPRedirectBinding {
				continue
			}
			u, err := url.Parse(strings.TrimSpace(ep.Location))
			if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
				hasRedirectSSO = true
				break
			}
		}
		if !hasRedirectSSO {
			continue
		}
		hasSigningCert := false
		for _, kd := range desc.KeyDescriptors {
			if kd.Use != "" && kd.Use != "signing" {
				continue
			}
			for _, xc := range kd.KeyInfo.X509Data.X509Certificates {
				clean := strings.Join(strings.Fields(xc.Data), "")
				if clean == "" {
					continue
				}
				der, err := base64.StdEncoding.DecodeString(clean)
				if err != nil {
					continue
				}
				if _, err := x509.ParseCertificate(der); err == nil {
					hasSigningCert = true
					break
				}
			}
			if hasSigningCert {
				break
			}
		}
		if hasSigningCert {
			return &ed, nil
		}
	}
	return nil, errors.New("IdP metadata must include an IDPSSODescriptor with an HTTP-Redirect SingleSignOnService and at least one valid signing certificate")
}

func (s *Server) fetchSAMLMetadata(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("idpMetadataUrl must be an https URL without credentials")
	}
	fetchCtx, cancel := context.WithTimeout(ctx, samlMetadataFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	resp, err := s.listClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch IdP metadata: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch IdP metadata: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, samlMaxMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read IdP metadata: %w", err)
	}
	if len(raw) > samlMaxMetadataBytes {
		return nil, errors.New("IdP metadata exceeds 1 MiB")
	}
	return raw, nil
}

func (s *Server) tenantSAMLResponse(r *http.Request, tenant string, stored store.TenantSAML) api.TenantSAML {
	entityID, metadataURL, acsURL := s.samlSPURLs(r, tenant)
	var idpEntityID string
	if ed, err := parseAndValidateIDPMetadata([]byte(stored.IDPMetadata)); err == nil {
		idpEntityID = ed.EntityID
	}
	resp := api.TenantSAML{
		IDPMetadataURL: stored.IDPMetadataURL,
		GroupAttribute: stored.GroupAttribute,
		GroupRoles:     stored.GroupRoles,
		IDPEntityID:    idpEntityID,
		EntityID:       entityID,
		ACSURL:         acsURL,
		MetadataURL:    metadataURL,
		SPCertificate:  certDERToPEM(stored.SPCert),
	}
	if stored.IDPMetadataURL == "" {
		resp.IDPMetadataXML = stored.IDPMetadata
	}
	return resp
}

func (s *Server) buildSAMLServiceProvider(r *http.Request, tenant string, cfg store.TenantSAML) (*saml.ServiceProvider, error) {
	key, cert, err := parseSAMLSPKeyPair(cfg.SPKey, cfg.SPCert)
	if err != nil {
		return nil, err
	}
	idpMeta, err := parseAndValidateIDPMetadata([]byte(cfg.IDPMetadata))
	if err != nil {
		return nil, err
	}
	entityID, metadataStr, acsStr := s.samlSPURLs(r, tenant)
	metadataURL, err := url.Parse(metadataStr)
	if err != nil {
		return nil, fmt.Errorf("parse metadata URL: %w", err)
	}
	acsURL, err := url.Parse(acsStr)
	if err != nil {
		return nil, fmt.Errorf("parse ACS URL: %w", err)
	}
	return &saml.ServiceProvider{
		EntityID:                         entityID,
		Key:                              key,
		Certificate:                      cert,
		MetadataURL:                      *metadataURL,
		AcsURL:                           *acsURL,
		IDPMetadata:                      idpMeta,
		AuthnNameIDFormat:                saml.UnspecifiedNameIDFormat,
		AllowIDPInitiated:                false,
		SignatureMethod:                  dsig.RSASHA256SignatureMethod,
		RejectSHA1Signatures:             true,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		LimitRelayStateLength:            true,
		Clock:                            dsig.NewFakeClockAt(s.now()),
	}, nil
}

func writeSAMLForbidden(w http.ResponseWriter) {
	writeOIDCErrorPage(w, http.StatusForbidden, "Sign-in Failed", "SAML authentication failed. Please return and try again.")
}

func (s *Server) handleGetTenantSAML(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	stored, err := s.cfg.Store.GetTenantSAML(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "SAML is not configured for this tenant")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant saml", err)
		return
	}
	w.Header().Set("ETag", revisionETag(stored.Revision))
	writeJSON(w, http.StatusOK, s.tenantSAMLResponse(r, t, stored))
}

func (s *Server) handlePutTenantSAML(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.TenantSAML
	if !decodeJSONLimit(w, r, &req, 2<<20) {
		return
	}
	req.IDPMetadataXML = strings.TrimSpace(req.IDPMetadataXML)
	req.IDPMetadataURL = strings.TrimSpace(req.IDPMetadataURL)
	req.GroupAttribute = strings.TrimSpace(req.GroupAttribute)

	hasXML := req.IDPMetadataXML != ""
	hasURL := req.IDPMetadataURL != ""
	if hasXML == hasURL {
		writeErr(w, http.StatusBadRequest, "exactly one of idpMetadataXml or idpMetadataUrl is required")
		return
	}
	if req.GroupAttribute == "" {
		writeErr(w, http.StatusBadRequest, "groupAttribute is required")
		return
	}
	if len(req.GroupRoles) == 0 {
		writeErr(w, http.StatusBadRequest, "at least one group role is required")
		return
	}
	for g, role := range req.GroupRoles {
		if strings.TrimSpace(g) == "" {
			writeErr(w, http.StatusBadRequest, "group name cannot be empty")
			return
		}
		if !validTenantRole(role) {
			writeErr(w, http.StatusBadRequest, "group role must be admin, policy-editor or viewer")
			return
		}
	}

	if _, err := s.cfg.Store.GetTenant(r.Context(), t); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	} else if err != nil {
		s.internalErr(w, r, "get tenant", err)
		return
	}

	if _, err := s.cfg.Store.GetTenantOIDC(r.Context(), t); err == nil {
		writeErr(w, http.StatusConflict, "OIDC is configured for this tenant; remove the OIDC configuration first")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalErr(w, r, "check tenant oidc", err)
		return
	}

	var metadataBytes []byte
	if hasURL {
		var err error
		metadataBytes, err = s.fetchSAMLMetadata(r.Context(), req.IDPMetadataURL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		metadataBytes = []byte(req.IDPMetadataXML)
	}
	if _, err := parseAndValidateIDPMetadata(metadataBytes); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var spKey, spCert []byte
	existing, err := s.cfg.Store.GetTenantSAML(r.Context(), t)
	switch {
	case err == nil && len(existing.SPKey) > 0 && len(existing.SPCert) > 0:
		spKey, spCert = existing.SPKey, existing.SPCert
	case err == nil || errors.Is(err, store.ErrNotFound):
		spKey, spCert, err = generateSAMLSPKeyPair(t, s.now())
		if err != nil {
			s.internalErr(w, r, "generate saml sp key", err)
			return
		}
	default:
		s.internalErr(w, r, "load existing tenant saml", err)
		return
	}

	row, err := s.cfg.Store.UpdateTenantSAML(r.Context(), t, func(cur *store.TenantSAML) (store.TenantSAML, error) {
		revision, key, cert := "", spKey, spCert
		if cur != nil {
			revision = cur.Revision
			if len(cur.SPKey) > 0 && len(cur.SPCert) > 0 { // saved since it was read above
				key, cert = cur.SPKey, cur.SPCert
			}
		}
		if err := checkSignInPreconditions(r, revision); err != nil {
			return store.TenantSAML{}, err
		}
		return store.TenantSAML{
			IDPMetadata:    string(metadataBytes),
			IDPMetadataURL: req.IDPMetadataURL,
			GroupAttribute: req.GroupAttribute,
			GroupRoles:     req.GroupRoles,
			SPKey:          key,
			SPCert:         cert,
			UpdatedAt:      s.now().UTC(),
		}, nil
	})
	if err != nil {
		if writeSignInChanged(w, err) {
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "tenant not found")
			return
		}
		s.internalErr(w, r, "store tenant saml", err)
		return
	}
	w.Header().Set("ETag", revisionETag(row.Revision))
	writeJSON(w, http.StatusOK, s.tenantSAMLResponse(r, t, row))
}

func (s *Server) handleDeleteTenantSAML(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	err := deleteSignIn(r,
		func(ctx context.Context) (string, error) {
			cur, err := s.cfg.Store.GetTenantSAML(ctx, t)
			return cur.Revision, err
		},
		func(ctx context.Context, revision string) error {
			return s.cfg.Store.DeleteTenantSAMLRevision(ctx, t, revision)
		},
		func(ctx context.Context) error { return s.cfg.Store.DeleteTenantSAML(ctx, t) })
	switch {
	case writeSignInChanged(w, err):
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "SAML is not configured for this tenant")
	case err != nil:
		s.internalErr(w, r, "delete tenant saml", err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	if tenant == "" {
		writeErr(w, http.StatusBadRequest, "tenant required")
		return
	}
	cfg, err := s.cfg.Store.GetTenantSAML(r.Context(), tenant)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "SAML is not configured for this tenant")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant saml", err)
		return
	}
	sp, err := s.buildSAMLServiceProvider(r, tenant, cfg)
	if err != nil {
		s.internalErr(w, r, "build saml sp", err)
		return
	}
	raw, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		s.internalErr(w, r, "marshal saml metadata", err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(raw) //nolint:gosec // G705: XML we marshalled ourselves, served as SAML metadata
}

func (s *Server) startSAMLAuthn(w http.ResponseWriter, r *http.Request, tenant, purpose, relay string, forceAuthn bool) {
	cfg, err := s.cfg.Store.GetTenantSAML(r.Context(), tenant)
	if errors.Is(err, store.ErrNotFound) {
		switch purpose {
		case "enroll":
			writeOIDCErrorPage(w, http.StatusNotFound, "Not Available", "Sign-in enrolment is not configured for this organisation. Ask your administrator for a provisioning key.")
		case "reauth":
			writeOIDCErrorPage(w, http.StatusConflict, "Not Available", "No identity provider is configured for this organisation.")
		default:
			writeErr(w, http.StatusNotFound, "SAML is not configured for this tenant")
		}
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant saml", err)
		return
	}
	sp, err := s.buildSAMLServiceProvider(r, tenant, cfg)
	if err != nil {
		s.internalErr(w, r, "build saml sp", err)
		return
	}
	idpSSOURL := sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	if idpSSOURL == "" {
		s.internalErr(w, r, "saml idp redirect sso url", errors.New("missing HTTP-Redirect SSO endpoint"))
		return
	}
	authnReq, err := sp.MakeAuthenticationRequest(idpSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		s.internalErr(w, r, "saml authn request", err)
		return
	}
	if forceAuthn {
		force := true
		authnReq.ForceAuthn = &force
	}
	err = s.cfg.Store.PutSAMLRequest(r.Context(), store.SAMLRequest{
		ID:        authnReq.ID,
		TenantID:  tenant,
		Purpose:   purpose,
		Relay:     relay,
		ExpiresAt: s.now().Add(samlRequestTTL),
	}, s.now(), maxPendingSignIns)
	if err != nil {
		s.internalErr(w, r, "store saml request", err)
		return
	}
	redirectURL, err := authnReq.Redirect(authnReq.ID, sp)
	if err != nil {
		s.internalErr(w, r, "saml redirect url", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirectURL.String(), http.StatusFound) //nolint:gosec // G710: the IdP SSO URL from the admin-configured metadata
}

func (s *Server) handleSAMLLogin(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	if tenant == "" {
		writeErr(w, http.StatusBadRequest, "tenant required")
		return
	}
	s.startSAMLAuthn(w, r, tenant, "signin", "", false)
}

func (s *Server) handleEnrollSAMLStart(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	returnTo := r.URL.Query().Get("return_to")
	cstate := r.URL.Query().Get("state")
	if tenant == "" || !validReturnTo(returnTo) || len(cstate) > 128 {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The enrolment request has an invalid return address.")
		return
	}
	relayBytes, err := json.Marshal(samlEnrollRelay{ReturnTo: returnTo, State: cstate})
	if err != nil {
		s.internalErr(w, r, "marshal saml enroll relay", err)
		return
	}
	s.startSAMLAuthn(w, r, tenant, "enroll", string(relayBytes), false)
}

func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	if tenant == "" {
		writeSAMLForbidden(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, samlMaxACSBodyBytes)
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.log.WarnContext(r.Context(), "saml acs body too large", "tenant", tenant)
			writeOIDCErrorPage(w, http.StatusRequestEntityTooLarge, "Request Too Large", "The SAML response exceeds the maximum allowed size.")
			return
		}
		s.log.WarnContext(r.Context(), "saml acs form parse failed", "tenant", tenant, "err", err)
		writeSAMLForbidden(w)
		return
	}

	// Refuse HTTP-Artifact (prevents outbound SOAP resolution) and require POST SAMLResponse.
	if r.Form.Get("SAMLart") != "" || r.PostForm.Get("SAMLResponse") == "" {
		s.log.WarnContext(r.Context(), "saml acs missing SAMLResponse or unsupported artifact", "tenant", tenant)
		writeSAMLForbidden(w)
		return
	}
	relayState := r.PostForm.Get("RelayState")
	if relayState == "" {
		s.log.WarnContext(r.Context(), "saml acs missing RelayState", "tenant", tenant)
		writeSAMLForbidden(w)
		return
	}

	now := s.now()
	samlReq, err := s.cfg.Store.TakeSAMLRequest(r.Context(), relayState, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.log.WarnContext(r.Context(), "saml acs unknown or expired request", "tenant", tenant)
		} else {
			s.log.ErrorContext(r.Context(), "saml acs take request failed", "tenant", tenant, "err", err)
		}
		writeSAMLForbidden(w)
		return
	}
	if samlReq.TenantID != tenant {
		s.log.WarnContext(r.Context(), "saml acs tenant mismatch", "tenant", tenant)
		writeSAMLForbidden(w)
		return
	}

	cfg, err := s.cfg.Store.GetTenantSAML(r.Context(), tenant)
	if err != nil {
		s.log.WarnContext(r.Context(), "saml acs load tenant config failed", "tenant", tenant, "err", err)
		writeSAMLForbidden(w)
		return
	}
	sp, err := s.buildSAMLServiceProvider(r, tenant, cfg)
	if err != nil {
		s.log.ErrorContext(r.Context(), "saml acs build sp failed", "tenant", tenant, "err", err)
		writeSAMLForbidden(w)
		return
	}

	assertion, err := sp.ParseResponse(r, []string{samlReq.ID})
	if err != nil {
		reason := err
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			reason = ire.PrivateErr
		}
		s.log.WarnContext(r.Context(), "saml response rejected", "tenant", tenant, "err", reason)
		writeSAMLForbidden(w)
		return
	}

	if err := validateSAMLClockSkew(assertion, now, sp.AcsURL.String(), samlReq.ID, samlMaxClockSkew); err != nil {
		s.log.WarnContext(r.Context(), "saml assertion clock skew rejected", "tenant", tenant, "err", err)
		writeSAMLForbidden(w)
		return
	}

	if len(assertion.AuthnStatements) == 0 || assertion.AuthnStatements[0].AuthnInstant.IsZero() {
		s.log.WarnContext(r.Context(), "saml assertion missing AuthnInstant", "tenant", tenant)
		writeSAMLForbidden(w)
		return
	}
	authnInstant := assertion.AuthnStatements[0].AuthnInstant.UTC()
	auditExtra := "authnInstant=" + authnInstant.Format(time.RFC3339)

	subject, email, displayName, groups := extractSAMLIdentity(assertion, cfg.GroupAttribute)
	if subject == "" && email == "" {
		s.log.WarnContext(r.Context(), "saml assertion missing user identity", "tenant", tenant)
		writeSAMLForbidden(w)
		return
	}

	switch samlReq.Purpose {
	case "signin":
		s.finishAdminSSO(w, r, tenant, "saml", subject, email, groups, cfg.GroupRoles, auditExtra)
	case "enroll":
		var relay samlEnrollRelay
		if err := json.Unmarshal([]byte(samlReq.Relay), &relay); err != nil || !validReturnTo(relay.ReturnTo) {
			s.log.WarnContext(r.Context(), "saml acs invalid enroll relay", "tenant", tenant)
			writeSAMLForbidden(w)
			return
		}
		s.finishEnrollSSO(w, r, tenant, relay.ReturnTo, relay.State, "saml.enroll", store.UserIdentity{}, subject, email, displayName, groups, authnInstant, auditExtra)
	case "reauth":
		s.finishReauthSAML(w, r, tenant, samlReq.Relay, subject, email, authnInstant, auditExtra)
	default:
		s.log.WarnContext(r.Context(), "saml acs unknown purpose", "tenant", tenant, "purpose", samlReq.Purpose)
		writeSAMLForbidden(w)
	}
}

// validateSAMLClockSkew enforces a stricter clock skew bound (samlMaxClockSkew = 2m) than
// crewjam/saml's package-global MaxClockSkew (180s) without mutating global state.
func validateSAMLClockSkew(assertion *saml.Assertion, now time.Time, acsURL, expectedReqID string, skew time.Duration) error {
	if assertion.IssueInstant.Add(-skew).After(now) {
		return errors.New("assertion IssueInstant exceeds allowed clock skew")
	}
	if assertion.Conditions == nil {
		return errors.New("assertion missing Conditions")
	}
	if !assertion.Conditions.NotBefore.IsZero() && assertion.Conditions.NotBefore.Add(-skew).After(now) {
		return errors.New("assertion Conditions.NotBefore exceeds allowed clock skew")
	}
	if !assertion.Conditions.NotOnOrAfter.IsZero() && !now.Before(assertion.Conditions.NotOnOrAfter.Add(skew)) {
		return errors.New("assertion Conditions.NotOnOrAfter expired beyond allowed clock skew")
	}
	if assertion.Subject == nil {
		return errors.New("assertion missing Subject")
	}
	for _, sc := range assertion.Subject.SubjectConfirmations {
		if sc.Method != samlBearerMethod || sc.SubjectConfirmationData == nil {
			continue
		}
		d := sc.SubjectConfirmationData
		if d.Recipient != acsURL || d.InResponseTo != expectedReqID {
			continue
		}
		if !d.NotBefore.IsZero() && d.NotBefore.Add(-skew).After(now) {
			continue
		}
		if d.NotOnOrAfter.IsZero() || !now.Before(d.NotOnOrAfter.Add(skew)) {
			continue
		}
		return nil
	}
	return errors.New("assertion bearer SubjectConfirmationData outside allowed clock skew")
}

func extractSAMLIdentity(assertion *saml.Assertion, groupAttribute string) (subject, email, displayName string, groups []string) {
	var nameID string
	if assertion.Subject != nil && assertion.Subject.NameID != nil {
		nameID = strings.TrimSpace(assertion.Subject.NameID.Value)
	}
	for _, stmt := range assertion.AttributeStatements {
		for _, attr := range stmt.Attributes {
			if attr.Name == groupAttribute {
				for _, v := range attr.Values {
					if g := strings.TrimSpace(v.Value); g != "" {
						groups = append(groups, g)
					}
				}
			}
			if email == "" && isSAMLEmailAttribute(attr.Name) {
				for _, v := range attr.Values {
					if e := strings.TrimSpace(v.Value); e != "" {
						email = e
						break
					}
				}
			}
			if displayName == "" && isSAMLNameAttribute(attr.Name) {
				for _, v := range attr.Values {
					if n := strings.TrimSpace(v.Value); n != "" {
						displayName = n
						break
					}
				}
			}
		}
	}
	subject = nameID
	if subject == "" {
		subject = email
	}
	if email == "" && strings.Contains(nameID, "@") {
		email = nameID
	}
	return subject, email, displayName, groups
}

func isSAMLEmailAttribute(name string) bool {
	switch name {
	case "mail", "email", "emailAddress",
		"urn:oid:0.9.2342.19200300.100.1.3",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress":
		return true
	}
	return false
}

func isSAMLNameAttribute(name string) bool {
	switch name {
	case "displayName", "cn", "name",
		"urn:oid:2.5.4.3",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name":
		return true
	}
	return false
}
