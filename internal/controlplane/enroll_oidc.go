package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/oidc"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/store"
)

// Device enrolment through the identity provider (issue #68). The client opens
// /v1/enroll/oidc/{tenant}/start in a browser with its loopback (desktop) or app (Android)
// return URL. After the sign-in the Control Plane creates a single-use provisioning key for
// the signed-in user, valid enrollGrantTTL, and redirects to the return URL with it; the
// client then enrols with POST /v1/enroll as with any provisioning key.

const (
	enrollGrantTTL = 5 * time.Minute
	appReturnURL   = "opensase://enroll" // Android app link
	// enrollOIDCMaxAge requests auth_time from OIDC providers during enrolment (OIDC Core
	// §3.1.2.1) without forcing an unnecessary login prompt for active sessions.
	enrollOIDCMaxAge = 30 * 24 * 3600
)

// validReturnTo accepts http://127.0.0.1:PORT/..., http://[::1]:PORT/..., http://localhost:PORT/...
// (RFC 8252 loopback redirect) and the app URL. Anything else could send the key elsewhere.
func validReturnTo(s string) bool {
	if s == appReturnURL || strings.HasPrefix(s, appReturnURL+"?") {
		return true
	}
	return validLoopbackReturnTo(s)
}

// validLoopbackReturnTo accepts an RFC 8252 loopback HTTP URL with an explicit port and no
// credentials, query or fragment.
func validLoopbackReturnTo(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Port() == "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handleEnrollOIDCStart(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	returnTo := r.URL.Query().Get("return_to")
	cstate := r.URL.Query().Get("state")
	if !validReturnTo(returnTo) || len(cstate) > 128 {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The enrolment request has an invalid return address.")
		return
	}
	// Local users allowed to enrol devices sign in on a Control Plane form (ADR-0061); its
	// "company account" link comes back here with sso=1.
	if r.URL.Query().Get("sso") != "1" && pki.ValidID(tenant) && s.serveLocalEnrollForm(w, r, tenant, returnTo, cstate) {
		return
	}
	cfg, err := s.cfg.Store.GetTenantOIDC(r.Context(), tenant)
	if errors.Is(err, store.ErrNotFound) {
		if _, serr := s.cfg.Store.GetTenantSAML(r.Context(), tenant); serr == nil {
			target := "/v1/enroll/saml/" + url.PathEscape(tenant) + "/start"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // G710: same-origin path; the escaped tenant and the query are validated by the SAML start handler
			return
		} else if !errors.Is(serr, store.ErrNotFound) {
			s.internalErr(w, r, "get tenant saml", serr)
			return
		}
		writeOIDCErrorPage(w, http.StatusNotFound, "Not Available", "Sign-in enrolment is not configured for this organisation. Ask your administrator for a provisioning key.")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant oidc", err)
		return
	}
	prov, err := s.getOIDCProvider(r.Context(), tenant, cfg, s.oidcCallbackURL(r))
	if err != nil {
		s.log.ErrorContext(r.Context(), "oidc discovery failed", "tenant", tenant, "err", err)
		writeOIDCErrorPage(w, http.StatusBadGateway, "Sign-in Error", "Failed to connect to the identity provider.")
		return
	}
	maxAge := enrollOIDCMaxAge
	authReq, err := prov.AuthCodeURLWithOptions(oidc.AuthOptions{MaxAge: &maxAge})
	if err != nil {
		s.internalErr(w, r, "oidc auth code url", err)
		return
	}
	err = s.cfg.Store.PutOIDCPending(r.Context(), store.OIDCPending{
		State: authReq.State, TenantID: tenant, Verifier: authReq.Verifier, Nonce: authReq.Nonce,
		ExpiresAt: s.now().Add(10 * time.Minute), Purpose: "enroll", ReturnTo: returnTo, ClientState: cstate,
	}, s.now(), maxPendingSignIns)
	if err != nil {
		s.internalErr(w, r, "store oidc sign-in", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authReq.URL, http.StatusFound)
}

// finishEnrollOIDC handles the identity provider callback of a device enrolment.
func (s *Server) finishEnrollOIDC(w http.ResponseWriter, r *http.Request, pending store.OIDCPending, claims *oidc.Claims) {
	authAt := claims.AuthTime
	if authAt.IsZero() {
		authAt = claims.IssuedAt
	}
	s.finishEnrollSSO(w, r, pending.TenantID, pending.ReturnTo, pending.ClientState, "oidc.enroll", oidcIdentity(claims), claims.Subject, claims.Email, claims.Name, claims.Groups, authAt, "")
}

// finishEnrollSSO completes an IdP-authenticated device enrolment (OIDC or SAML): upserts
// the user, updates their groups, mints a single-use provisioning key valid for
// enrollGrantTTL (carrying the IdP sign-in time authAt for ADR-0048), records the audit
// entry, and redirects to returnTo. identity is empty unless an OpenID provider signed the user in.
func (s *Server) finishEnrollSSO(w http.ResponseWriter, r *http.Request, tenantID, returnTo, clientState, method string, identity store.UserIdentity, subject, rawEmail, name string, rawGroups []string, authAt time.Time, auditExtra string) {
	ctx := r.Context()
	email := strings.TrimSpace(rawEmail)
	if email == "" {
		writeOIDCErrorPage(w, http.StatusForbidden, "Sign-in Error", "Your identity provider did not send an email address, which enrolment needs.")
		return
	}
	u, err := s.cfg.Store.UserByEmail(ctx, tenantID, email)
	if errors.Is(err, store.ErrNotFound) {
		u = store.User{ID: uuid.NewString(), TenantID: tenantID, Email: email, Name: strings.TrimSpace(name)}
		if u.Name == "" {
			u.Name = email
		}
		err = s.cfg.Store.CreateUser(ctx, u)
	}
	if err != nil {
		s.internalErr(w, r, "enrolment user", err)
		return
	}
	if active, err := s.cfg.Store.UserActive(ctx, tenantID, u.ID); err != nil || !active {
		writeOIDCErrorPage(w, http.StatusForbidden, "Access Denied", "Your account is deactivated in this organisation.")
		return
	}
	groups := slices.Clone(rawGroups)
	slices.Sort(groups)
	if err := s.cfg.Store.SetUserGroups(ctx, tenantID, u.ID, slices.Compact(groups)); err != nil {
		s.internalErr(w, r, "user groups", err)
		return
	}
	if err := s.saveIdentity(ctx, tenantID, u.ID, identity); err != nil {
		s.internalErr(w, r, "user identity", err)
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	key := provisioningKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	hash := sha256.Sum256([]byte(key))
	if !authAt.IsZero() {
		authAt = authAt.UTC().Truncate(time.Second)
	}
	if err := s.cfg.Store.CreateProvisioningKey(ctx, store.ProvisioningKey{
		Hash:      hash[:],
		TenantID:  tenantID,
		UserID:    u.ID,
		MaxUses:   1,
		ExpiresAt: s.now().Add(enrollGrantTTL).UTC().Truncate(time.Second),
		AuthAt:    authAt,
	}); err != nil {
		s.internalErr(w, r, "enrolment key", err)
		return
	}
	auditPath := "sub=" + subject
	if auditExtra != "" {
		auditPath += " " + auditExtra
	}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(ctx), store.AuditEntry{
		At: s.now(), Actor: email, TenantID: tenantID, Method: method, Path: auditPath, Status: http.StatusOK,
	}); err != nil {
		s.log.ErrorContext(ctx, "audit write failed", "err", err)
	}
	q := url.Values{"code": {key}}
	if clientState != "" {
		q.Set("state", clientState)
	}
	sep := "?"
	if strings.Contains(returnTo, "?") {
		sep = "&"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, returnTo+sep+q.Encode(), http.StatusSeeOther)
}
