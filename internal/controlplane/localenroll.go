package controlplane

import (
	"context"
	"crypto/rand"
	_ "embed" // localenroll.html
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/store"
)

// Device sign-in with a local account (ADR-0061): an HTML form served by the Control Plane
// behind the enrolment URL the apps already open, so the apps do not change. The page has no
// script; the form token is single use and lives 10 minutes.

//go:embed localenroll.html
var localEnrollHTML string

var localEnrollTmpl = template.Must(template.New("local").Parse(localEnrollHTML))

const (
	localFormTTL         = 10 * time.Minute
	localPurposeEnroll   = "local-enroll"
	localPurposeReauth   = "local-reauth"
	localFormMaxBody     = 8 << 10
	localEnrollTitle     = "Sign in to enrol this device"
	localReauthTitle     = "Sign in again to continue"
	localFormFailMessage = "Sign-in failed. Check your email, password and code."
)

type localFormPage struct {
	Title, Tenant, Error, Action, Token, Email, SSOURL string
}

// renderLocalForm stores a new single-use form token and writes the sign-in page.
func (s *Server) renderLocalForm(w http.ResponseWriter, r *http.Request, status int, p store.OIDCPending, page localFormPage) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	p.State = base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	p.ExpiresAt = s.now().Add(localFormTTL)
	err := s.cfg.Store.PutOIDCPending(r.Context(), p, s.now(), 10000)
	if errors.Is(err, store.ErrCapacity) {
		writeErr(w, http.StatusServiceUnavailable, "sign-in capacity exceeded")
		return
	}
	if err != nil {
		s.internalErr(w, r, "store local sign-in", err)
		return
	}
	page.Token = p.State
	page.Action = "/v1/enroll/local/" + url.PathEscape(p.TenantID)
	if page.Tenant == "" {
		page.Tenant = p.TenantID
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	// No form-action: browsers apply it to the redirect after the post, which goes to the
	// app's own return address. The page has no script and html/template escapes every value.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	if err := localEnrollTmpl.Execute(w, page); err != nil {
		s.log.ErrorContext(r.Context(), "render local sign-in", "err", err)
	}
}

// tenantUsesSSO reports whether the tenant has OIDC or SAML for enrolment.
func (s *Server) tenantUsesSSO(ctx context.Context, tenant string) (bool, error) {
	if _, err := s.cfg.Store.GetTenantOIDC(ctx, tenant); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if _, err := s.cfg.Store.GetTenantSAML(ctx, tenant); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	return false, nil
}

// serveLocalEnrollForm shows the local sign-in form for a device enrolment when the tenant has
// local users allowed to enrol devices. It reports false, writing nothing, when there are none.
func (s *Server) serveLocalEnrollForm(w http.ResponseWriter, r *http.Request, tenant, returnTo, cstate string) bool {
	has, err := s.cfg.Store.TenantHasLocalDeviceUsers(r.Context(), tenant)
	if err != nil {
		s.internalErr(w, r, "local device users", err)
		return true
	}
	if !has {
		return false
	}
	page := localFormPage{Title: localEnrollTitle}
	sso, err := s.tenantUsesSSO(r.Context(), tenant)
	if err != nil {
		s.internalErr(w, r, "tenant sign-in", err)
		return true
	}
	if sso {
		q := url.Values{"return_to": {returnTo}, "sso": {"1"}}
		if cstate != "" {
			q.Set("state", cstate)
		}
		page.SSOURL = "/v1/enroll/oidc/" + url.PathEscape(tenant) + "/start?" + q.Encode()
	}
	s.renderLocalForm(w, r, http.StatusOK, store.OIDCPending{
		TenantID: tenant, Purpose: localPurposeEnroll, ReturnTo: returnTo, ClientState: cstate,
	}, page)
	return true
}

// handleEnrollLocalStart serves GET /v1/enroll/local/{tenant}/start.
func (s *Server) handleEnrollLocalStart(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	returnTo := r.URL.Query().Get("return_to")
	cstate := r.URL.Query().Get("state")
	if !pki.ValidID(tenant) || !validReturnTo(returnTo) || len(cstate) > 128 {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The enrolment request has an invalid return address.")
		return
	}
	if !s.serveLocalEnrollForm(w, r, tenant, returnTo, cstate) {
		writeOIDCErrorPage(w, http.StatusNotFound, "Not Available", "Sign-in enrolment is not configured for this organisation. Ask your administrator for a provisioning key.")
	}
}

// serveLocalReauthForm shows the local sign-in form for a device step-up (ADR-0048) when the
// device owner has an enabled local account allowed to use devices. It reports false,
// writing nothing, otherwise.
func (s *Server) serveLocalReauthForm(w http.ResponseWriter, r *http.Request, dev store.Device, reauth store.ReauthRequest) bool {
	ok, err := s.localDeviceAccount(r.Context(), dev)
	if err != nil {
		s.internalErr(w, r, "local account", err)
		return true
	}
	if !ok {
		return false
	}
	s.renderLocalForm(w, r, http.StatusOK, store.OIDCPending{
		TenantID: dev.TenantID, Purpose: localPurposeReauth, ReturnTo: reauth.ReturnTo, ClientState: reauth.ID,
	}, localFormPage{Title: localReauthTitle})
	return true
}

// localDeviceAccount reports whether the device owner has an enabled, set-up local account
// allowed to use devices.
func (s *Server) localDeviceAccount(ctx context.Context, dev store.Device) (bool, error) {
	if dev.UserID == "" {
		return false, nil
	}
	a, err := s.cfg.Store.LocalAccountByUser(ctx, dev.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return a.TenantID == dev.TenantID && a.Devices && !a.Disabled && a.PasswordHash != "", nil
}

// handleEnrollLocal serves POST /v1/enroll/local/{tenant}: the local sign-in form of a device
// enrolment or step-up. A refused sign-in answers 401 with the form again and a new token, so
// failures count towards the per-address limit; the reason goes to the audit log only.
func (s *Server) handleEnrollLocal(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	r.Body = http.MaxBytesReader(w, r.Body, localFormMaxBody)
	if !pki.ValidID(tenant) || r.ParseForm() != nil {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	token := r.PostForm.Get("form_token")
	email := strings.TrimSpace(r.PostForm.Get("email"))
	password := r.PostForm.Get("password")
	code := strings.TrimSpace(r.PostForm.Get("code"))
	if token == "" || len(token) > localMaxField || len(email) > localMaxField || len(password) > localMaxField || len(code) > localMaxField {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	pending, err := s.cfg.Store.TakeOIDCPending(r.Context(), token, s.now())
	if err == nil && (pending.TenantID != tenant || pending.Purpose != localPurposeEnroll && pending.Purpose != localPurposeReauth) {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired. Start again from the app.")
		return
	}
	if err != nil {
		s.internalErr(w, r, "local sign-in", err)
		return
	}
	a, u, reason, err := s.localAuthenticate(r.Context(), tenant, email, password, code, r.RemoteAddr, false)
	if err != nil {
		s.internalErr(w, r, "local sign-in", err)
		return
	}
	method := "local.enroll"
	title := localEnrollTitle
	if pending.Purpose == localPurposeReauth {
		method, title = "local.reauth", localReauthTitle
	}
	if reason != "" {
		s.auditLocal(r, tenant, localActor(email), method+".denied", "reason="+reason, http.StatusUnauthorized)
		pending.State = ""
		s.renderLocalForm(w, r, http.StatusUnauthorized, pending, localFormPage{Title: title, Error: localFormFailMessage, Email: email})
		return
	}
	subject := "local:" + a.UserID
	if pending.Purpose == localPurposeReauth {
		reauthReq, err := s.cfg.Store.TakeReauthRequest(r.Context(), pending.ClientState, s.now())
		if err != nil {
			writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired. Start again from the app.")
			return
		}
		s.finishReauthSSO(w, r, reauthReq, tenant, subject, u.Email, s.now(), "")
		return
	}
	// Keep the user's groups: a local sign-in carries none, and other sources (SCIM, an
	// earlier company sign-in) set them.
	groups, err := s.cfg.Store.UserGroups(r.Context(), u.ID)
	if err != nil {
		s.internalErr(w, r, "user groups", err)
		return
	}
	s.finishEnrollSSO(w, r, tenant, pending.ReturnTo, pending.ClientState, method, subject, u.Email, u.Name, groups, s.now(), "")
}
