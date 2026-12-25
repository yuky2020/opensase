package controlplane

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/oidc"
	"github.com/yuky2020/opensase/pkg/store"
)

// Step-up re-authentication (ADR-0048). A device calls POST /v1/device/reauth over mTLS and
// receives a Control Plane URL (/v1/device/reauth/start?id=...) that redirects the user's
// browser to the tenant's identity provider with forced sign-in (OIDC prompt=login&max_age=0
// or SAML ForceAuthn). On return, the Control Plane verifies that the signed-in user owns the
// device and signed in within the last 10 minutes, updates devices.auth_at, compiles and
// pushes a new snapshot for that device, and redirects to ReturnTo?result=ok|denied.
//
// With code=true the browser carries a one-time code back instead, and the update happens when
// the device sends it to POST /v1/device/reauth/complete.

const (
	reauthTTL           = 10 * time.Minute
	reauthMaxPending    = 10000
	reauthRateLimit     = 6 // requests per device per hour
	reauthRateWindow    = time.Hour
	reauthMaxAuthAge    = 10 * time.Minute
	reauthMaxFutureSkew = 2 * time.Minute
	reauthReturnURL     = "opensase://reauth"
)

// validReauthReturnTo accepts opensase://reauth (Android) or an RFC 8252 loopback HTTP URL
// (desktop), matching SSO enrolment return URL validation.
func validReauthReturnTo(s string) bool {
	if s == reauthReturnURL {
		return true
	}
	return validLoopbackReturnTo(s)
}

func redirectReauth(w http.ResponseWriter, r *http.Request, returnTo, result string) {
	sep := "?"
	if strings.Contains(returnTo, "?") {
		sep = "&"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, returnTo+sep+"result="+url.QueryEscape(result), http.StatusSeeOther)
}

func (s *Server) handleDeviceReauth(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var req api.ReauthRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validReauthReturnTo(req.ReturnTo) {
		writeErr(w, http.StatusBadRequest, "invalid returnTo: must be opensase://reauth or a loopback http URL")
		return
	}
	why, err := s.signInUnavailable(r.Context(), p.device)
	if err != nil {
		s.internalErr(w, r, "device sign-in", err)
		return
	}
	if why != "" {
		writeErr(w, http.StatusConflict, why)
		return
	}
	purpose := store.ReauthStepUpCode
	if !req.Code {
		purpose = store.ReauthStepUp
		needsCode, err := s.cfg.Store.CompletesReauth(r.Context(), p.device.ID)
		if err != nil {
			s.internalErr(w, r, "device sign-in", err)
			return
		}
		if needsCode {
			writeErr(w, http.StatusConflict, "update the client to sign in on this device")
			return
		}
	}
	s.startReauth(w, r, p.device, req.ReturnTo, purpose)
}

// handleDeviceReauthComplete finishes a step-up sign-in that was started with code=true.
func (s *Server) handleDeviceReauthComplete(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var req api.ReauthComplete
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, now := r.Context(), s.now().UTC()
	dev := p.device
	at, err := s.cfg.Store.CompleteReauth(ctx, hexSum([]byte(req.Code)), dev.ID, now)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusForbidden, "the sign-in code is not valid; sign in again")
		return
	}
	if err != nil {
		s.internalErr(w, r, "complete sign-in", err)
		return
	}
	dev.AuthAt = at
	if _, err := s.compileDevices(ctx, dev.TenantID, []store.Device{dev}); err != nil {
		s.internalErr(w, r, "compile device snapshot after reauth", err)
		return
	}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(ctx), store.AuditEntry{
		At: now, Actor: "device:" + dev.ID, TenantID: dev.TenantID, Method: "device.reauth", Path: "device=" + dev.ID, Status: http.StatusOK,
	}); err != nil {
		s.log.ErrorContext(ctx, "audit write failed", "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// signInUnavailable tells why nobody can sign in for the device in a browser, or "" if its
// owner can.
func (s *Server) signInUnavailable(ctx context.Context, dev store.Device) (string, error) {
	if dev.UserID == "" {
		return "device has no owning user", nil
	}
	owner, err := s.cfg.Store.GetUser(ctx, dev.TenantID, dev.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return "device has no owning user", nil
	}
	if err != nil {
		return "", fmt.Errorf("device owner: %w", err)
	}
	active, err := s.cfg.Store.UserActive(ctx, dev.TenantID, dev.UserID)
	if err != nil {
		return "", fmt.Errorf("device owner active: %w", err)
	}
	if !active || strings.TrimSpace(owner.Email) == "" {
		return "device has no active owning user", nil
	}
	// The owner's local account counts as an identity provider (ADR-0061).
	if ok, err := s.localDeviceAccount(ctx, dev); err != nil {
		return "", fmt.Errorf("local account: %w", err)
	} else if ok {
		return "", nil
	}
	_, err = s.cfg.Store.GetTenantOIDC(ctx, dev.TenantID)
	if errors.Is(err, store.ErrNotFound) {
		_, err = s.cfg.Store.GetTenantSAML(ctx, dev.TenantID)
	}
	if errors.Is(err, store.ErrNotFound) {
		return "identity provider is not configured for this tenant", nil
	}
	if err != nil {
		return "", fmt.Errorf("identity provider: %w", err)
	}
	return "", nil
}

// startReauth stores a sign-in request for the device and answers with the URL to open.
func (s *Server) startReauth(w http.ResponseWriter, r *http.Request, dev store.Device, returnTo, purpose string) {
	if s.reauthLimit.take(dev.ID, 1) == 0 {
		w.Header().Set("Retry-After", "3600")
		writeErr(w, http.StatusTooManyRequests, "re-authentication rate limit exceeded")
		return
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now().UTC()
	exp := now.Add(reauthTTL).Truncate(time.Second)

	err := s.cfg.Store.PutReauthRequest(r.Context(), store.ReauthRequest{
		ID:        id,
		Purpose:   purpose,
		DeviceID:  dev.ID,
		ReturnTo:  returnTo,
		ExpiresAt: exp,
	}, now, reauthMaxPending)
	if errors.Is(err, store.ErrCapacity) {
		writeErr(w, http.StatusServiceUnavailable, "re-authentication capacity exceeded")
		return
	}
	if err != nil {
		s.internalErr(w, r, "store reauth request", err)
		return
	}

	startURL := s.publicBaseURL(r) + "/v1/device/reauth/start?id=" + url.QueryEscape(id)
	writeJSON(w, http.StatusOK, api.ReauthResponse{
		URL:       startURL,
		ExpiresAt: exp,
	})
}

func (s *Server) handleDeviceReauthStart(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	now := s.now()
	reauthReq, err := s.cfg.Store.GetReauthRequest(r.Context(), id, now)
	if errors.Is(err, store.ErrNotFound) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get reauth request", err)
		return
	}

	dev, err := s.cfg.Store.GetDevice(r.Context(), reauthReq.DeviceID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (dev.Revoked || dev.UserID == "")) {
		writeOIDCErrorPage(w, http.StatusForbidden, "Access Denied", "This device cannot be re-authenticated.")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get reauth device", err)
		return
	}

	if s.serveLocalReauthForm(w, r, dev, reauthReq) { // owner with a local account (ADR-0061)
		return
	}

	oidcCfg, err := s.cfg.Store.GetTenantOIDC(r.Context(), dev.TenantID)
	if err == nil {
		prov, err := s.getOIDCProvider(r.Context(), dev.TenantID, oidcCfg, s.oidcCallbackURL(r))
		if err != nil {
			s.log.ErrorContext(r.Context(), "oidc discovery failed", "tenant", dev.TenantID, "err", err)
			writeOIDCErrorPage(w, http.StatusBadGateway, "Sign-in Error", "Failed to connect to the identity provider.")
			return
		}
		zero := 0
		authReq, err := prov.AuthCodeURLWithOptions(oidc.AuthOptions{
			Prompt: "login",
			MaxAge: &zero,
		})
		if err != nil {
			s.internalErr(w, r, "oidc reauth url", err)
			return
		}
		err = s.cfg.Store.PutOIDCPending(r.Context(), store.OIDCPending{
			State:       authReq.State,
			TenantID:    dev.TenantID,
			Verifier:    authReq.Verifier,
			Nonce:       authReq.Nonce,
			ExpiresAt:   reauthReq.ExpiresAt,
			Purpose:     "reauth",
			ReturnTo:    reauthReq.ReturnTo,
			ClientState: reauthReq.ID,
		}, now, maxPendingSignIns)
		if err != nil {
			s.internalErr(w, r, "store oidc reauth", err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, authReq.URL, http.StatusFound)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.internalErr(w, r, "get tenant oidc", err)
		return
	}

	if _, err := s.cfg.Store.GetTenantSAML(r.Context(), dev.TenantID); err == nil {
		s.startSAMLAuthn(w, r, dev.TenantID, "reauth", reauthReq.ID, true)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalErr(w, r, "get tenant saml", err)
		return
	}

	writeOIDCErrorPage(w, http.StatusConflict, "Not Available", "No identity provider is configured for this organisation.")
}

func (s *Server) handleDeviceReauthCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	idpErr := r.URL.Query().Get("error")

	if state == "" {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	now := s.now()
	pending, err := s.cfg.Store.TakeOIDCPending(r.Context(), state, now)
	if errors.Is(err, store.ErrNotFound) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "oidc reauth take pending failed", "err", err)
		writeOIDCErrorPage(w, http.StatusInternalServerError, "Sign-in Error", "Failed to load the sign-in request.")
		return
	}
	if pending.Purpose != "reauth" {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid.")
		return
	}
	s.completeOIDCReauth(w, r, pending, code, idpErr)
}

// completeOIDCReauth finishes an OIDC step-up re-authentication whose pending sign-in was
// taken by the callback (the registered /v1/auth/oidc/callback, or the legacy
// /v1/device/reauth/callback alias).
func (s *Server) completeOIDCReauth(w http.ResponseWriter, r *http.Request, pending store.OIDCPending, code, idpErr string) {
	now := s.now()
	reauthReq, err := s.cfg.Store.TakeReauthRequest(r.Context(), pending.ClientState, now)
	if errors.Is(err, store.ErrNotFound) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired.")
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "reauth take request failed", "err", err)
		writeOIDCErrorPage(w, http.StatusInternalServerError, "Sign-in Error", "Failed to load the sign-in request.")
		return
	}
	if !validReauthReturnTo(reauthReq.ReturnTo) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request has an invalid return address.")
		return
	}
	if idpErr != "" || code == "" {
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	cfg, err := s.cfg.Store.GetTenantOIDC(ctx, pending.TenantID)
	if err != nil {
		s.log.ErrorContext(ctx, "oidc reauth get config failed", "tenant", pending.TenantID, "err", err)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}
	prov, err := s.getOIDCProvider(ctx, pending.TenantID, cfg, s.oidcCallbackURL(r))
	if err != nil {
		s.log.ErrorContext(ctx, "oidc reauth get provider failed", "tenant", pending.TenantID, "err", err)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	claims, err := prov.Exchange(ctx, code, pending.Verifier, pending.Nonce)
	if err != nil {
		s.log.WarnContext(ctx, "oidc reauth exchange failed", "tenant", pending.TenantID, "err", err)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	s.finishReauthSSO(w, r, reauthReq, pending.TenantID, oidcIdentity(claims), claims.Subject, claims.Email, claims.AuthTime, "")
}

func (s *Server) finishReauthSAML(w http.ResponseWriter, r *http.Request, tenantID, reauthID, subject, email string, authnInstant time.Time, auditExtra string) {
	reauthReq, err := s.cfg.Store.TakeReauthRequest(r.Context(), reauthID, s.now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.log.WarnContext(r.Context(), "saml reauth unknown or expired request", "tenant", tenantID)
		} else {
			s.log.ErrorContext(r.Context(), "saml reauth take request failed", "tenant", tenantID, "err", err)
		}
		writeSAMLForbidden(w)
		return
	}
	s.finishReauthSSO(w, r, reauthReq, tenantID, store.UserIdentity{}, subject, email, authnInstant, auditExtra)
}

// finishReauthSSO validates the re-authenticated user and sign-in time, updates the
// device's auth_at timestamp, compiles and pushes a new Policy Snapshot for the device,
// writes the device.reauth audit entry, and redirects to ReturnTo?result=ok|denied. If the
// device completes the sign-in itself, it only sends the browser back with a one-time code.
func (s *Server) finishReauthSSO(w http.ResponseWriter, r *http.Request, reauthReq store.ReauthRequest, tenantID string, identity store.UserIdentity, subject, rawEmail string, authTime time.Time, auditExtra string) {
	ctx := r.Context()
	if !validReauthReturnTo(reauthReq.ReturnTo) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request has an invalid return address.")
		return
	}

	dev, err := s.cfg.Store.GetDevice(ctx, reauthReq.DeviceID)
	if err != nil || dev.TenantID != tenantID || dev.Revoked || dev.UserID == "" {
		s.log.WarnContext(ctx, "reauth device ineligible", "tenant", tenantID, "device", reauthReq.DeviceID)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	owner, err := s.cfg.Store.GetUser(ctx, dev.TenantID, dev.UserID)
	if err != nil {
		s.log.WarnContext(ctx, "reauth load owner failed", "tenant", tenantID, "device", dev.ID, "err", err)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}
	active, err := s.cfg.Store.UserActive(ctx, dev.TenantID, dev.UserID)
	if err != nil || !active {
		s.log.WarnContext(ctx, "reauth owner inactive", "tenant", tenantID, "device", dev.ID)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	email := strings.TrimSpace(rawEmail)
	if email == "" || !strings.EqualFold(email, strings.TrimSpace(owner.Email)) {
		s.log.WarnContext(ctx, "reauth owner mismatch", "tenant", tenantID, "device", dev.ID)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	now := s.now().UTC()
	if authTime.IsZero() || now.Sub(authTime) > reauthMaxAuthAge || authTime.After(now.Add(reauthMaxFutureSkew)) {
		s.log.WarnContext(ctx, "reauth sign-in time missing or stale", "tenant", tenantID, "device", dev.ID)
		redirectReauth(w, r, reauthReq.ReturnTo, "denied")
		return
	}

	authAt := authTime.UTC().Truncate(time.Second)
	if err := s.saveIdentity(ctx, tenantID, dev.UserID, identity); err != nil {
		s.internalErr(w, r, "user identity", err)
		return
	}
	auditPath := "device=" + dev.ID + " sub=" + subject
	if auditExtra != "" {
		auditPath += " " + auditExtra
	}
	if reauthReq.Purpose != store.ReauthStepUp {
		s.sendSignInCode(w, r, reauthReq, dev, owner.Email, auditPath, authAt)
		return
	}
	if err := s.cfg.Store.SetDeviceAuthAt(ctx, dev.ID, authAt); err != nil {
		s.internalErr(w, r, "set device auth_at", err)
		return
	}
	dev.AuthAt = authAt
	if _, err := s.compileDevices(ctx, dev.TenantID, []store.Device{dev}); err != nil {
		s.internalErr(w, r, "compile device snapshot after reauth", err)
		return
	}

	if err := s.cfg.Store.AddAudit(context.WithoutCancel(ctx), store.AuditEntry{
		At:       now,
		Actor:    owner.Email,
		TenantID: dev.TenantID,
		Method:   "device.reauth",
		Path:     auditPath,
		Status:   http.StatusOK,
	}); err != nil {
		s.log.ErrorContext(ctx, "audit write failed", "err", err)
	}

	redirectReauth(w, r, reauthReq.ReturnTo, "ok")
}
