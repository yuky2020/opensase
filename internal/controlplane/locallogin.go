package controlplane

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/internal/localauth"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/store"
)

// Local users (ADR-0061): tenant accounts with a password and a TOTP authenticator.
const (
	localSessionTTL  = time.Hour
	localMaxFailures = 5
	localLockout     = 15 * time.Minute
	localHashWait    = 5 * time.Second // wait for a password hash slot
	localSetupTTL    = 72 * time.Hour
	localSignInError = "sign-in failed"
	localMaxBody     = 4 << 10
	localMaxField    = 256 // email and code
	localMaxPassword = 512 // 128 characters of up to 4 bytes, the most that ValidPassword accepts
)

// Refusal reasons, written to the audit log only; the caller always sees localSignInError.
const (
	localReasonUnknown  = "unknown"
	localReasonPassword = "password"
	localReasonCode     = "code"
	localReasonNetwork  = "network"
	localReasonCountry  = "country"
	localReasonLocked   = "locked"
	localReasonDisabled = "disabled"
	localReasonSetup    = "setup"
	localReasonRole     = "role"
)

// totpAAD binds a sealed TOTP seed to its user.
func totpAAD(userID string) string { return "totp:" + userID }

// sourceAddr returns the TCP peer of a request (never a forwarded header), unmapped.
func sourceAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

// checkLocalSource applies the account's portal limits to the source address: "" when the
// address is allowed, else the refusal reason. Countries fail closed: without geolocation
// data, or for an address the data does not know, a user with country limits is refused.
func (s *Server) checkLocalSource(a store.LocalAccount, remote string) string {
	addr := sourceAddr(remote)
	if !addr.IsValid() {
		return localReasonNetwork
	}
	if len(a.AllowedCIDRs) > 0 {
		ok := false
		for _, c := range a.AllowedCIDRs {
			if p, err := netip.ParsePrefix(c); err == nil && p.Masked().Contains(addr) {
				ok = true
				break
			}
		}
		if !ok {
			return localReasonNetwork
		}
	}
	if len(a.AllowedCountries) > 0 {
		cc, _ := s.geoDB().Lookup(addr)
		if cc == "" || !slices.Contains(a.AllowedCountries, cc) {
			return localReasonCountry
		}
	}
	return ""
}

// localAuthenticate checks a local sign-in. portal selects the portal rules (source limits,
// a portal role); otherwise the account must be allowed to enrol devices. It returns the
// refusal reason, "" on success; then the code's step is recorded, so the code works once.
// The password hash is computed on every path, so timing does not tell whether an account
// exists. Source refusals do not count towards the lockout: someone on another network
// cannot lock the user out.
func (s *Server) localAuthenticate(ctx context.Context, tenant, email, password, code, remote string, portal bool) (store.LocalAccount, store.User, string, error) {
	var none store.LocalAccount
	u, err := s.cfg.Store.UserByEmail(ctx, tenant, strings.TrimSpace(email))
	if errors.Is(err, store.ErrNotFound) {
		if err := s.hashPassword(ctx, func() { localauth.DummyCheck(password) }); err != nil {
			return none, store.User{}, "", err
		}
		return none, store.User{}, localReasonUnknown, nil
	}
	if err != nil {
		return none, store.User{}, "", err
	}
	a, err := s.cfg.Store.LocalAccountByUser(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && a.TenantID != tenant {
		if err := s.hashPassword(ctx, func() { localauth.DummyCheck(password) }); err != nil {
			return none, store.User{}, "", err
		}
		return none, u, localReasonUnknown, nil
	}
	if err != nil {
		return none, u, "", err
	}
	pwOK := false
	if err := s.hashPassword(ctx, func() {
		if a.PasswordHash != "" {
			pwOK = localauth.CheckPassword(a.PasswordHash, password)
		} else {
			localauth.DummyCheck(password)
		}
	}); err != nil {
		return a, u, "", err
	}
	active, err := s.cfg.Store.UserActive(ctx, tenant, u.ID)
	if err != nil {
		return a, u, "", err
	}
	now := s.now()
	if portal {
		if reason := s.checkLocalSource(a, remote); reason != "" {
			return a, u, reason, nil
		}
	}
	switch {
	case a.Disabled || !active: // disabled here, or deactivated by SCIM
		return a, u, localReasonDisabled, nil
	case now.Before(a.LockedUntil):
		return a, u, localReasonLocked, nil
	case a.PasswordHash == "" || len(a.TOTPSecret) == 0:
		return a, u, localReasonSetup, nil
	case portal && a.PortalRole == "", !portal && !a.Devices:
		return a, u, localReasonRole, nil
	}
	// Counted as a failure before the result is used, so parallel attempts cannot get more
	// than localMaxFailures answers; a success clears the count.
	if err := s.cfg.Store.ReserveLocalAttempt(ctx, a.UserID, now, localMaxFailures, localLockout); errors.Is(err, store.ErrNotFound) {
		return a, u, localReasonLocked, nil
	} else if err != nil {
		return a, u, "", err
	}
	if !pwOK {
		return a, u, localReasonPassword, nil
	}
	seed, err := s.cfg.Authority.OpenSecret(totpAAD(a.UserID), a.TOTPSecret)
	if err != nil {
		return a, u, "", err
	}
	step, ok := localauth.VerifyTOTP(seed, code, now, a.TOTPLastStep)
	clear(seed)
	if !ok {
		return a, u, localReasonCode, nil
	}
	// The store records the step only if it is newer than the last one, so two requests
	// racing with the same code cannot both succeed.
	if err := s.cfg.Store.RecordLocalSuccess(ctx, a.UserID, step, now); errors.Is(err, store.ErrNotFound) {
		return a, u, localReasonCode, nil
	} else if err != nil {
		return a, u, "", err
	}
	return a, u, "", nil
}

// errHashBusy is returned when no password hash slot frees up within localHashWait.
var errHashBusy = errors.New("too many sign-ins in progress")

// hashPassword runs f, which computes one password hash, in one of the hash slots: the hash is
// slow on purpose, and a burst of sign-ins must not take every CPU from the other requests.
func (s *Server) hashPassword(ctx context.Context, f func()) error {
	ctx, cancel := context.WithTimeout(ctx, localHashWait)
	defer cancel()
	select {
	case s.hashSlots <- struct{}{}:
	case <-ctx.Done():
		return errHashBusy
	}
	defer func() { <-s.hashSlots }()
	f()
	return nil
}

// localBusy answers a sign-in that got no password hash slot.
func (s *Server) localBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	writeErr(w, http.StatusServiceUnavailable, "too many sign-ins in progress; retry in a few seconds")
}

// auditLocal records a local sign-in event. Secrets never reach it.
func (s *Server) auditLocal(r *http.Request, tenant, actor, method, detail string, status int) {
	e := store.AuditEntry{At: s.now(), Actor: actor, TenantID: tenant, Method: method, Path: detail, Status: status}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), e); err != nil {
		s.log.ErrorContext(r.Context(), "audit write failed", "err", err, "method", method)
	}
}

// localActor names a local user in the audit log.
func localActor(email string) string {
	if len(email) > localMaxField {
		email = email[:localMaxField]
	}
	return "local:" + email
}

// handleLocalLogin serves POST /v1/auth/local/{tenant}/login: email, password and code in
// one request, answered with a 1-hour portal token, or 401 "sign-in failed" whatever the
// reason. Failures count towards the per-address limit of limitEnroll.
func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tenant := chi.URLParam(r, "tenant")
	var req api.LocalLoginRequest
	if !pki.ValidID(tenant) || !decodeLocal(w, r, &req) || len(req.Email) > localMaxField || len(req.Password) > localMaxPassword || len(req.Code) > localMaxField {
		writeErr(w, http.StatusUnauthorized, localSignInError)
		return
	}
	a, _, reason, err := s.localAuthenticate(r.Context(), tenant, req.Email, req.Password, req.Code, r.RemoteAddr, true)
	if errors.Is(err, errHashBusy) {
		s.localBusy(w)
		return
	}
	if err != nil {
		s.internalErr(w, r, "local sign-in", err)
		return
	}
	if reason != "" {
		s.auditLocal(r, tenant, localActor(req.Email), "local.login.denied", "reason="+reason, http.StatusUnauthorized)
		writeErr(w, http.StatusUnauthorized, localSignInError)
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	tok := adminTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	hash := sha256.Sum256([]byte(tok))
	now := s.now().UTC().Truncate(time.Second)
	row := store.AdminToken{
		ID:          uuid.NewString(),
		TenantID:    tenant,
		Name:        localActor(req.Email),
		Hash:        hash[:],
		CreatedAt:   now,
		ExpiresAt:   now.Add(localSessionTTL),
		Role:        a.PortalRole,
		LocalUserID: a.UserID,
	}
	if err := s.cfg.Store.CreateAdminToken(r.Context(), row); err != nil {
		s.internalErr(w, r, "create admin token", err)
		return
	}
	s.auditLocal(r, tenant, localActor(req.Email), "local.login", "role="+a.PortalRole+" token="+row.ID, http.StatusOK)
	writeJSON(w, http.StatusOK, api.LocalLoginResponse{Token: tok, ExpiresAt: row.ExpiresAt, Role: a.PortalRole})
}

// decodeLocal reads a small JSON object without answering: the caller picks the error, so
// a malformed sign-in looks like any other failed one.
func decodeLocal(w http.ResponseWriter, r *http.Request, v any) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, localMaxBody))
	if err != nil {
		return false
	}
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '{' {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

// setupAccount finds the account of a live setup link.
func (s *Server) setupAccount(ctx context.Context, token string) (store.LocalAccount, store.User, error) {
	if token == "" || len(token) > localMaxField {
		return store.LocalAccount{}, store.User{}, store.ErrNotFound
	}
	h := sha256.Sum256([]byte(token))
	a, err := s.cfg.Store.LocalAccountBySetupHash(ctx, h[:], s.now())
	if err != nil {
		return a, store.User{}, err
	}
	u, err := s.cfg.Store.GetUser(ctx, a.TenantID, a.UserID)
	return a, u, err
}

const localSetupInvalid = "this setup link is not valid any more"

// handleLocalSetupInfo serves POST /v1/auth/local/setup/info: a fresh TOTP seed for the
// setup page, kept sealed until the user confirms a code from it.
func (s *Server) handleLocalSetupInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req api.LocalSetupToken
	if !decodeLocal(w, r, &req) {
		writeErr(w, http.StatusNotFound, localSetupInvalid)
		return
	}
	a, u, err := s.setupAccount(r.Context(), req.Token)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, localSetupInvalid)
		return
	}
	if err != nil {
		s.internalErr(w, r, "local setup", err)
		return
	}
	seed, err := localauth.NewTOTPSecret()
	if err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	defer clear(seed)
	sealed, err := s.cfg.Authority.SealSecret(totpAAD(a.UserID), seed)
	if err != nil {
		s.internalErr(w, r, "seal TOTP seed", err)
		return
	}
	if err := s.cfg.Store.SetLocalPending(r.Context(), a.UserID, sealed); err != nil {
		s.internalErr(w, r, "local setup", err)
		return
	}
	issuer := "OpenSASE (" + a.TenantID + ")"
	writeJSON(w, http.StatusOK, api.LocalSetupInfo{
		Tenant: a.TenantID, Email: u.Email, Issuer: issuer,
		Secret: localauth.Base32Secret(seed), URI: localauth.TOTPURI(seed, issuer, u.Email),
	})
}

// handleLocalSetup serves POST /v1/auth/local/setup: the user's password and a code from the
// seed of the setup page. On success the link stops working.
func (s *Server) handleLocalSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req api.LocalSetupRequest
	if !decodeLocal(w, r, &req) {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	a, u, err := s.setupAccount(r.Context(), req.Token)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, localSetupInvalid)
		return
	}
	if err != nil {
		s.internalErr(w, r, "local setup", err)
		return
	}
	if err := localauth.ValidPassword(req.Password, u.Email); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(a.TOTPPending) == 0 {
		writeErr(w, http.StatusBadRequest, "open the setup page again to get a code seed")
		return
	}
	seed, err := s.cfg.Authority.OpenSecret(totpAAD(a.UserID), a.TOTPPending)
	if err != nil {
		s.internalErr(w, r, "open TOTP seed", err)
		return
	}
	step, ok := localauth.VerifyTOTP(seed, req.Code, s.now(), 0)
	clear(seed)
	if !ok {
		writeErr(w, http.StatusBadRequest, "the code does not match; check the time on your phone and try again")
		return
	}
	var hash string
	if herr := s.hashPassword(r.Context(), func() { hash, err = localauth.HashPassword(req.Password) }); herr != nil {
		err = herr
	}
	if errors.Is(err, errHashBusy) {
		s.localBusy(w)
		return
	}
	if err != nil {
		s.internalErr(w, r, "hash password", err)
		return
	}
	th := sha256.Sum256([]byte(req.Token))
	err = s.cfg.Store.CompleteLocalSetup(r.Context(), a.UserID, th[:], hash, a.TOTPPending, step, s.now())
	if errors.Is(err, store.ErrNotFound) { // reset or completed meanwhile
		writeErr(w, http.StatusNotFound, localSetupInvalid)
		return
	}
	if err != nil {
		s.internalErr(w, r, "local setup", err)
		return
	}
	s.auditLocal(r, a.TenantID, localActor(u.Email), "local.setup", "", http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}
