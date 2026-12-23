package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/geoip"
	"github.com/yuky2020/opensase/pkg/store"
)

// Admin endpoints for tenant-local users (ADR-0061).

const (
	localMaxEmailLen  = 254
	localMaxNameLen   = 200
	localMaxCIDRs     = 64
	localMaxCountries = 300
)

// toAPILocalUser builds the admin API view of a local account. Secrets are never included.
func toAPILocalUser(a store.LocalAccount, u store.User, now time.Time) api.LocalUser {
	state := api.LocalUserActive
	switch {
	case a.Disabled:
		state = api.LocalUserDisabled
	case a.PasswordHash == "":
		state = api.LocalUserSetupPending
	case now.Before(a.LockedUntil):
		state = api.LocalUserLocked
	}
	out := api.LocalUser{
		ID:               a.UserID,
		Email:            u.Email,
		Name:             u.Name,
		PortalRole:       a.PortalRole,
		Devices:          a.Devices,
		AllowedCIDRs:     a.AllowedCIDRs,
		AllowedCountries: a.AllowedCountries,
		Disabled:         a.Disabled,
		State:            state,
		CreatedAt:        a.CreatedAt.UTC(),
	}
	if !a.LastLogin.IsZero() {
		out.LastLogin = a.LastLogin.UTC()
	}
	return out
}

// validLocalUserRequest validates and normalizes a local user create or update request.
func validLocalUserRequest(req *api.LocalUserRequest, create bool) error {
	if create {
		if req.Email == "" {
			return errors.New("email is required")
		}
		if len(req.Email) > localMaxEmailLen {
			return errors.New("email must be at most 254 bytes")
		}
		local, domain, ok := strings.Cut(req.Email, "@")
		if !ok || local == "" || domain == "" || strings.Contains(domain, "@") || strings.IndexFunc(req.Email, unicode.IsSpace) >= 0 {
			return errors.New("invalid email")
		}
		if len(req.Name) > localMaxNameLen {
			return errors.New("name must be at most 200 bytes")
		}
	}
	if req.PortalRole != "" && !validTenantRole(req.PortalRole) {
		return errors.New("portalRole must be empty, viewer, policy-editor or admin")
	}
	if len(req.AllowedCIDRs) > localMaxCIDRs {
		return errors.New("allowedCidrs must list at most 64 entries")
	}
	if len(req.AllowedCIDRs) > 0 {
		seen := make(map[string]struct{}, len(req.AllowedCIDRs))
		out := req.AllowedCIDRs[:0]
		for _, raw := range req.AllowedCIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return errors.New("invalid CIDR: " + err.Error())
			}
			c := p.Masked().String()
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			out = append(out, c)
		}
		req.AllowedCIDRs = out
	}
	if len(req.AllowedCountries) > localMaxCountries {
		return errors.New("allowedCountries must list at most 300 entries")
	}
	if len(req.AllowedCountries) > 0 {
		seen := make(map[string]struct{}, len(req.AllowedCountries))
		out := req.AllowedCountries[:0]
		for _, raw := range req.AllowedCountries {
			cc := strings.ToUpper(strings.TrimSpace(raw))
			if !geoip.ValidCountryCode(cc) {
				return errors.New("invalid country code")
			}
			if _, dup := seen[cc]; dup {
				continue
			}
			seen[cc] = struct{}{}
			out = append(out, cc)
		}
		req.AllowedCountries = out
	}
	return nil
}

// newSetupLink mints a one-time setup token, stores its SHA-256 hash and returns the setup URL.
func (s *Server) newSetupLink(ctx context.Context, userID string) (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	hash := sha256.Sum256([]byte(token))
	now := s.now().UTC().Truncate(time.Second)
	exp := now.Add(localSetupTTL)
	if err := s.cfg.Store.SetLocalSetup(ctx, userID, hash[:], exp, now); err != nil {
		return "", time.Time{}, err
	}
	return strings.TrimRight(s.cfg.ControlURL, "/") + "/admin/#/local-setup?token=" + token, exp, nil
}

func (s *Server) handleListLocalUsers(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	accounts, err := s.cfg.Store.ListLocalAccounts(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "list local accounts", err)
		return
	}
	now := s.now()
	out := make([]api.LocalUser, 0, len(accounts))
	for _, a := range accounts {
		u, err := s.cfg.Store.GetUser(r.Context(), t, a.UserID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			s.internalErr(w, r, "get user", err)
			return
		}
		out = append(out, toAPILocalUser(a, u, now))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateLocalUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.LocalUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := validLocalUserRequest(&req, true); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.cfg.Store.UserByEmail(r.Context(), t, req.Email)
	switch {
	case err == nil:
		if _, err := s.cfg.Store.GetLocalAccount(r.Context(), t, u.ID); err == nil {
			writeErr(w, http.StatusConflict, "a local account with this email exists")
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalErr(w, r, "get local account", err)
			return
		}
	case errors.Is(err, store.ErrNotFound):
		u = store.User{ID: uuid.NewString(), TenantID: t, Email: req.Email, Name: req.Name}
		if err := s.cfg.Store.CreateUser(r.Context(), u); err != nil {
			if errors.Is(err, store.ErrConflict) {
				writeErr(w, http.StatusConflict, "a local account with this email exists")
				return
			}
			s.internalErr(w, r, "create user", err)
			return
		}
	default:
		s.internalErr(w, r, "user by email", err)
		return
	}
	now := s.now().UTC().Truncate(time.Second)
	a := store.LocalAccount{
		UserID:           u.ID,
		TenantID:         t,
		PortalRole:       req.PortalRole,
		Devices:          req.Devices,
		AllowedCIDRs:     req.AllowedCIDRs,
		AllowedCountries: req.AllowedCountries,
		Disabled:         false,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.cfg.Store.CreateLocalAccount(r.Context(), a); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusConflict, "a local account with this email exists")
			return
		}
		s.internalErr(w, r, "create local account", err)
		return
	}
	setupURL, exp, err := s.newSetupLink(r.Context(), u.ID)
	if err != nil {
		s.internalErr(w, r, "create setup link", err)
		return
	}
	s.log.InfoContext(r.Context(), "local user created", "tenant", t, "user", u.ID, "role", a.PortalRole, "devices", a.Devices, "by", adminFrom(r).actor())
	writeJSON(w, http.StatusCreated, api.LocalUserSetup{
		User:      toAPILocalUser(a, u, now),
		SetupURL:  setupURL,
		ExpiresAt: exp,
	})
}

func (s *Server) handleGetLocalUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	a, err := s.cfg.Store.GetLocalAccount(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown local user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get local account", err)
		return
	}
	u, err := s.cfg.Store.GetUser(r.Context(), t, a.UserID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown local user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get user", err)
		return
	}
	writeJSON(w, http.StatusOK, toAPILocalUser(a, u, s.now()))
}

func (s *Server) handleUpdateLocalUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	var req api.LocalUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := validLocalUserRequest(&req, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := s.cfg.Store.GetLocalAccount(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown local user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get local account", err)
		return
	}
	now := s.now().UTC().Truncate(time.Second)
	a.PortalRole = req.PortalRole
	a.Devices = req.Devices
	a.AllowedCIDRs = req.AllowedCIDRs
	a.AllowedCountries = req.AllowedCountries
	a.Disabled = req.Disabled
	a.UpdatedAt = now
	if err := s.cfg.Store.UpdateLocalAccountSettings(r.Context(), a); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown local user")
			return
		}
		s.internalErr(w, r, "update local account", err)
		return
	}
	if req.Disabled {
		if err := s.cfg.Store.RevokeLocalSessions(r.Context(), a.UserID); err != nil {
			s.internalErr(w, r, "revoke local sessions", err)
			return
		}
	}
	u, err := s.cfg.Store.GetUser(r.Context(), t, a.UserID)
	if err != nil {
		s.internalErr(w, r, "get user", err)
		return
	}
	s.log.InfoContext(r.Context(), "local user updated", "tenant", t, "user", a.UserID, "role", a.PortalRole, "devices", a.Devices, "disabled", a.Disabled, "by", adminFrom(r).actor())
	writeJSON(w, http.StatusOK, toAPILocalUser(a, u, s.now()))
}

func (s *Server) handleDeleteLocalUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	err := s.cfg.Store.DeleteLocalAccount(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown local user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "delete local account", err)
		return
	}
	if err := s.cfg.Store.RevokeLocalSessions(r.Context(), id); err != nil {
		s.internalErr(w, r, "revoke local sessions", err)
		return
	}
	s.log.InfoContext(r.Context(), "local user deleted", "tenant", t, "user", id, "by", adminFrom(r).actor())
	w.WriteHeader(http.StatusNoContent)
}

// handleSignOutLocalUser ends every portal session of a local user. The password, the
// authenticator and the enrolled devices stay.
func (s *Server) handleSignOutLocalUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	a, err := s.cfg.Store.GetLocalAccount(r.Context(), t, chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown local user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get local account", err)
		return
	}
	if err := s.cfg.Store.RevokeLocalSessions(r.Context(), a.UserID); err != nil {
		s.internalErr(w, r, "revoke local sessions", err)
		return
	}
	s.log.InfoContext(r.Context(), "local user signed out", "tenant", t, "user", a.UserID, "by", adminFrom(r).actor())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleResetLocalUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	a, err := s.cfg.Store.GetLocalAccount(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown local user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get local account", err)
		return
	}
	setupURL, exp, err := s.newSetupLink(r.Context(), a.UserID)
	if err != nil {
		s.internalErr(w, r, "reset setup link", err)
		return
	}
	if err := s.cfg.Store.RevokeLocalSessions(r.Context(), a.UserID); err != nil {
		s.internalErr(w, r, "revoke local sessions", err)
		return
	}
	a.PasswordHash = ""
	a.TOTPSecret = nil
	a.TOTPPending = nil
	a.TOTPLastStep = 0
	a.Failed = 0
	a.LockedUntil = time.Time{}
	u, err := s.cfg.Store.GetUser(r.Context(), t, a.UserID)
	if err != nil {
		s.internalErr(w, r, "get user", err)
		return
	}
	s.log.InfoContext(r.Context(), "local user reset", "tenant", t, "user", a.UserID, "by", adminFrom(r).actor())
	writeJSON(w, http.StatusOK, api.LocalUserSetup{
		User:      toAPILocalUser(a, u, s.now()),
		SetupURL:  setupURL,
		ExpiresAt: exp,
	})
}
