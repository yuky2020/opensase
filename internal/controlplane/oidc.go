package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/oidc"
	"github.com/yuky2020/opensase/pkg/store"
)

type oidcProviderEntry struct {
	key       string
	provider  *oidc.Provider
	fetchedAt time.Time
}

func (s *Server) publicBaseURL(r *http.Request) string {
	base := strings.TrimRight(s.cfg.ControlURL, "/")
	if base == "" && r != nil {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	return base
}

func (s *Server) oidcCallbackURL(r *http.Request) string {
	return s.publicBaseURL(r) + "/v1/auth/oidc/callback"
}

func (s *Server) getOIDCProvider(ctx context.Context, tenantID string, cfg store.TenantOIDC, redirectURL string) (*oidc.Provider, error) {
	mapKey := tenantID + "\x00" + redirectURL
	// With the secret: another replica may have saved a new one, and only that one evicts.
	cacheKey := cfg.Issuer + "|" + cfg.ClientID + "|" + cfg.ClientSecret + "|" + redirectURL
	s.oidcMu.Lock()
	entry := s.oidcProviders[mapKey]
	if entry != nil && entry.key == cacheKey && s.now().Sub(entry.fetchedAt) < 10*time.Minute {
		prov := entry.provider
		s.oidcMu.Unlock()
		return prov, nil
	}
	s.oidcMu.Unlock()

	oidcCfg := oidc.Config{
		Issuer:       cfg.Issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  redirectURL,
		Scopes:       []string{"email", "profile"},
		// Keycloak and Entra ID, for example, have no groups scope by default: there the
		// groups claim comes from the client's own configuration.
		OptionalScopes: []string{"groups"},
	}

	prov, err := oidc.Discover(ctx, s.oidcClient, oidcCfg)
	if err != nil {
		return nil, err
	}

	s.oidcMu.Lock()
	s.oidcProviders[mapKey] = &oidcProviderEntry{
		key:       cacheKey,
		provider:  prov,
		fetchedAt: s.now(),
	}
	s.oidcMu.Unlock()
	return prov, nil
}

func (s *Server) evictOIDCProvider(tenantID string) {
	prefix := tenantID + "\x00"
	s.oidcMu.Lock()
	for k := range s.oidcProviders {
		if strings.HasPrefix(k, prefix) {
			delete(s.oidcProviders, k)
		}
	}
	s.oidcMu.Unlock()
}

// oidcErrorCode matches the error codes of RFC 6749 and OpenID Connect; anything else in the
// callback's error parameter is not repeated on the page.
var oidcErrorCode = regexp.MustCompile(`^[a-z_]{1,40}$`)

func writeOIDCErrorPage(w http.ResponseWriter, code int, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintf(w, "<!DOCTYPE html><html><head><title>%s</title></head><body><h1>%s</h1><p>%s</p></body></html>\n",
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(message))
}

func (s *Server) handleGetTenantOIDC(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	stored, err := s.cfg.Store.GetTenantOIDC(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "OIDC is not configured for this tenant")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant oidc", err)
		return
	}
	resp := api.TenantOIDC{
		Issuer:      stored.Issuer,
		ClientID:    stored.ClientID,
		HasSecret:   stored.ClientSecret != "",
		GroupRoles:  stored.GroupRoles,
		RedirectURL: s.oidcCallbackURL(r),
	}
	w.Header().Set("ETag", revisionETag(stored.Revision))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePutTenantOIDC(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.TenantOIDC
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Issuer = strings.TrimSpace(req.Issuer)
	if req.Issuer == "" {
		writeErr(w, http.StatusBadRequest, "issuer is required")
		return
	}
	u, err := url.Parse(req.Issuer)
	local := u != nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
	if err != nil || (u.Scheme != "https" && (u.Scheme != "http" || !local)) {
		writeErr(w, http.StatusBadRequest, "issuer must be https (or http on localhost/127.0.0.1/::1)")
		return
	}
	if err := checkOIDCIssuer(u, s.cfg.OIDCAllowPrivate); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.ClientID = strings.TrimSpace(req.ClientID)
	if req.ClientID == "" {
		writeErr(w, http.StatusBadRequest, "clientId is required")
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

	if _, err := s.cfg.Store.GetTenantSAML(r.Context(), t); err == nil {
		writeErr(w, http.StatusConflict, "SAML is configured for this tenant; remove the SAML configuration first")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalErr(w, r, "check tenant saml", err)
		return
	}

	row, err := s.cfg.Store.UpdateTenantOIDC(r.Context(), t, func(cur *store.TenantOIDC) (store.TenantOIDC, error) {
		revision, secret := "", req.ClientSecret
		if cur != nil {
			revision = cur.Revision
			if secret == "" {
				secret = cur.ClientSecret
			}
		}
		if err := checkSignInPreconditions(r, revision); err != nil {
			return store.TenantOIDC{}, err
		}
		return store.TenantOIDC{
			Issuer:       req.Issuer,
			ClientID:     req.ClientID,
			ClientSecret: secret,
			GroupRoles:   req.GroupRoles,
			UpdatedAt:    s.now().UTC(),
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
		s.internalErr(w, r, "store tenant oidc", err)
		return
	}

	s.evictOIDCProvider(t)

	resp := api.TenantOIDC{
		Issuer:      row.Issuer,
		ClientID:    row.ClientID,
		HasSecret:   row.ClientSecret != "",
		GroupRoles:  row.GroupRoles,
		RedirectURL: s.oidcCallbackURL(r),
	}
	w.Header().Set("ETag", revisionETag(row.Revision))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteTenantOIDC(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	err := deleteSignIn(r,
		func(ctx context.Context) (string, error) {
			cur, err := s.cfg.Store.GetTenantOIDC(ctx, t)
			return cur.Revision, err
		},
		func(ctx context.Context, revision string) error {
			return s.cfg.Store.DeleteTenantOIDCRevision(ctx, t, revision)
		},
		func(ctx context.Context) error { return s.cfg.Store.DeleteTenantOIDC(ctx, t) })
	switch {
	case writeSignInChanged(w, err):
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "OIDC is not configured for this tenant")
	case err != nil:
		s.internalErr(w, r, "delete tenant oidc", err)
	default:
		s.evictOIDCProvider(t)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	tenant := chi.URLParam(r, "tenant")
	if tenant == "" {
		writeErr(w, http.StatusBadRequest, "tenant required")
		return
	}
	cfg, err := s.cfg.Store.GetTenantOIDC(r.Context(), tenant)
	if errors.Is(err, store.ErrNotFound) {
		if _, serr := s.cfg.Store.GetTenantSAML(r.Context(), tenant); serr == nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/v1/auth/saml/"+url.PathEscape(tenant)+"/login", http.StatusFound)
			return
		} else if !errors.Is(serr, store.ErrNotFound) {
			s.internalErr(w, r, "get tenant saml", serr)
			return
		}
		writeErr(w, http.StatusNotFound, "OIDC is not configured for this tenant")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant oidc", err)
		return
	}

	redirectURL := s.oidcCallbackURL(r)
	prov, err := s.getOIDCProvider(r.Context(), tenant, cfg, redirectURL)
	if err != nil {
		s.log.ErrorContext(r.Context(), "oidc discovery failed", "tenant", tenant, "err", err)
		writeErr(w, http.StatusBadGateway, "failed to connect to identity provider")
		return
	}

	authReq, err := prov.AuthCodeURL()
	if err != nil {
		s.internalErr(w, r, "oidc auth code url", err)
		return
	}

	err = s.cfg.Store.PutOIDCPending(r.Context(), store.OIDCPending{
		State:     authReq.State,
		TenantID:  tenant,
		Verifier:  authReq.Verifier,
		Nonce:     authReq.Nonce,
		ExpiresAt: s.now().Add(10 * time.Minute),
	}, s.now(), maxPendingSignIns)
	if err != nil {
		s.internalErr(w, r, "store oidc sign-in", err)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authReq.URL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	if state == "" {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired. Please return to the portal and try again.")
		return
	}
	pending, err := s.cfg.Store.TakeOIDCPending(r.Context(), state, s.now())
	if errors.Is(err, store.ErrNotFound) {
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "The sign-in request is invalid or has expired. Please return to the portal and try again.")
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "oidc take pending sign-in failed", "err", err)
		writeOIDCErrorPage(w, http.StatusInternalServerError, "Sign-in Error", "Failed to load the sign-in request.")
		return
	}
	if pending.Purpose == "reauth" {
		// Step-up re-authentication (ADR-0048) shares the registered redirect URI.
		s.completeOIDCReauth(w, r, pending, code, r.URL.Query().Get("error"))
		return
	}
	if code == "" {
		if idpErr := r.URL.Query().Get("error"); oidcErrorCode.MatchString(idpErr) {
			s.log.WarnContext(r.Context(), "identity provider refused the sign-in", "tenant", pending.TenantID, "error", idpErr)
			writeOIDCErrorPage(w, http.StatusBadRequest, "Sign-in Failed", "The identity provider refused the sign-in ("+idpErr+").")
			return
		}
		writeOIDCErrorPage(w, http.StatusBadRequest, "Invalid Request", "Missing authorization code.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	cfg, err := s.cfg.Store.GetTenantOIDC(ctx, pending.TenantID)
	if err != nil {
		s.log.ErrorContext(ctx, "oidc get config failed", "tenant", pending.TenantID, "err", err)
		writeOIDCErrorPage(w, http.StatusInternalServerError, "Sign-in Error", "Failed to load tenant configuration.")
		return
	}

	redirectURL := s.oidcCallbackURL(r)
	prov, err := s.getOIDCProvider(ctx, pending.TenantID, cfg, redirectURL)
	if err != nil {
		s.log.ErrorContext(ctx, "oidc get provider failed", "tenant", pending.TenantID, "err", err)
		writeOIDCErrorPage(w, http.StatusBadGateway, "Sign-in Error", "Failed to connect to identity provider.")
		return
	}

	claims, err := prov.Exchange(ctx, code, pending.Verifier, pending.Nonce)
	if err != nil {
		s.log.ErrorContext(ctx, "oidc exchange failed", "tenant", pending.TenantID, "err", err)
		writeOIDCErrorPage(w, http.StatusBadRequest, "Sign-in Failed", "Identity verification failed.")
		return
	}
	if pending.Purpose == "enroll" {
		s.finishEnrollOIDC(w, r, pending, claims)
		return
	}

	s.finishAdminSSO(w, r, pending.TenantID, "oidc", claims.Subject, claims.Email, claims.Groups, cfg.GroupRoles, "")
}

// finishAdminSSO maps groups from an identity provider (OIDC or SAML) to the highest tenant
// role, mints a 1-hour tenant admin token, records the audit entry, and redirects to the
// portal. methodPrefix is "oidc" or "saml"; auditExtra, if non-empty, is appended to Path.
func (s *Server) finishAdminSSO(w http.ResponseWriter, r *http.Request, tenantID, methodPrefix, subject, email string, groups []string, groupRoles map[string]string, auditExtra string) {
	roleRank := func(role string) int {
		switch role {
		case api.TenantRoleAdmin:
			return 3
		case api.TenantRolePolicyEditor:
			return 2
		case api.TenantRoleViewer:
			return 1
		default:
			return 0
		}
	}

	var matchedRole string
	bestRank := 0
	for _, g := range groups {
		if role, ok := groupRoles[g]; ok {
			if rank := roleRank(role); rank > bestRank {
				bestRank = rank
				matchedRole = role
			}
		}
	}

	userActor := email
	if userActor == "" {
		userActor = subject
	}

	extra := ""
	if auditExtra != "" {
		extra = " " + auditExtra
	}

	if bestRank == 0 {
		auditEntry := store.AuditEntry{
			At:       s.now(),
			Actor:    userActor,
			TenantID: tenantID,
			Method:   methodPrefix + ".login.denied",
			Path:     "sub=" + subject + " email=" + email + extra,
			Status:   http.StatusForbidden,
		}
		if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), auditEntry); err != nil {
			s.log.ErrorContext(r.Context(), "audit write failed", "err", err)
		}
		writeOIDCErrorPage(w, http.StatusForbidden, "Access Denied", "Your identity provider groups do not grant access to this portal.")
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
	tokenNow := s.now().UTC().Truncate(time.Second)

	label := methodPrefix + ":" + userActor

	row := store.AdminToken{
		ID:        uuid.NewString(),
		TenantID:  tenantID,
		Name:      label,
		Hash:      hash[:],
		CreatedAt: tokenNow,
		ExpiresAt: tokenNow.Add(1 * time.Hour),
		Role:      matchedRole,
	}
	if err := s.cfg.Store.CreateAdminToken(r.Context(), row); err != nil {
		s.internalErr(w, r, "create admin token", err)
		return
	}

	auditEntry := store.AuditEntry{
		At:       s.now(),
		Actor:    userActor,
		TenantID: tenantID,
		Method:   methodPrefix + ".login",
		Path:     "sub=" + subject + " role=" + matchedRole + extra,
		Status:   http.StatusOK,
	}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), auditEntry); err != nil {
		s.log.ErrorContext(r.Context(), "audit write failed", "err", err)
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	dest := "/admin/#/oidc-signin?token=" + url.QueryEscape(tok)
	http.Redirect(w, r, dest, http.StatusSeeOther)
}
