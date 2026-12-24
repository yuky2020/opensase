package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/saas"
	"github.com/yuky2020/opensase/pkg/store"
)

// Admin credentials (security finding ST-03). The token in Config.AdminToken is the
// super-admin. Tenant admin tokens are issued per tenant, stored as SHA-256 hashes, and
// administer that tenant only.

const (
	adminTokenPrefix       = "osa_"
	defaultAdminTokenValid = 90 * 24 * time.Hour
	maxAdminTokenValid     = 365 * 24 * time.Hour
	maxAdminTokenName      = 100
)

// adminScope is the authenticated admin of a request.
type adminScope struct {
	tenant  string // "" for the super-admin
	tokenID string
	role    string // tenant role (ADR-0027); "" for the super-admin
}

func (a adminScope) super() bool { return a.tenant == "" }

func adminFrom(r *http.Request) adminScope {
	a, _ := r.Context().Value(keyAdmin).(adminScope)
	return a
}

// requireAdmin authenticates "Authorization: Bearer <token>". The super-admin token is
// compared in constant time. A tenant admin token is looked up by its SHA-256: the token has
// 256 bits of entropy, so the timing of an index lookup by hash reveals nothing usable.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(s.cfg.AdminToken))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Guessing limit (ADR-0062): a source that sent too many refused credentials gets
		// 429 for every admin request, valid or not, until its window ends, so a guess
		// cannot be confirmed by a different answer. The source is the TCP peer.
		ip := limitKey(r.RemoteAddr)
		if !s.adminLimit.has(ip, s.cfg.AdminAuthRate) {
			if s.adminLimit.first("log:" + ip) {
				s.log.WarnContext(r.Context(), "admin authentication limit hit", "remote", ip)
			}
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "too many refused admin credentials; retry later")
			return
		}
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(tok))
		isSuper := subtle.ConstantTimeCompare(got[:], want[:]) == 1
		var scope adminScope
		authed := false
		switch {
		case !ok || tok == "":
			// no credential
		case isSuper:
			authed = true
		case strings.HasPrefix(tok, adminTokenPrefix):
			t, err := s.cfg.Store.AuthAdminToken(r.Context(), got[:], s.now())
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				s.internalErr(w, r, "admin token", err)
				return
			}
			if err == nil && t.TenantID != "" {
				role, ok, err := s.localSessionRole(r, t)
				if err != nil {
					s.internalErr(w, r, "local account", err)
					return
				}
				if ok {
					authed = true
					scope = adminScope{tenant: t.TenantID, tokenID: t.ID, role: role}
				}
			}
		}
		if !authed {
			if ok && tok != "" {
				s.adminLimit.take(ip, 1) // only a presented credential is a guess
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="opensase-admin"`)
			writeErr(w, http.StatusUnauthorized, "admin token required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyAdmin, scope)))
	})
}

// localSessionRole re-checks, on every request, the account behind a local user's portal
// token (ADR-0061): the session ends when the account is disabled, reset, deleted or left
// without a portal role, and it follows the account's current role and source limits. Other
// tokens keep their own role.
func (s *Server) localSessionRole(r *http.Request, t store.AdminToken) (string, bool, error) {
	if t.LocalUserID == "" {
		return t.Role, true, nil
	}
	a, err := s.cfg.Store.LocalAccountByUser(r.Context(), t.LocalUserID)
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if a.TenantID != t.TenantID || a.Disabled || a.PasswordHash == "" || len(a.TOTPSecret) == 0 ||
		!validTenantRole(a.PortalRole) || s.checkLocalSource(a, r.RemoteAddr) != "" {
		return "", false, nil
	}
	if active, err := s.cfg.Store.UserActive(r.Context(), a.TenantID, a.UserID); err != nil || !active {
		return "", false, err // deactivated by SCIM
	}
	return a.PortalRole, true, nil
}

// requireSuper limits a route to the super-admin.
func requireSuper(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !adminFrom(r).super() {
			writeErr(w, http.StatusForbidden, "super-admin only")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireTenantScope limits /tenants/{t}/... to the caller's tenant. Another tenant answers
// 404, exactly like a tenant that does not exist, so tenant IDs cannot be probed.
func requireTenantScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := adminFrom(r); !a.super() && a.tenant != chi.URLParam(r, "t") {
			writeErr(w, http.StatusNotFound, "unknown tenant")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireTenantRole enforces the role of a tenant admin token (ADR-0027) on tenant routes:
// a viewer only reads, a policy editor also replaces the tenant policy, an admin does
// everything. The super-admin is not limited. Refusals answer 403 and are audited.
func requireTenantRole(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := adminFrom(r)
		// The middleware runs before the sub-router matches, so the path is checked, not the
		// route pattern. chi has already cleaned it.
		if !a.super() && !roleAllows(a.role, r.Method, r.URL.Path, chi.URLParam(r, "t")) {
			writeErr(w, http.StatusForbidden, "the "+a.role+" role cannot do this")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// roleAllows decides one request on /v1/admin/tenants/{tenant}/....
func roleAllows(role, method, path, tenant string) bool {
	// Local accounts (ADR-0061): even listing them is for admins only, since it shows who can
	// sign in and from where.
	if p := "/v1/admin/tenants/" + tenant + "/local-users"; path == p || strings.HasPrefix(path, p+"/") {
		return role == api.TenantRoleAdmin
	}
	read := method == http.MethodGet || method == http.MethodHead ||
		method == http.MethodPost && path == "/v1/admin/tenants/"+tenant+"/policy-test" // evaluates, changes nothing
	switch role {
	case api.TenantRoleAdmin:
		return true
	case api.TenantRolePolicyEditor:
		return read || method == http.MethodPut && path == "/v1/admin/tenants/"+tenant+"/policy" ||
			method == http.MethodPost && isPolicyVersionAction(path, tenant)
	case api.TenantRoleViewer:
		return read
	}
	return false // unknown role: nothing
}

// isPolicyVersionAction reports whether path is /v1/admin/tenants/{tenant}/policy/versions/{v}/
// followed by restore, confirm or revert.
func isPolicyVersionAction(path, tenant string) bool {
	rest, ok := strings.CutPrefix(path, "/v1/admin/tenants/"+tenant+"/policy/versions/")
	v, action, _ := strings.Cut(rest, "/")
	return ok && v != "" && strings.Trim(v, "0123456789") == "" && (action == "restore" || action == "confirm" || action == "revert")
}

func validTenantRole(r string) bool {
	return r == api.TenantRoleAdmin || r == api.TenantRolePolicyEditor || r == api.TenantRoleViewer
}

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	a := adminFrom(r)
	if a.super() {
		writeJSON(w, http.StatusOK, api.AdminIdentity{Role: "super"})
		return
	}
	writeJSON(w, http.StatusOK, api.AdminIdentity{Role: "tenant", TenantID: a.tenant, TokenID: a.tokenID, TenantRole: a.role})
}

func toAPIAdminToken(t store.AdminToken) api.AdminToken {
	out := api.AdminToken{ID: t.ID, TenantID: t.TenantID, Name: t.Name, CreatedAt: t.CreatedAt.UTC(), ExpiresAt: t.ExpiresAt.UTC(), Revoked: t.Revoked, Role: t.Role}
	if !t.LastUsed.IsZero() {
		out.LastUsed = t.LastUsed.UTC()
	}
	return out
}

func (s *Server) handleCreateAdminToken(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.AdminTokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > maxAdminTokenName {
		writeErr(w, http.StatusBadRequest, "name is required (at most 100 bytes)")
		return
	}
	if req.Role == "" {
		req.Role = api.TenantRoleAdmin
	}
	if !validTenantRole(req.Role) {
		writeErr(w, http.StatusBadRequest, "role must be admin, policy-editor or viewer")
		return
	}
	validFor := time.Duration(req.ValidFor) * time.Second
	if validFor <= 0 {
		validFor = defaultAdminTokenValid
	}
	validFor = min(validFor, maxAdminTokenValid)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	tok := adminTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	hash := sha256.Sum256([]byte(tok))
	now := s.now().UTC().Truncate(time.Second)
	row := store.AdminToken{ID: uuid.NewString(), TenantID: t, Name: req.Name, Hash: hash[:], CreatedAt: now, ExpiresAt: now.Add(validFor), Role: req.Role}
	if err := s.cfg.Store.CreateAdminToken(r.Context(), row); err != nil {
		s.internalErr(w, r, "create admin token", err)
		return
	}
	s.log.InfoContext(r.Context(), "admin token created", "tenant", t, "id", row.ID, "name", row.Name, "role", row.Role, "expires", row.ExpiresAt, "by", adminFrom(r).actor())
	writeJSON(w, http.StatusCreated, api.AdminTokenCreated{AdminToken: toAPIAdminToken(row), Token: tok})
}

func (s *Server) handleListAdminTokens(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	ts, err := s.cfg.Store.ListAdminTokens(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "list admin tokens", err)
		return
	}
	out := make([]api.AdminToken, 0, len(ts))
	for _, x := range ts {
		out = append(out, toAPIAdminToken(x))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeAdminToken(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	err := s.cfg.Store.RevokeAdminToken(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown admin token")
		return
	}
	if err != nil {
		s.internalErr(w, r, "revoke admin token", err)
		return
	}
	s.log.InfoContext(r.Context(), "admin token revoked", "tenant", t, "id", id, "by", adminFrom(r).actor())
	w.WriteHeader(http.StatusNoContent)
}

// actor names the admin for audit logs (never the token itself).
func (a adminScope) actor() string {
	if a.super() {
		return "super"
	}
	return "token:" + a.tokenID
}

// auditAdmin records every admin write (anything but GET and HEAD) with its actor, route
// tenant and outcome, after the handler ran. Reads are not recorded. A failed audit write is
// logged but does not fail the request, which has already been answered.
func (s *Server) auditAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), auditDetailKey{}, new(string)))
		// Deferred: a handler that cuts the connection halfway (a user export) is recorded too.
		defer s.recordAdmin(r, sw)
		next.ServeHTTP(sw, r)
	})
}

// auditDetailKey holds the *string that a handler adds to the path of its audit entry.
type auditDetailKey struct{}

// setAuditDetail adds a query to the path of this request's audit entry.
func setAuditDetail(r *http.Request, q url.Values) {
	if d, ok := r.Context().Value(auditDetailKey{}).(*string); ok {
		*d = "?" + q.Encode()
	}
}

func (s *Server) recordAdmin(r *http.Request, sw *statusWriter) {
	code := sw.code
	if code == 0 {
		code = http.StatusOK
	}
	tenant := ""
	if rc := chi.RouteContext(r.Context()); rc != nil {
		tenant = rc.URLParam("t")
	}
	path := r.URL.Path
	if d, ok := r.Context().Value(auditDetailKey{}).(*string); ok {
		path += *d
	}
	e := store.AuditEntry{At: s.now(), Actor: adminFrom(r).actor(), TenantID: tenant, Method: r.Method, Path: path, Status: code}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), e); err != nil {
		s.log.ErrorContext(r.Context(), "admin audit write failed", "err", err, "method", e.Method, "path", e.Path, "actor", e.Actor)
	}
}

// handleListAudit serves /v1/admin/tenants/{t}/audit (that tenant) and /v1/admin/audit
// (super-admin: everything, or ?tenant=).
// handleVerifyAudit recomputes the audit hash chain (issue #18, ADR-0028), super-admin only.
// With ?id=N&hash=H it also checks that entry N still has the hash H published earlier, which
// detects a history rewritten end to end.
func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	idStr, want := r.URL.Query().Get("id"), r.URL.Query().Get("hash")
	var id int64
	if idStr != "" && want != "" {
		var err error
		if id, err = strconv.ParseInt(idStr, 10, 64); err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "id must be a positive integer")
			return
		}
	}
	v, h, err := s.cfg.Store.VerifyAuditAt(r.Context(), id)
	if err != nil {
		s.internalErr(w, r, "verify audit", err)
		return
	}
	out := api.AuditVerification{Entries: v.Entries, HeadID: v.HeadID, Head: hex.EncodeToString(v.Head), AnchorID: v.AnchorID, BadID: v.BadID, Reason: v.Reason}
	if id > 0 {
		switch {
		case h == nil && id <= v.AnchorID:
			out.Pinned = "removed by retention"
		case h == nil:
			out.Pinned = "missing"
		case hex.EncodeToString(h) == strings.ToLower(want):
			out.Pinned = "match"
		default:
			out.Pinned = "mismatch"
		}
	}
	out.OK = out.BadID == 0 && out.Pinned != "mismatch" && out.Pinned != "missing"
	writeJSON(w, http.StatusOK, out)
}

// logAuditHead logs the head of the audit chain, so that log shipping keeps a copy outside
// the database to compare with later (ADR-0028).
func (s *Server) logAuditHead(ctx context.Context) {
	v, err := s.cfg.Store.VerifyAudit(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("audit chain check failed", "err", err)
		}
		return
	}
	if v.BadID != 0 {
		s.auditOK.Store(0)
		s.log.Error("audit chain broken", "entry", v.BadID, "reason", v.Reason)
		return
	}
	s.auditOK.Store(1)
	s.log.Info("audit chain head", "entry", v.HeadID, "hash", hex.EncodeToString(v.Head), "entries", v.Entries)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	f := store.AuditFilter{AllTenants: true}
	if t := chi.URLParam(r, "t"); t != "" {
		if _, ok := s.tenantParam(w, r); !ok {
			return
		}
		f = store.AuditFilter{TenantID: t}
	} else if t := r.URL.Query().Get("tenant"); t != "" {
		f = store.AuditFilter{TenantID: t}
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 {
			writeErr(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		f.Limit = n
	}
	es, err := s.cfg.Store.ListAudit(r.Context(), f)
	if err != nil {
		s.internalErr(w, r, "list audit", err)
		return
	}
	out := make([]api.AuditEntry, 0, len(es))
	for _, e := range es {
		out = append(out, api.AuditEntry{ID: e.ID, At: e.At.UTC(), Actor: e.Actor, TenantID: e.TenantID, Method: e.Method, Path: e.Path, Status: e.Status})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSaaSCatalog serves the built-in SaaS catalog (ADR-0017) for policy editors.
func (s *Server) handleSaaSCatalog(w http.ResponseWriter, _ *http.Request) {
	apps := saas.Apps()
	out := make([]api.SaaSApp, 0, len(apps))
	for _, a := range apps {
		out = append(out, api.SaaSApp{ID: a.ID, Name: a.Name, Category: a.Category, Domains: a.Domains})
	}
	writeJSON(w, http.StatusOK, out)
}
