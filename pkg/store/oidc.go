package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// TenantOIDC is the stored OpenID Connect configuration for a tenant (issue #17, slice B).
type TenantOIDC struct {
	TenantID     string
	Issuer       string
	ClientID     string
	ClientSecret string
	GroupRoles   map[string]string
	UpdatedAt    time.Time
	// Revision is a new random value for every save. The store sets it; a caller's value is
	// ignored.
	Revision string
}

// rowQuerier is a database or a transaction.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func newRevision() string { return rand.Text() }

// PutTenantOIDC creates or updates the tenant's OIDC configuration. ErrNotFound if the tenant does not exist.
func (s *Store) PutTenantOIDC(ctx context.Context, o TenantOIDC) error {
	_, err := s.UpdateTenantOIDC(ctx, o.TenantID, func(*TenantOIDC) (TenantOIDC, error) { return o, nil })
	return err
}

// UpdateTenantOIDC reads the tenant's OIDC configuration, passes it to update (nil if there is
// none) and stores the result, in one transaction. An error from update aborts the write and is
// returned unchanged. ErrNotFound if the tenant does not exist.
func (s *Store) UpdateTenantOIDC(ctx context.Context, tenantID string, update func(cur *TenantOIDC) (TenantOIDC, error)) (TenantOIDC, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TenantOIDC{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var cur *TenantOIDC
	switch stored, err := s.getTenantOIDC(ctx, tx, tenantID); {
	case err == nil:
		cur = &stored
	case !errors.Is(err, ErrNotFound):
		return TenantOIDC{}, err
	}
	next, err := update(cur)
	if err != nil {
		return TenantOIDC{}, err
	}
	next.TenantID, next.Revision = tenantID, newRevision()
	if err := s.putTenantOIDC(ctx, tx, next); err != nil {
		return TenantOIDC{}, err
	}
	return next, mapErr(tx.Commit())
}

func (s *Store) putTenantOIDC(ctx context.Context, tx *txh, o TenantOIDC) error {
	roles := o.GroupRoles
	if roles == nil {
		roles = make(map[string]string)
	}
	raw, err := json.Marshal(roles)
	if err != nil {
		return fmt.Errorf("store: marshal group roles: %w", err)
	}
	secret, err := sealText(s.sealer, aadOIDCSecret(o.TenantID), o.ClientSecret)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO tenant_oidc(tenant_id, issuer, client_id, client_secret, group_roles, updated_at, revision)
		SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?)
		ON CONFLICT(tenant_id) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id,
		client_secret = excluded.client_secret, group_roles = excluded.group_roles, updated_at = excluded.updated_at,
		revision = excluded.revision`,
		o.TenantID, o.Issuer, o.ClientID, secret, string(raw), o.UpdatedAt.Unix(), o.Revision, o.TenantID)
	return affected(res, err)
}

// GetTenantOIDC retrieves the OIDC configuration of a tenant. ErrNotFound if not configured.
func (s *Store) GetTenantOIDC(ctx context.Context, tenantID string) (TenantOIDC, error) {
	return s.getTenantOIDC(ctx, s.db, tenantID)
}

func (s *Store) getTenantOIDC(ctx context.Context, db rowQuerier, tenantID string) (TenantOIDC, error) {
	var o TenantOIDC
	o.TenantID = tenantID
	var rawRoles string
	var at int64
	err := db.QueryRowContext(ctx, `SELECT issuer, client_id, client_secret, group_roles, updated_at, revision FROM tenant_oidc WHERE tenant_id = ?`, tenantID).
		Scan(&o.Issuer, &o.ClientID, &o.ClientSecret, &rawRoles, &at, &o.Revision)
	if err != nil {
		return TenantOIDC{}, mapErr(err)
	}
	o.ClientSecret, err = openText(s.sealer, aadOIDCSecret(tenantID), o.ClientSecret)
	if err != nil {
		return TenantOIDC{}, err
	}
	if err := json.Unmarshal([]byte(rawRoles), &o.GroupRoles); err != nil {
		return TenantOIDC{}, fmt.Errorf("store: unmarshal group roles: %w", err)
	}
	if o.GroupRoles == nil {
		o.GroupRoles = make(map[string]string)
	}
	o.UpdatedAt = time.Unix(at, 0)
	return o, nil
}

// DeleteTenantOIDC removes the OIDC configuration of a tenant. ErrNotFound if it does not exist.
func (s *Store) DeleteTenantOIDC(ctx context.Context, tenantID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM tenant_oidc WHERE tenant_id = ?`, tenantID)
	return affected(res, err)
}

// DeleteTenantOIDCRevision is DeleteTenantOIDC for one revision only. ErrNotFound if the
// configuration does not exist or has another revision.
func (s *Store) DeleteTenantOIDCRevision(ctx context.Context, tenantID, revision string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM tenant_oidc WHERE tenant_id = ? AND revision = ?`, tenantID, revision)
	return affected(res, err)
}

// ErrCapacity is returned when too many step-up requests are pending.
var ErrCapacity = errors.New("store: too many pending requests")

// OIDCPending is a sign-in started at the identity provider and not yet completed.
type OIDCPending struct {
	State     string
	TenantID  string
	Verifier  string
	Nonce     string
	ExpiresAt time.Time
	// Purpose is "admin" (portal sign-in) or "enroll" (device enrolment, issue #68); an
	// enrolment returns to ReturnTo with ClientState.
	Purpose     string
	ReturnTo    string
	ClientState string
}

// PutOIDCPending stores p after deleting expired sign-ins. A tenant keeps at most limit pending
// sign-ins: beyond it the oldest ones of the same tenant are dropped, so a flood of started
// sign-ins neither affects other tenants nor blocks new ones.
func (s *Store) PutOIDCPending(ctx context.Context, p OIDCPending, now time.Time, limit int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_pending WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_pending WHERE tenant_id = ?`, p.TenantID).Scan(&n); err != nil {
		return err
	}
	if n >= limit {
		if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_pending WHERE state IN
			(SELECT state FROM oidc_pending WHERE tenant_id = ? ORDER BY expires_at, state LIMIT ?)`, p.TenantID, n-limit+1); err != nil {
			return err
		}
	}
	if p.Purpose == "" {
		p.Purpose = "admin"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_pending(state, tenant_id, verifier, nonce, expires_at, purpose, return_to, client_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		p.State, p.TenantID, p.Verifier, p.Nonce, p.ExpiresAt.Unix(), p.Purpose, p.ReturnTo, p.ClientState); err != nil {
		return mapErr(err)
	}
	return tx.Commit()
}

// TakeOIDCPending deletes and returns the sign-in with this state, so a state is used at most
// once across replicas. ErrNotFound if it is absent or expired.
func (s *Store) TakeOIDCPending(ctx context.Context, state string, now time.Time) (OIDCPending, error) {
	p := OIDCPending{State: state}
	var exp int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM oidc_pending WHERE state = ? RETURNING tenant_id, verifier, nonce, expires_at, purpose, return_to, client_state`, state).
		Scan(&p.TenantID, &p.Verifier, &p.Nonce, &exp, &p.Purpose, &p.ReturnTo, &p.ClientState)
	if err != nil {
		return OIDCPending{}, mapErr(err)
	}
	p.ExpiresAt = time.Unix(exp, 0)
	if exp <= now.Unix() {
		return OIDCPending{}, ErrNotFound
	}
	return p, nil
}

// SetUserGroups replaces the identity provider groups of a user (issue #68).
func (s *Store) SetUserGroups(ctx context.Context, tenantID, userID string, groups []string) error {
	return s.tx(ctx, func(tx *txh) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE user_id = ?`, userID); err != nil {
			return err
		}
		for _, g := range groups {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_groups(tenant_id, user_id, grp) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, tenantID, userID, g); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

// UserGroups returns the groups of a user, sorted.
func (s *Store) UserGroups(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT grp FROM user_groups WHERE user_id = ? ORDER BY grp`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
