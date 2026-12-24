package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"tenant_saml", "", "tenant_id"},
		struct{ name, identity, order string }{"saml_requests", "", "id"},
	)
}

// TenantSAML is the stored SAML 2.0 identity provider configuration and SP key pair for a
// tenant (ADR-0047).
type TenantSAML struct {
	TenantID       string
	IDPMetadata    string
	IDPMetadataURL string
	GroupAttribute string
	GroupRoles     map[string]string
	SPKey          []byte
	SPCert         []byte
	UpdatedAt      time.Time
	// Revision is a new random value for every save by an admin; a metadata refresh keeps it.
	// The store sets it; a caller's value is ignored.
	Revision string
}

// PutTenantSAML creates or updates the tenant's SAML configuration. ErrNotFound if the
// tenant does not exist.
func (s *Store) PutTenantSAML(ctx context.Context, cfg TenantSAML) error {
	_, err := s.UpdateTenantSAML(ctx, cfg.TenantID, func(*TenantSAML) (TenantSAML, error) { return cfg, nil })
	return err
}

// UpdateTenantSAML is UpdateTenantOIDC for the SAML configuration.
func (s *Store) UpdateTenantSAML(ctx context.Context, tenantID string, update func(cur *TenantSAML) (TenantSAML, error)) (TenantSAML, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TenantSAML{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var cur *TenantSAML
	switch stored, err := s.getTenantSAML(ctx, tx, tenantID); {
	case err == nil:
		cur = &stored
	case !errors.Is(err, ErrNotFound):
		return TenantSAML{}, err
	}
	next, err := update(cur)
	if err != nil {
		return TenantSAML{}, err
	}
	next.TenantID, next.Revision = tenantID, newRevision()
	if err := s.putTenantSAML(ctx, tx, next); err != nil {
		return TenantSAML{}, err
	}
	return next, mapErr(tx.Commit())
}

func (s *Store) putTenantSAML(ctx context.Context, tx *txh, cfg TenantSAML) error {
	roles := cfg.GroupRoles
	if roles == nil {
		roles = make(map[string]string)
	}
	raw, err := json.Marshal(roles)
	if err != nil {
		return fmt.Errorf("store: marshal saml group roles: %w", err)
	}
	spKey, err := sealBytes(s.sealer, aadSAMLKey(cfg.TenantID), cfg.SPKey)
	if err != nil {
		return err
	}
	at := cfg.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO tenant_saml(tenant_id, idp_metadata, idp_metadata_url, group_attribute, group_roles, sp_key, sp_cert, updated_at, revision)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM tenants WHERE id = ?)
		ON CONFLICT(tenant_id) DO UPDATE SET
			idp_metadata = excluded.idp_metadata,
			idp_metadata_url = excluded.idp_metadata_url,
			group_attribute = excluded.group_attribute,
			group_roles = excluded.group_roles,
			sp_key = excluded.sp_key,
			sp_cert = excluded.sp_cert,
			updated_at = excluded.updated_at,
			revision = excluded.revision`,
		cfg.TenantID, cfg.IDPMetadata, cfg.IDPMetadataURL, cfg.GroupAttribute, string(raw),
		spKey, cfg.SPCert, at.Unix(), cfg.Revision, cfg.TenantID)
	return affected(res, err)
}

// GetTenantSAML retrieves the SAML configuration of a tenant. ErrNotFound if not configured.
func (s *Store) GetTenantSAML(ctx context.Context, tenantID string) (TenantSAML, error) {
	return s.getTenantSAML(ctx, s.db, tenantID)
}

func (s *Store) getTenantSAML(ctx context.Context, db rowQuerier, tenantID string) (TenantSAML, error) {
	cfg := TenantSAML{TenantID: tenantID}
	var rawRoles string
	var at int64
	err := db.QueryRowContext(ctx, `SELECT idp_metadata, idp_metadata_url, group_attribute, group_roles, sp_key, sp_cert, updated_at, revision FROM tenant_saml WHERE tenant_id = ?`, tenantID).
		Scan(&cfg.IDPMetadata, &cfg.IDPMetadataURL, &cfg.GroupAttribute, &rawRoles, &cfg.SPKey, &cfg.SPCert, &at, &cfg.Revision)
	if err != nil {
		return TenantSAML{}, mapErr(err)
	}
	cfg.SPKey, err = openBytes(s.sealer, aadSAMLKey(tenantID), cfg.SPKey)
	if err != nil {
		return TenantSAML{}, err
	}
	if err := json.Unmarshal([]byte(rawRoles), &cfg.GroupRoles); err != nil {
		return TenantSAML{}, fmt.Errorf("store: unmarshal saml group roles: %w", err)
	}
	if cfg.GroupRoles == nil {
		cfg.GroupRoles = make(map[string]string)
	}
	cfg.UpdatedAt = time.Unix(at, 0).UTC()
	return cfg, nil
}

// SAMLMetadataTenants lists the tenants whose identity provider metadata comes from a URL.
func (s *Store) SAMLMetadataTenants(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id FROM tenant_saml WHERE idp_metadata_url <> '' ORDER BY tenant_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// RefreshSAMLMetadata replaces old, the metadata that was stored when the refresh began, with
// metadata fetched from metadataURL. ErrNotFound if an admin saved the configuration meanwhile.
func (s *Store) RefreshSAMLMetadata(ctx context.Context, tenantID, metadataURL, old, metadata string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tenant_saml SET idp_metadata = ?, updated_at = ?
		WHERE tenant_id = ? AND idp_metadata_url = ? AND idp_metadata = ?`,
		metadata, now.Unix(), tenantID, metadataURL, old)
	return affected(res, err)
}

// DeleteTenantSAML removes the SAML configuration of a tenant. ErrNotFound if it does not exist.
func (s *Store) DeleteTenantSAML(ctx context.Context, tenantID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM tenant_saml WHERE tenant_id = ?`, tenantID)
	return affected(res, err)
}

// DeleteTenantSAMLRevision is DeleteTenantOIDCRevision for the SAML configuration.
func (s *Store) DeleteTenantSAMLRevision(ctx context.Context, tenantID, revision string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM tenant_saml WHERE tenant_id = ? AND revision = ?`, tenantID, revision)
	return affected(res, err)
}

// SAMLRequest is an outstanding SP-initiated SAML AuthnRequest awaiting a response at the
// ACS endpoint (ADR-0047).
type SAMLRequest struct {
	ID        string
	TenantID  string
	Purpose   string // "signin" or "enroll"
	Relay     string // JSON of enroll return_to/state; "" for signin
	ExpiresAt time.Time
}

// PutSAMLRequest stores req after deleting expired requests. With a positive limit, a tenant
// keeps at most limit pending requests: beyond it its oldest ones are dropped (see
// PutOIDCPending).
func (s *Store) PutSAMLRequest(ctx context.Context, req SAMLRequest, now time.Time, limit int) error {
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM saml_requests WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	if limit > 0 {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM saml_requests WHERE tenant_id = ?`, req.TenantID).Scan(&n); err != nil {
			return err
		}
		if n >= limit {
			if _, err := tx.ExecContext(ctx, `DELETE FROM saml_requests WHERE id IN
				(SELECT id FROM saml_requests WHERE tenant_id = ? ORDER BY expires_at, id LIMIT ?)`, req.TenantID, n-limit+1); err != nil {
				return err
			}
		}
	}
	if req.Purpose == "" {
		req.Purpose = "signin"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saml_requests(id, tenant_id, purpose, relay, expires_at) VALUES (?, ?, ?, ?, ?)`,
		req.ID, req.TenantID, req.Purpose, req.Relay, req.ExpiresAt.Unix()); err != nil {
		return mapErr(err)
	}
	return tx.Commit()
}

// TakeSAMLRequest atomically deletes and returns the pending request with this ID, ensuring
// single use across replicas. ErrNotFound if the ID is absent or expired at now.
func (s *Store) TakeSAMLRequest(ctx context.Context, id string, now time.Time) (SAMLRequest, error) {
	if now.IsZero() {
		now = time.Now()
	}
	req := SAMLRequest{ID: id}
	var exp int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM saml_requests WHERE id = ? RETURNING tenant_id, purpose, relay, expires_at`, id).
		Scan(&req.TenantID, &req.Purpose, &req.Relay, &exp)
	if err != nil {
		return SAMLRequest{}, mapErr(err)
	}
	req.ExpiresAt = time.Unix(exp, 0).UTC()
	if exp <= now.Unix() {
		return SAMLRequest{}, ErrNotFound
	}
	return req, nil
}

// DeleteExpiredSAMLRequests deletes pending SAML requests with expires_at <= now and
// returns how many rows were removed.
func (s *Store) DeleteExpiredSAMLRequests(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now()
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM saml_requests WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}
