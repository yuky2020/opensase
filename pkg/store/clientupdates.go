package store

import "context"

// TenantClientUpdates is a tenant's client update configuration (ADR-0043).
// RecommendedVersion "" means the Control Plane's own version; AutoUpdate is "off" or
// "HH:MM-HH:MM".
type TenantClientUpdates struct {
	RecommendedVersion string
	AutoUpdate         string
}

// GetTenantClientUpdates returns the tenant's client update settings. ErrNotFound if no
// tenant exists.
func (s *Store) GetTenantClientUpdates(ctx context.Context, tenantID string) (TenantClientUpdates, error) {
	var u TenantClientUpdates
	err := s.db.QueryRowContext(ctx, `SELECT client_recommended_version, client_auto_update FROM tenants WHERE id = ?`, tenantID).
		Scan(&u.RecommendedVersion, &u.AutoUpdate)
	if err != nil {
		return TenantClientUpdates{}, mapErr(err)
	}
	return u, nil
}

// PutTenantClientUpdates updates the tenant's client update settings. ErrNotFound if no
// tenant exists.
func (s *Store) PutTenantClientUpdates(ctx context.Context, tenantID string, u TenantClientUpdates) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tenants SET client_recommended_version = ?, client_auto_update = ? WHERE id = ?`,
		u.RecommendedVersion, u.AutoUpdate, tenantID)
	return affected(res, err)
}
