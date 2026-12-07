package store

import (
	"context"
	"time"
)

// TenantRetention is a tenant's retention override in days; 0 means the Control Plane default.
type TenantRetention struct {
	FlowDays       int
	ExperienceDays int
}

// GetTenantRetention returns the tenant's retention overrides. ErrNotFound if no tenant exists.
func (s *Store) GetTenantRetention(ctx context.Context, tenantID string) (TenantRetention, error) {
	var r TenantRetention
	err := s.db.QueryRowContext(ctx, `SELECT flow_retention_days, experience_retention_days FROM tenants WHERE id = ?`, tenantID).
		Scan(&r.FlowDays, &r.ExperienceDays)
	if err != nil {
		return TenantRetention{}, mapErr(err)
	}
	return r, nil
}

// PutTenantRetention updates the tenant's retention overrides. ErrNotFound if no tenant exists.
func (s *Store) PutTenantRetention(ctx context.Context, tenantID string, r TenantRetention) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tenants SET flow_retention_days = ?, experience_retention_days = ? WHERE id = ?`,
		r.FlowDays, r.ExperienceDays, tenantID)
	return affected(res, err)
}

// DeleteExpiredFlows deletes flow records older than each tenant's retention: the tenant's
// FlowDays when > 0, else def. Returns the number of deleted rows.
func (s *Store) DeleteExpiredFlows(ctx context.Context, now time.Time, def time.Duration) (int64, error) {
	return s.deleteExpiredByTenant(ctx,
		`SELECT id, flow_retention_days FROM tenants`,
		`DELETE FROM flows WHERE tenant_id = ? AND start < ?`,
		func(ctx context.Context, tx *txh, tenantID string, cutoff int64) error {
			_, err := tx.ExecContext(ctx,
				`UPDATE export_cursors SET dropped = dropped + (SELECT COUNT(*) FROM flows WHERE tenant_id = ? AND start < ? AND id > export_cursors.last_id) WHERE stream = 'flows' AND dest_id IN (SELECT id FROM export_destinations WHERE tenant_id = ?)`,
				tenantID, cutoff, tenantID)
			return err
		},
		now, def)
}

// DeleteExpiredExperience does the same for experience samples with ExperienceDays.
func (s *Store) DeleteExpiredExperience(ctx context.Context, now time.Time, def time.Duration) (int64, error) {
	return s.deleteExpiredByTenant(ctx,
		`SELECT id, experience_retention_days FROM tenants`,
		`DELETE FROM experience_samples WHERE tenant_id = ? AND at < ?`,
		nil,
		now, def)
}

type tenantRetentionRow struct {
	id   string
	days int
}

func (s *Store) deleteExpiredByTenant(ctx context.Context, selectQ, deleteQ string, preDelete func(context.Context, *txh, string, int64) error, now time.Time, def time.Duration) (int64, error) {
	rows, err := s.db.QueryContext(ctx, selectQ)
	if err != nil {
		return 0, mapErr(err)
	}
	var tenants []tenantRetentionRow
	for rows.Next() {
		var r tenantRetentionRow
		if err := rows.Scan(&r.id, &r.days); err != nil {
			_ = rows.Close()
			return 0, mapErr(err)
		}
		tenants = append(tenants, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, mapErr(err)
	}
	if closeErr != nil {
		return 0, mapErr(closeErr)
	}

	var total int64
	for _, t := range tenants {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		keep := def
		if t.days > 0 {
			keep = time.Duration(t.days) * 24 * time.Hour
		}
		cutoff := now.Add(-keep).Unix()
		var n int64
		if preDelete != nil {
			if err := s.tx(ctx, func(tx *txh) error {
				if err := preDelete(ctx, tx, t.id, cutoff); err != nil {
					return err
				}
				res, err := tx.ExecContext(ctx, deleteQ, t.id, cutoff)
				if err != nil {
					return err
				}
				n, err = res.RowsAffected()
				return err
			}); err != nil {
				return total, mapErr(err)
			}
		} else {
			res, err := s.db.ExecContext(ctx, deleteQ, t.id, cutoff)
			if err != nil {
				return total, mapErr(err)
			}
			n, err = res.RowsAffected()
			if err != nil {
				return total, err
			}
		}
		total += n
	}
	return total, nil
}
