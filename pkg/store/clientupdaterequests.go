package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// ClientUpdateRequest is an open update request for one device (ADR-0065).
type ClientUpdateRequest struct {
	ID          string
	TenantID    string
	DeviceID    string
	Version     string
	RequestedBy string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// PutClientUpdateRequests stores or replaces the open update request for each device in reqs
// in one transaction (ADR-0065). A new request for a device replaces its previous one.
func (s *Store) PutClientUpdateRequests(ctx context.Context, reqs []ClientUpdateRequest) error {
	if len(reqs) == 0 {
		return nil
	}
	sorted := slices.Clone(reqs)
	slices.SortFunc(sorted, func(a, b ClientUpdateRequest) int {
		return cmp.Compare(a.DeviceID, b.DeviceID)
	})
	q := `INSERT INTO client_update_requests(device_id, tenant_id, id, version, requested_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET
			tenant_id = excluded.tenant_id,
			id = excluded.id,
			version = excluded.version,
			requested_by = excluded.requested_by,
			created_at = excluded.created_at,
			expires_at = excluded.expires_at`
	return mapErr(s.tx(ctx, func(tx *txh) error {
		for _, r := range sorted {
			if _, err := tx.ExecContext(ctx, q,
				r.DeviceID, r.TenantID, r.ID, r.Version, r.RequestedBy,
				r.CreatedAt.Unix(), r.ExpiresAt.Unix(),
			); err != nil {
				return err
			}
		}
		return nil
	}))
}

// ClientUpdateRequest returns the open update request of deviceID at now (ADR-0065).
// It returns ErrNotFound if the device has no request or its request has expired.
func (s *Store) ClientUpdateRequest(ctx context.Context, deviceID string, now time.Time) (ClientUpdateRequest, error) {
	var r ClientUpdateRequest
	var createdAt, expiresAt int64
	q := `SELECT id, tenant_id, device_id, version, requested_by, created_at, expires_at
		FROM client_update_requests
		WHERE device_id = ? AND expires_at > ?`
	if err := s.db.QueryRowContext(ctx, q, deviceID, now.Unix()).Scan(
		&r.ID, &r.TenantID, &r.DeviceID, &r.Version, &r.RequestedBy, &createdAt, &expiresAt,
	); err != nil {
		return ClientUpdateRequest{}, mapErr(err)
	}
	r.CreatedAt = time.Unix(createdAt, 0).UTC()
	r.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	return r, nil
}

// ClientUpdateRequests returns all open update requests of tenantID at now, keyed by
// device ID (ADR-0065).
func (s *Store) ClientUpdateRequests(ctx context.Context, tenantID string, now time.Time) (map[string]ClientUpdateRequest, error) {
	q := `SELECT id, tenant_id, device_id, version, requested_by, created_at, expires_at
		FROM client_update_requests
		WHERE tenant_id = ? AND expires_at > ?`
	rows, err := s.db.QueryContext(ctx, q, tenantID, now.Unix())
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]ClientUpdateRequest{}
	for rows.Next() {
		var r ClientUpdateRequest
		var createdAt, expiresAt int64
		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.DeviceID, &r.Version, &r.RequestedBy, &createdAt, &expiresAt,
		); err != nil {
			return nil, mapErr(err)
		}
		r.CreatedAt = time.Unix(createdAt, 0).UTC()
		r.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		out[r.DeviceID] = r
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}

// DeleteClientUpdateRequest removes the update request id of tenantID and returns its
// device ID (ADR-0065). It returns ErrNotFound if no matching request exists.
func (s *Store) DeleteClientUpdateRequest(ctx context.Context, tenantID, id string) (deviceID string, err error) {
	err = s.tx(ctx, func(tx *txh) error {
		if err := tx.QueryRowContext(ctx,
			`SELECT device_id FROM client_update_requests WHERE tenant_id = ? AND id = ?`,
			tenantID, id,
		).Scan(&deviceID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`DELETE FROM client_update_requests WHERE tenant_id = ? AND id = ?`,
			tenantID, id,
		)
		return affected(res, err)
	})
	if err != nil {
		return "", mapErr(err)
	}
	return deviceID, nil
}

// DeleteExpiredClientUpdateRequests deletes update requests whose expiry is at or before
// now and returns how many rows were removed (ADR-0065).
func (s *Store) DeleteExpiredClientUpdateRequests(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM client_update_requests WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}

// SetClientUpdateStatus stores or replaces the latest update status reported by deviceID
// at time at (ADR-0065).
func (s *Store) SetClientUpdateStatus(ctx context.Context, tenantID, deviceID string, st api.ClientUpdateStatus, at time.Time) error {
	st.ReportedAt = time.Time{}
	repJSON, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("store: marshal client update status: %w", err)
	}
	q := `INSERT INTO client_update_status(device_id, tenant_id, report, reported_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET
			tenant_id = excluded.tenant_id,
			report = excluded.report,
			reported_at = excluded.reported_at`
	_, err = s.db.ExecContext(ctx, q, deviceID, tenantID, string(repJSON), at.Unix())
	return mapErr(err)
}

// ClientUpdateStatus returns the latest update status of deviceID (ADR-0065).
// It returns ErrNotFound if none exists.
func (s *Store) ClientUpdateStatus(ctx context.Context, deviceID string) (api.ClientUpdateStatus, error) {
	var st api.ClientUpdateStatus
	var repJSON string
	var reportedAt int64
	q := `SELECT report, reported_at FROM client_update_status WHERE device_id = ?`
	if err := s.db.QueryRowContext(ctx, q, deviceID).Scan(&repJSON, &reportedAt); err != nil {
		return st, mapErr(err)
	}
	if err := json.Unmarshal([]byte(repJSON), &st); err != nil {
		return st, fmt.Errorf("store: unmarshal client update status: %w", err)
	}
	st.ReportedAt = time.Unix(reportedAt, 0).UTC()
	return st, nil
}

// ClientUpdateStatuses returns the latest update status of every device in tenantID that
// has reported one, keyed by device ID (ADR-0065).
func (s *Store) ClientUpdateStatuses(ctx context.Context, tenantID string) (map[string]api.ClientUpdateStatus, error) {
	q := `SELECT device_id, report, reported_at FROM client_update_status WHERE tenant_id = ?`
	rows, err := s.db.QueryContext(ctx, q, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]api.ClientUpdateStatus{}
	for rows.Next() {
		var deviceID, repJSON string
		var reportedAt int64
		if err := rows.Scan(&deviceID, &repJSON, &reportedAt); err != nil {
			return nil, mapErr(err)
		}
		var st api.ClientUpdateStatus
		if err := json.Unmarshal([]byte(repJSON), &st); err != nil {
			return nil, fmt.Errorf("store: unmarshal client update status: %w", err)
		}
		st.ReportedAt = time.Unix(reportedAt, 0).UTC()
		out[deviceID] = st
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err)
	}
	return out, nil
}
