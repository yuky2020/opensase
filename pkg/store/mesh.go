package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// MeshEntry is one device's stored direct-link registration (ADR-0034).
type MeshEntry struct {
	DeviceID    string
	TenantID    string
	WGPublicKey string
	MeshPort    uint16
	Candidates  []api.MeshCandidate
	UpdatedAt   time.Time
	ExpiresAt   time.Time
}

// UpsertMeshCandidates stores or replaces a device's direct-link registration. It rejects
// an empty WGPublicKey or more than api.MaxMeshCandidates candidates, and returns
// ErrNotFound when the device does not exist in TenantID or is revoked.
//
// A mesh WireGuard key belongs to one device: a device that registered a peer's key would make
// a third device rewrite its WireGuard peer for that key (review of #61). ErrConflict when
// another live device of the tenant holds the key; the check and the write are one transaction.
func (s *Store) UpsertMeshCandidates(ctx context.Context, e MeshEntry) error {
	if e.WGPublicKey == "" {
		return errors.New("store: empty mesh WireGuard public key")
	}
	if len(e.Candidates) > api.MaxMeshCandidates {
		return fmt.Errorf("store: too many mesh candidates (%d, max %d)", len(e.Candidates), api.MaxMeshCandidates)
	}
	cands := e.Candidates
	if cands == nil {
		cands = []api.MeshCandidate{}
	}
	candJSON, err := json.Marshal(cands)
	if err != nil {
		return fmt.Errorf("store: marshal mesh candidates: %w", err)
	}
	q := `INSERT INTO mesh_candidates(device_id, tenant_id, wg_pub, mesh_port, candidates, updated_at, expires_at)
		SELECT id, tenant_id, ?, ?, ?, ?, ?
		FROM devices
		WHERE id = ? AND tenant_id = ? AND revoked = 0
		ON CONFLICT(device_id) DO UPDATE SET
			tenant_id = excluded.tenant_id,
			wg_pub = excluded.wg_pub,
			mesh_port = excluded.mesh_port,
			candidates = excluded.candidates,
			updated_at = excluded.updated_at,
			expires_at = excluded.expires_at`
	return s.tx(ctx, func(tx *txh) error {
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mesh_candidates m JOIN devices d ON d.id = m.device_id
			WHERE m.tenant_id = ? AND m.wg_pub = ? AND m.device_id != ? AND m.expires_at > ? AND d.revoked = 0`,
			e.TenantID, e.WGPublicKey, e.DeviceID, e.UpdatedAt.Unix()).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return ErrConflict
		}
		res, err := tx.ExecContext(ctx, q,
			e.WGPublicKey, int64(e.MeshPort), string(candJSON), e.UpdatedAt.Unix(), e.ExpiresAt.Unix(),
			e.DeviceID, e.TenantID)
		return affected(res, err)
	})
}

// ListMeshCandidates returns the unexpired direct-link registrations of non-revoked
// devices in tenantID, ordered by device ID.
func (s *Store) ListMeshCandidates(ctx context.Context, tenantID string, now time.Time) ([]MeshEntry, error) {
	q := `SELECT m.device_id, m.tenant_id, m.wg_pub, m.mesh_port, m.candidates, m.updated_at, m.expires_at
		FROM mesh_candidates m
		JOIN devices d ON d.id = m.device_id
		WHERE m.tenant_id = ? AND m.expires_at > ? AND d.revoked = 0
		ORDER BY m.device_id`
	rows, err := s.db.QueryContext(ctx, q, tenantID, now.Unix())
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := []MeshEntry{}
	for rows.Next() {
		var e MeshEntry
		var candJSON string
		var updatedAt, expiresAt int64
		if err := rows.Scan(&e.DeviceID, &e.TenantID, &e.WGPublicKey, &e.MeshPort, &candJSON, &updatedAt, &expiresAt); err != nil {
			return nil, mapErr(err)
		}
		if err := json.Unmarshal([]byte(candJSON), &e.Candidates); err != nil {
			return nil, fmt.Errorf("store: unmarshal mesh candidates: %w", err)
		}
		if e.Candidates == nil {
			e.Candidates = []api.MeshCandidate{}
		}
		e.UpdatedAt = time.Unix(updatedAt, 0).UTC()
		e.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		out = append(out, e)
	}
	return out, mapErr(rows.Err())
}

// DeleteMeshCandidates removes any stored direct-link registration of deviceID.
func (s *Store) DeleteMeshCandidates(ctx context.Context, deviceID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM mesh_candidates WHERE device_id = ?`, deviceID)
	return mapErr(err)
}

// DeleteExpiredMeshCandidates deletes direct-link registrations with expires_at <= now
// and returns how many rows were removed.
func (s *Store) DeleteExpiredMeshCandidates(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM mesh_candidates WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}
