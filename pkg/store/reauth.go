package store

import (
	"context"
	"time"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"reauth_requests", "", "id"},
	)
}

// ReauthRequest is an in-flight step-up re-authentication request for a device (ADR-0048).
// It is created by POST /v1/device/reauth and consumed once when the identity provider
// callback finishes.
type ReauthRequest struct {
	ID        string
	DeviceID  string
	ReturnTo  string
	ExpiresAt time.Time
}

// PutReauthRequest stores req after deleting expired requests. It returns ErrCapacity when
// limit is positive and at least limit unexpired requests are already pending, or
// ErrNotFound when the referenced device does not exist.
func (s *Store) PutReauthRequest(ctx context.Context, req ReauthRequest, now time.Time, limit int) error {
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM reauth_requests WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	if limit > 0 {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM reauth_requests`).Scan(&n); err != nil {
			return err
		}
		if n >= limit {
			return ErrCapacity
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO reauth_requests(id, device_id, return_to, expires_at) VALUES (?, ?, ?, ?)`,
		req.ID, req.DeviceID, req.ReturnTo, req.ExpiresAt.Unix()); err != nil {
		return mapErr(err)
	}
	return tx.Commit()
}

// GetReauthRequest returns the pending request with this ID without consuming it.
// ErrNotFound if the ID is absent or expired at now.
func (s *Store) GetReauthRequest(ctx context.Context, id string, now time.Time) (ReauthRequest, error) {
	if now.IsZero() {
		now = time.Now()
	}
	req := ReauthRequest{ID: id}
	var exp int64
	err := s.db.QueryRowContext(ctx, `SELECT device_id, return_to, expires_at FROM reauth_requests WHERE id = ?`, id).
		Scan(&req.DeviceID, &req.ReturnTo, &exp)
	if err != nil {
		return ReauthRequest{}, mapErr(err)
	}
	req.ExpiresAt = time.Unix(exp, 0).UTC()
	if exp <= now.Unix() {
		return ReauthRequest{}, ErrNotFound
	}
	return req, nil
}

// TakeReauthRequest atomically deletes and returns the pending request with this ID,
// ensuring single use across replicas. ErrNotFound if the ID is absent or expired at now.
func (s *Store) TakeReauthRequest(ctx context.Context, id string, now time.Time) (ReauthRequest, error) {
	if now.IsZero() {
		now = time.Now()
	}
	req := ReauthRequest{ID: id}
	var exp int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM reauth_requests WHERE id = ? RETURNING device_id, return_to, expires_at`, id).
		Scan(&req.DeviceID, &req.ReturnTo, &exp)
	if err != nil {
		return ReauthRequest{}, mapErr(err)
	}
	req.ExpiresAt = time.Unix(exp, 0).UTC()
	if exp <= now.Unix() {
		return ReauthRequest{}, ErrNotFound
	}
	return req, nil
}

// DeleteExpiredReauthRequests deletes pending reauth requests with expires_at <= now and
// returns how many rows were removed.
func (s *Store) DeleteExpiredReauthRequests(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now()
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM reauth_requests WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}
