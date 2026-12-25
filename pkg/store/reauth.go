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

// Purposes of a sign-in in the browser for a device.
const (
	ReauthStepUp     = ""        // ADR-0048
	ReauthStepUpCode = "step-up" // the same, completed by the device with a one-time code
	ReauthReturn     = "return"  // the device returns after a long time (ADR-0074)
)

// ReauthRequest is an in-flight re-authentication request for a device (ADR-0048, ADR-0074).
// It is created by POST /v1/device/reauth or /v1/device/return/sign-in and consumed once when
// the identity provider callback finishes.
type ReauthRequest struct {
	ID        string
	Purpose   string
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO reauth_requests(id, device_id, return_to, expires_at, purpose) VALUES (?, ?, ?, ?, ?)`,
		req.ID, req.DeviceID, req.ReturnTo, req.ExpiresAt.Unix(), req.Purpose); err != nil {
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
	err := s.db.QueryRowContext(ctx, `SELECT device_id, return_to, expires_at, purpose FROM reauth_requests WHERE id = ?`, id).
		Scan(&req.DeviceID, &req.ReturnTo, &exp, &req.Purpose)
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
	err := s.db.QueryRowContext(ctx, `DELETE FROM reauth_requests WHERE id = ? RETURNING device_id, return_to, expires_at, purpose`, id).
		Scan(&req.DeviceID, &req.ReturnTo, &exp, &req.Purpose)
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

// PutReauthCode stores the hash of a one-time code issued after a sign-in at authAt for a device.
// It replaces the device's earlier codes for the same purpose.
func (s *Store) PutReauthCode(ctx context.Context, hash, deviceID, purpose string, authAt, expires time.Time) error {
	return mapErr(s.tx(ctx, func(tx *txh) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM reauth_codes WHERE device_id = ? AND purpose = ?`, deviceID, purpose); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO reauth_codes(code_hash, device_id, purpose, auth_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
			hash, deviceID, purpose, authAt.Unix(), expires.Unix())
		return err
	}))
}

// CompletesReauth reports whether the device has completed a step-up sign-in with a code before.
func (s *Store) CompletesReauth(ctx context.Context, deviceID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT reauth_code FROM devices WHERE id = ?`, deviceID).Scan(&n)
	return n != 0, mapErr(err)
}

// CompleteReauth uses up a step-up code of the device and records its sign-in time, which it
// returns. ErrNotFound if the code is unknown, expired or not for this device.
func (s *Store) CompleteReauth(ctx context.Context, hash, deviceID string, now time.Time) (time.Time, error) {
	var at time.Time
	err := s.tx(ctx, func(tx *txh) error {
		var err error
		if at, err = takeReauthCode(ctx, tx, hash, deviceID, ReauthStepUpCode, now); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE devices SET auth_at = ?, reauth_code = 1 WHERE id = ?`, at.Unix(), deviceID)
		return affected(res, err)
	})
	if err != nil {
		return time.Time{}, mapErr(err)
	}
	return at, nil
}

// takeReauthCode uses up a code of the device and returns the sign-in time. ErrNotFound if there
// is none, it is for another purpose or it expired.
func takeReauthCode(ctx context.Context, tx *txh, hash, deviceID, purpose string, now time.Time) (time.Time, error) {
	var at int64
	err := tx.QueryRowContext(ctx, `DELETE FROM reauth_codes WHERE code_hash = ? AND device_id = ? AND purpose = ? AND expires_at > ? RETURNING auth_at`,
		hash, deviceID, purpose, now.Unix()).Scan(&at)
	if err != nil {
		return time.Time{}, mapErr(err)
	}
	return time.Unix(at, 0).UTC(), nil
}
