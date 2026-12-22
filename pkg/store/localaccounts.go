package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"local_accounts", "", "user_id"},
	)
}

// LocalAccount is a row of local_accounts: password and TOTP credentials for a tenant user
// without an identity provider (ADR-0061).
type LocalAccount struct {
	UserID, TenantID, PortalRole    string
	Devices                         bool
	AllowedCIDRs, AllowedCountries  []string
	PasswordHash                    string
	TOTPSecret, TOTPPending         []byte
	TOTPLastStep                    int64
	SetupHash                       []byte
	SetupExpires                    time.Time
	Failed                          int
	LockedUntil                     time.Time
	Disabled                        bool
	CreatedAt, UpdatedAt, LastLogin time.Time
}

const localAccountCols = `user_id, tenant_id, portal_role, devices, allowed_cidrs, allowed_countries, password_hash, totp_secret, totp_pending, totp_last_step, setup_hash, setup_expires, failed, locked_until, disabled, created_at, updated_at, last_login` //nolint:gosec // G101: column list, not a credential

func marshalStringSlice(in []string) (string, error) {
	if in == nil {
		in = []string{}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalStringSlice(raw string) ([]string, error) {
	if raw == "" {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func nullableBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func scanLocalAccount(sc interface{ Scan(...any) error }) (LocalAccount, error) {
	var a LocalAccount
	var devices, disabled int64
	var rawCIDRs, rawCountries string
	var setupExp, lockedUntil, createdAt, updatedAt, lastLogin int64
	if err := sc.Scan(
		&a.UserID, &a.TenantID, &a.PortalRole, &devices, &rawCIDRs, &rawCountries,
		&a.PasswordHash, &a.TOTPSecret, &a.TOTPPending, &a.TOTPLastStep,
		&a.SetupHash, &setupExp, &a.Failed, &lockedUntil, &disabled,
		&createdAt, &updatedAt, &lastLogin,
	); err != nil {
		return LocalAccount{}, err
	}
	var err error
	if a.AllowedCIDRs, err = unmarshalStringSlice(rawCIDRs); err != nil {
		return LocalAccount{}, fmt.Errorf("store: decode allowed_cidrs: %w", err)
	}
	if a.AllowedCountries, err = unmarshalStringSlice(rawCountries); err != nil {
		return LocalAccount{}, fmt.Errorf("store: decode allowed_countries: %w", err)
	}
	a.Devices = devices != 0
	a.Disabled = disabled != 0
	a.SetupExpires = timeFromUnix(setupExp)
	a.LockedUntil = timeFromUnix(lockedUntil)
	a.CreatedAt = timeFromUnix(createdAt)
	a.UpdatedAt = timeFromUnix(updatedAt)
	a.LastLogin = timeFromUnix(lastLogin)
	return a, nil
}

// CreateLocalAccount inserts a local account. ErrNotFound if the user does not exist,
// ErrConflict if the user already has a local account or the setup hash collides.
func (s *Store) CreateLocalAccount(ctx context.Context, a LocalAccount) error {
	cidrs, err := marshalStringSlice(a.AllowedCIDRs)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_cidrs: %w", err)
	}
	countries, err := marshalStringSlice(a.AllowedCountries)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_countries: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO local_accounts(
		user_id, tenant_id, portal_role, devices, allowed_cidrs, allowed_countries,
		password_hash, totp_secret, totp_pending, totp_last_step,
		setup_hash, setup_expires, failed, locked_until, disabled,
		created_at, updated_at, last_login
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.UserID, a.TenantID, a.PortalRole, boolInt(a.Devices), cidrs, countries,
		a.PasswordHash, nullableBytes(a.TOTPSecret), nullableBytes(a.TOTPPending), a.TOTPLastStep,
		nullableBytes(a.SetupHash), unixOrZero(a.SetupExpires), a.Failed, unixOrZero(a.LockedUntil), boolInt(a.Disabled),
		unixOrZero(a.CreatedAt), unixOrZero(a.UpdatedAt), unixOrZero(a.LastLogin))
	return mapErr(err)
}

// GetLocalAccount returns a local account of tenantID by user ID.
func (s *Store) GetLocalAccount(ctx context.Context, tenantID, userID string) (LocalAccount, error) {
	a, err := scanLocalAccount(s.db.QueryRowContext(ctx,
		`SELECT `+localAccountCols+` FROM local_accounts WHERE tenant_id = ? AND user_id = ?`, tenantID, userID))
	return a, mapErr(err)
}

// LocalAccountByUser returns a local account by user ID.
func (s *Store) LocalAccountByUser(ctx context.Context, userID string) (LocalAccount, error) {
	a, err := scanLocalAccount(s.db.QueryRowContext(ctx,
		`SELECT `+localAccountCols+` FROM local_accounts WHERE user_id = ?`, userID))
	return a, mapErr(err)
}

// LocalAccountBySetupHash returns the local account matching hash when unexpired at now.
// ErrNotFound if absent or expired.
func (s *Store) LocalAccountBySetupHash(ctx context.Context, hash []byte, now time.Time) (LocalAccount, error) {
	if len(hash) == 0 {
		return LocalAccount{}, ErrNotFound
	}
	a, err := scanLocalAccount(s.db.QueryRowContext(ctx,
		`SELECT `+localAccountCols+` FROM local_accounts WHERE setup_hash = ? AND setup_expires > ?`, hash, now.Unix()))
	return a, mapErr(err)
}

// ListLocalAccounts returns all local accounts of tenantID ordered by creation, then user ID.
func (s *Store) ListLocalAccounts(ctx context.Context, tenantID string) ([]LocalAccount, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+localAccountCols+` FROM local_accounts WHERE tenant_id = ? ORDER BY created_at, user_id`, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := []LocalAccount{}
	for rows.Next() {
		a, err := scanLocalAccount(rows)
		if err != nil {
			return nil, mapErr(err)
		}
		out = append(out, a)
	}
	return out, mapErr(rows.Err())
}

// UpdateLocalAccountSettings updates the administrative settings of a local account.
// ErrNotFound if no matching row exists in tenantID.
func (s *Store) UpdateLocalAccountSettings(ctx context.Context, a LocalAccount) error {
	cidrs, err := marshalStringSlice(a.AllowedCIDRs)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_cidrs: %w", err)
	}
	countries, err := marshalStringSlice(a.AllowedCountries)
	if err != nil {
		return fmt.Errorf("store: marshal allowed_countries: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE local_accounts
		SET portal_role = ?, devices = ?, allowed_cidrs = ?, allowed_countries = ?, disabled = ?, updated_at = ?
		WHERE tenant_id = ? AND user_id = ?`,
		a.PortalRole, boolInt(a.Devices), cidrs, countries, boolInt(a.Disabled), unixOrZero(a.UpdatedAt),
		a.TenantID, a.UserID)
	return affected(res, err)
}

// SetLocalSetup stores a new setup token hash and expiry and clears stored credentials and
// lockout state. ErrNotFound if the user has no local account.
func (s *Store) SetLocalSetup(ctx context.Context, userID string, hash []byte, expires, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE local_accounts
		SET setup_hash = ?, setup_expires = ?,
		    password_hash = '', totp_secret = NULL, totp_pending = NULL, totp_last_step = 0,
		    failed = 0, locked_until = 0, updated_at = ?
		WHERE user_id = ?`,
		nullableBytes(hash), unixOrZero(expires), unixOrZero(now), userID)
	return affected(res, err)
}

// SetLocalPending stores a sealed pending TOTP seed offered during setup.
func (s *Store) SetLocalPending(ctx context.Context, userID string, sealed []byte) error {
	res, err := s.db.ExecContext(ctx, `UPDATE local_accounts SET totp_pending = ? WHERE user_id = ?`,
		nullableBytes(sealed), userID)
	return affected(res, err)
}

// CompleteLocalSetup stores the confirmed password hash, sealed TOTP secret and time step,
// clearing the setup token, pending seed and lockout state. It applies only while setupHash is
// still the account's setup link: ErrNotFound if the link was reset or used meanwhile.
func (s *Store) CompleteLocalSetup(ctx context.Context, userID string, setupHash []byte, passwordHash string, sealed []byte, step int64, now time.Time) error {
	if len(setupHash) == 0 {
		return ErrNotFound
	}
	res, err := s.db.ExecContext(ctx, `UPDATE local_accounts
		SET password_hash = ?, totp_secret = ?, totp_last_step = ?,
		    setup_hash = NULL, setup_expires = 0, totp_pending = NULL,
		    failed = 0, locked_until = 0, updated_at = ?
		WHERE user_id = ? AND setup_hash = ?`,
		passwordHash, nullableBytes(sealed), step, unixOrZero(now), userID, setupHash)
	return affected(res, err)
}

// ReserveLocalAttempt counts a sign-in attempt as failed before it is verified, in one
// statement, so concurrent attempts cannot pass the lockout. The attempt that reaches
// maxFailures locks the account for lock and resets the count; it may still be verified.
// ErrNotFound if the account is locked at now or absent: the attempt must be refused.
// RecordLocalSuccess clears the count.
func (s *Store) ReserveLocalAttempt(ctx context.Context, userID string, now time.Time, maxFailures int, lock time.Duration) error {
	lockUntil := now.Add(lock).Unix()
	res, err := s.db.ExecContext(ctx, `UPDATE local_accounts
		SET locked_until = CASE WHEN failed + 1 >= ? THEN ? ELSE locked_until END,
		    failed = CASE WHEN failed + 1 >= ? THEN 0 ELSE failed + 1 END
		WHERE user_id = ? AND locked_until <= ?`,
		int64(maxFailures), lockUntil, int64(maxFailures), userID, now.Unix())
	return affected(res, err)
}

// RecordLocalSuccess resets failure and lockout state and records the accepted TOTP step and
// login time, only if step is newer than the last accepted one: ErrNotFound otherwise, so a
// code raced by two requests is accepted once.
func (s *Store) RecordLocalSuccess(ctx context.Context, userID string, step int64, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE local_accounts
		SET failed = 0, locked_until = 0, totp_last_step = ?, last_login = ?
		WHERE user_id = ? AND totp_last_step < ?`,
		step, unixOrZero(now), userID, step)
	return affected(res, err)
}

// DeleteLocalAccount removes a local account of tenantID. ErrNotFound if no row matches.
func (s *Store) DeleteLocalAccount(ctx context.Context, tenantID, userID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM local_accounts WHERE tenant_id = ? AND user_id = ?`, tenantID, userID)
	return affected(res, err)
}

// RevokeLocalSessions revokes every admin token minted for userID.
func (s *Store) RevokeLocalSessions(ctx context.Context, userID string) error {
	if userID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE admin_tokens SET revoked = 1 WHERE local_user_id = ?`, userID)
	return mapErr(err)
}

// TenantHasLocalDeviceUsers reports whether tenantID has at least one enabled local account
// allowed to enrol devices.
func (s *Store) TenantHasLocalDeviceUsers(ctx context.Context, tenantID string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM local_accounts WHERE tenant_id = ? AND devices = 1 AND disabled = 0 LIMIT 1`, tenantID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, mapErr(err)
	}
	return true, nil
}
