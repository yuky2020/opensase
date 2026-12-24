package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Protection of a device key (ADR-0067).
const (
	KeySoftware  = "software"
	KeyTEE       = "tee"
	KeyStrongBox = "strongbox"
)

// ErrHardwareKey is returned when a device whose key is in hardware would get a certificate for
// a key that is not verified.
var ErrHardwareKey = errors.New("store: the device needs a verified hardware key")

// DeviceKey is what the Control Plane verified about a device's current key.
type DeviceKey struct {
	Protection   string // KeySoftware unless verified
	VerifiedBoot string // the phone's boot state; empty unless verified
	Hash         string // SHA-256 of the public key, hex
	Result       string // "ok", or why the attestation was refused
	CheckedAt    time.Time
	Moved        bool // the device had a software key before; set by RenewDeviceCert
}

// InHardware reports if the key was verified to be in security hardware.
func (k *DeviceKey) InHardware() bool {
	return k != nil && (k.Protection == KeyTEE || k.Protection == KeyStrongBox)
}

const deviceKeyCols = `protection, verified_boot, key_hash, result, checked_at, moved`

func scanDeviceKey(sc interface{ Scan(...any) error }, id *string) (DeviceKey, error) {
	var k DeviceKey
	var at int64
	err := sc.Scan(id, &k.Protection, &k.VerifiedBoot, &k.Hash, &k.Result, &at, &k.Moved)
	k.CheckedAt = time.Unix(at, 0)
	return k, err
}

// DeviceKeys returns the tenant's checked device keys by device ID. A device that is absent
// has a software key.
func (s *Store) DeviceKeys(ctx context.Context, tenantID string) (map[string]DeviceKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, `+deviceKeyCols+` FROM device_keys WHERE tenant_id = ?`, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]DeviceKey{}
	for rows.Next() {
		var id string
		k, err := scanDeviceKey(rows, &id)
		if err != nil {
			return nil, mapErr(err)
		}
		out[id] = k
	}
	return out, mapErr(rows.Err())
}

// DeviceKey returns the checked key of a device, or ErrNotFound if none was checked.
func (s *Store) DeviceKey(ctx context.Context, deviceID string) (DeviceKey, error) {
	var id string
	k, err := scanDeviceKey(s.db.QueryRowContext(ctx, `SELECT device_id, `+deviceKeyCols+` FROM device_keys WHERE device_id = ?`, deviceID), &id)
	return k, mapErr(err)
}

func putDeviceKeyTx(ctx context.Context, tx *txh, tenantID, deviceID string, k *DeviceKey) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO device_keys(device_id, tenant_id, `+deviceKeyCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET protection = excluded.protection, verified_boot = excluded.verified_boot, key_hash = excluded.key_hash,
		result = excluded.result, checked_at = excluded.checked_at, moved = excluded.moved`,
		deviceID, tenantID, k.Protection, k.VerifiedBoot, k.Hash, k.Result, k.CheckedAt.Unix(), boolInt(k.Moved))
	return err
}

// renewDeviceKeyTx stores what was verified about the new key of a renewal; key is nil if
// nothing was. A device in hardware stays there: ErrHardwareKey if the new key is not verified.
func renewDeviceKeyTx(ctx context.Context, tx *txh, deviceID string, key *DeviceKey) error {
	var tenantID, protection string
	var moved bool
	err := tx.QueryRowContext(ctx, `SELECT d.tenant_id, COALESCE(k.protection, ''), COALESCE(k.moved, 0) FROM devices d
		LEFT JOIN device_keys k ON k.device_id = d.id WHERE d.id = ?`, deviceID).Scan(&tenantID, &protection, &moved)
	if err != nil {
		return err
	}
	inHardware := (&DeviceKey{Protection: protection}).InHardware()
	switch {
	case inHardware && !key.InHardware():
		return ErrHardwareKey
	case key == nil && protection == "":
		return nil
	case key == nil: // the earlier result was for the earlier key
		_, err := tx.ExecContext(ctx, `DELETE FROM device_keys WHERE device_id = ?`, deviceID)
		return err
	}
	k := *key
	k.Moved = k.InHardware() && (moved || !inHardware)
	return putDeviceKeyTx(ctx, tx, tenantID, deviceID, &k)
}

// ProvisioningKeyUsable reports if a device can enroll at now with the provisioning key with
// the given hash.
func (s *Store) ProvisioningKeyUsable(ctx context.Context, hash []byte, now time.Time) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM provisioning_keys WHERE key_hash = ? AND uses < max_uses AND expires_at > ?
		AND user_id IN (SELECT id FROM users WHERE active = 1)`, hash, now.Unix()).Scan(&n)
	return n > 0, mapErr(err)
}

// PutAttestationChallenge stores the hash of a challenge issued for subject. Expired ones go,
// and so do the oldest of the subject beyond limit.
func (s *Store) PutAttestationChallenge(ctx context.Context, hash, subject string, now, expires time.Time, limit int) error {
	return mapErr(s.tx(ctx, func(tx *txh) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM attestation_challenges WHERE expires_at <= ?`, now.Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM attestation_challenges WHERE subject = ? AND hash NOT IN
			(SELECT hash FROM attestation_challenges WHERE subject = ? ORDER BY expires_at DESC, hash LIMIT ?)`, subject, subject, limit-1); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO attestation_challenges(hash, subject, expires_at) VALUES (?, ?, ?)`, hash, subject, expires.Unix())
		return err
	}))
}

// UseAttestationChallenge consumes a challenge. It returns ErrNotFound if it was not issued for
// subject, has expired at now or was used before.
func (s *Store) UseAttestationChallenge(ctx context.Context, hash, subject string, now time.Time) error {
	var h string
	err := s.db.QueryRowContext(ctx, `DELETE FROM attestation_challenges WHERE hash = ? AND subject = ? AND expires_at > ? RETURNING hash`,
		hash, subject, now.Unix()).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return mapErr(err)
}
