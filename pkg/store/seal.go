package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Sealer encrypts and decrypts secret values stored in the database without exposing the
// installation key to the store (ADR-0062).
type Sealer interface {
	SealSecret(aad string, pt []byte) ([]byte, error)
	OpenSecret(aad string, ct []byte) ([]byte, error)
}

// UseSealer sets the sealer used to protect stored secrets at rest. It must be called once
// before concurrent use; passing nil disables sealing.
func (s *Store) UseSealer(sl Sealer) { s.sealer = sl }

const sealedPrefix = "sealed:v1:"

func aadOIDCSecret(tenantID string) string  { return "oidc-client-secret:" + tenantID }
func aadSAMLKey(tenantID string) string     { return "saml-sp-key:" + tenantID }
func aadExportAuth(destID string) string    { return "export-auth:" + destID }
func aadExportSigning(destID string) string { return "export-signing:" + destID }

func aadSignalsSecret(tenantID string) string { return "signals-client-secret:" + tenantID }

// clientSecrets are the tables with one OAuth client secret per tenant.
var clientSecrets = []struct {
	list, update string
	aad          func(tenantID string) string
}{
	{
		`SELECT tenant_id, client_secret FROM tenant_oidc WHERE client_secret != '' ORDER BY tenant_id`,
		`UPDATE tenant_oidc SET client_secret = ? WHERE tenant_id = ?`, aadOIDCSecret,
	},
	{
		`SELECT tenant_id, client_secret FROM tenant_signals WHERE client_secret != '' ORDER BY tenant_id`,
		`UPDATE tenant_signals SET client_secret = ? WHERE tenant_id = ?`, aadSignalsSecret,
	},
}

func sealText(sl Sealer, aad, v string) (string, error) {
	if v == "" || sl == nil {
		return v, nil
	}
	ct, err := sl.SealSecret(aad, []byte(v))
	if err != nil {
		return "", fmt.Errorf("store: seal secret: %w", err)
	}
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(ct), nil
}

func openText(sl Sealer, aad, v string) (string, error) {
	if !strings.HasPrefix(v, sealedPrefix) {
		return v, nil
	}
	if sl == nil {
		return "", errors.New("store: sealed secret but no sealer")
	}
	ct, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(v, sealedPrefix))
	if err != nil {
		return "", fmt.Errorf("store: decode sealed secret: %w", err)
	}
	pt, err := sl.OpenSecret(aad, ct)
	if err != nil {
		return "", fmt.Errorf("store: open sealed secret: %w", err)
	}
	return string(pt), nil
}

func sealBytes(sl Sealer, aad string, v []byte) ([]byte, error) {
	if len(v) == 0 || sl == nil {
		return v, nil
	}
	ct, err := sl.SealSecret(aad, v)
	if err != nil {
		return nil, fmt.Errorf("store: seal secret: %w", err)
	}
	return []byte(sealedPrefix + base64.RawStdEncoding.EncodeToString(ct)), nil
}

func openBytes(sl Sealer, aad string, v []byte) ([]byte, error) {
	if !bytes.HasPrefix(v, []byte(sealedPrefix)) {
		return v, nil
	}
	if sl == nil {
		return nil, errors.New("store: sealed secret but no sealer")
	}
	ct, err := base64.RawStdEncoding.DecodeString(string(v[len(sealedPrefix):]))
	if err != nil {
		return nil, fmt.Errorf("store: decode sealed secret: %w", err)
	}
	pt, err := sl.OpenSecret(aad, ct)
	if err != nil {
		return nil, fmt.Errorf("store: open sealed secret: %w", err)
	}
	return pt, nil
}

// SealLegacySecrets seals every non-empty plaintext secret left in tenant_oidc,
// tenant_signals, export_destinations and tenant_saml in one transaction and returns how many values were
// sealed. Without a sealer configured it does nothing and returns 0, nil.
func (s *Store) SealLegacySecrets(ctx context.Context) (int, error) {
	if s.sealer == nil {
		return 0, nil
	}
	if !s.db.pg {
		// Overwrite the replaced values in the database pages with zeros. SQLite has one
		// connection here (Open), so the setting covers the transaction and is reset after it.
		if _, err := s.db.ExecContext(ctx, `PRAGMA secure_delete = ON`); err != nil {
			return 0, fmt.Errorf("store: secure delete: %w", err)
		}
		defer func() {
			_, _ = s.db.ExecContext(context.WithoutCancel(ctx), `PRAGMA secure_delete = OFF`)
		}()
	}
	var total int
	err := s.tx(ctx, func(tx *txh) error {
		for _, c := range clientSecrets {
			n, err := sealLegacyClientSecrets(ctx, tx, c.list, c.update, c.aad, s.sealer)
			if err != nil {
				return err
			}
			total += n
		}

		n, err := sealLegacyExport(ctx, tx, s.sealer)
		if err != nil {
			return err
		}
		total += n

		n, err = sealLegacySAML(ctx, tx, s.sealer)
		if err != nil {
			return err
		}
		total += n
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

func sealLegacyClientSecrets(ctx context.Context, tx *txh, list, update string, aadOf func(string) string, sl Sealer) (int, error) {
	type row struct {
		tenantID string
		secret   string
	}
	rows, err := tx.QueryContext(ctx, list)
	if err != nil {
		return 0, err
	}
	var found []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.tenantID, &r.secret); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if !strings.HasPrefix(r.secret, sealedPrefix) {
			found = append(found, r)
		}
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range found {
		sealed, err := sealText(sl, aadOf(r.tenantID), r.secret)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, update, sealed, r.tenantID); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

func sealLegacyExport(ctx context.Context, tx *txh, sl Sealer) (int, error) {
	type row struct {
		id      string
		auth    string
		signing string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, auth_header, signing_secret FROM export_destinations WHERE auth_header != '' OR signing_secret != '' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.auth, &r.signing); err != nil {
			_ = rows.Close()
			return 0, err
		}
		needAuth := r.auth != "" && !strings.HasPrefix(r.auth, sealedPrefix)
		needSigning := r.signing != "" && !strings.HasPrefix(r.signing, sealedPrefix)
		if needAuth || needSigning {
			list = append(list, r)
		}
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range list {
		if r.auth != "" && !strings.HasPrefix(r.auth, sealedPrefix) {
			sealed, err := sealText(sl, aadExportAuth(r.id), r.auth)
			if err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE export_destinations SET auth_header = ? WHERE id = ?`, sealed, r.id); err != nil {
				return 0, err
			}
			n++
		}
		if r.signing != "" && !strings.HasPrefix(r.signing, sealedPrefix) {
			sealed, err := sealText(sl, aadExportSigning(r.id), r.signing)
			if err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE export_destinations SET signing_secret = ? WHERE id = ?`, sealed, r.id); err != nil {
				return 0, err
			}
			n++
		}
	}
	return n, nil
}

func sealLegacySAML(ctx context.Context, tx *txh, sl Sealer) (int, error) {
	type row struct {
		tenantID string
		spKey    []byte
	}
	prefix := []byte(sealedPrefix)
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, sp_key FROM tenant_saml ORDER BY tenant_id`)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.tenantID, &r.spKey); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if len(r.spKey) > 0 && !bytes.HasPrefix(r.spKey, prefix) {
			r.spKey = bytes.Clone(r.spKey)
			list = append(list, r)
		}
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range list {
		sealed, err := sealBytes(sl, aadSAMLKey(r.tenantID), r.spKey)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tenant_saml SET sp_key = ? WHERE tenant_id = ?`, sealed, r.tenantID); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

// TruncateWAL moves the SQLite write-ahead log into the database file and empties it, so page
// versions from before the last changes do not stay on disk. No-op on PostgreSQL.
func (s *Store) TruncateWAL(ctx context.Context) error {
	if s.db.pg {
		return nil
	}
	var busy, frames, moved int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &moved); err != nil {
		return fmt.Errorf("store: checkpoint: %w", err)
	}
	if busy != 0 {
		return errors.New("store: checkpoint: the database is in use by another process")
	}
	return nil
}

// RekeySecrets re-seals every stored secret from from to to in one transaction: CA private
// keys (via rekeyCA), local account TOTP seeds (raw sealed bytes with AAD "totp:<user_id>"),
// and the OIDC, event stream, SAML and export destination secrets (accepting legacy plaintext). It returns
// how many values were updated; any error rolls back the entire transaction.
func (s *Store) RekeySecrets(ctx context.Context, from, to Sealer, rekeyCA func(tenantID, kind string, sealed []byte) ([]byte, error)) (int, error) {
	if to == nil {
		return 0, errors.New("store: rekey target sealer is nil")
	}
	var total int
	err := s.tx(ctx, func(tx *txh) error {
		n, err := rekeyCAs(ctx, tx, rekeyCA)
		if err != nil {
			return err
		}
		total += n

		n, err = rekeyTOTP(ctx, tx, from, to)
		if err != nil {
			return err
		}
		total += n

		for _, c := range clientSecrets {
			n, err := rekeyClientSecrets(ctx, tx, c.list, c.update, c.aad, from, to)
			if err != nil {
				return err
			}
			total += n
		}

		n, err = rekeyExport(ctx, tx, from, to)
		if err != nil {
			return err
		}
		total += n

		n, err = rekeySAML(ctx, tx, from, to)
		if err != nil {
			return err
		}
		total += n
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

func rekeyCAs(ctx context.Context, tx *txh, rekeyCA func(tenantID, kind string, sealed []byte) ([]byte, error)) (int, error) {
	type row struct {
		tenantID  string
		kind      string
		sealedKey []byte
	}
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, kind, sealed_key FROM cas ORDER BY tenant_id, kind`)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.tenantID, &r.kind, &r.sealedKey); err != nil {
			_ = rows.Close()
			return 0, err
		}
		r.sealedKey = bytes.Clone(r.sealedKey)
		list = append(list, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range list {
		if rekeyCA == nil {
			return 0, errors.New("store: rekey CA callback is nil")
		}
		next, err := rekeyCA(r.tenantID, r.kind, r.sealedKey)
		if err != nil {
			return 0, fmt.Errorf("store: rekey %s CA of %q: %w", r.kind, r.tenantID, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cas SET sealed_key = ? WHERE tenant_id = ? AND kind = ?`, next, r.tenantID, r.kind); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

func rekeyTOTP(ctx context.Context, tx *txh, from, to Sealer) (int, error) {
	type row struct {
		userID  string
		secret  []byte
		pending []byte
	}
	rows, err := tx.QueryContext(ctx, `SELECT user_id, totp_secret, totp_pending FROM local_accounts WHERE totp_secret IS NOT NULL OR totp_pending IS NOT NULL ORDER BY user_id`)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.userID, &r.secret, &r.pending); err != nil {
			_ = rows.Close()
			return 0, err
		}
		r.secret = bytes.Clone(r.secret)
		r.pending = bytes.Clone(r.pending)
		list = append(list, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range list {
		aad := "totp:" + r.userID
		if len(r.secret) > 0 {
			if from == nil {
				return 0, errors.New("store: sealed secret but no sealer")
			}
			pt, err := from.OpenSecret(aad, r.secret)
			if err != nil {
				return 0, fmt.Errorf("store: open totp secret: %w", err)
			}
			ct, err := to.SealSecret(aad, pt)
			if err != nil {
				return 0, fmt.Errorf("store: seal totp secret: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE local_accounts SET totp_secret = ? WHERE user_id = ?`, ct, r.userID); err != nil {
				return 0, err
			}
			n++
		}
		if len(r.pending) > 0 {
			if from == nil {
				return 0, errors.New("store: sealed secret but no sealer")
			}
			pt, err := from.OpenSecret(aad, r.pending)
			if err != nil {
				return 0, fmt.Errorf("store: open pending totp secret: %w", err)
			}
			ct, err := to.SealSecret(aad, pt)
			if err != nil {
				return 0, fmt.Errorf("store: seal pending totp secret: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE local_accounts SET totp_pending = ? WHERE user_id = ?`, ct, r.userID); err != nil {
				return 0, err
			}
			n++
		}
	}
	return n, nil
}

func rekeyClientSecrets(ctx context.Context, tx *txh, list, update string, aadOf func(string) string, from, to Sealer) (int, error) {
	type row struct {
		tenantID string
		secret   string
	}
	rows, err := tx.QueryContext(ctx, list)
	if err != nil {
		return 0, err
	}
	var found []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.tenantID, &r.secret); err != nil {
			_ = rows.Close()
			return 0, err
		}
		found = append(found, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range found {
		aad := aadOf(r.tenantID)
		pt, err := openText(from, aad, r.secret)
		if err != nil {
			return 0, err
		}
		ct, err := sealText(to, aad, pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, update, ct, r.tenantID); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

func rekeyExport(ctx context.Context, tx *txh, from, to Sealer) (int, error) {
	type row struct {
		id      string
		auth    string
		signing string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, auth_header, signing_secret FROM export_destinations WHERE auth_header != '' OR signing_secret != '' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.auth, &r.signing); err != nil {
			_ = rows.Close()
			return 0, err
		}
		list = append(list, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range list {
		if r.auth != "" {
			aad := aadExportAuth(r.id)
			pt, err := openText(from, aad, r.auth)
			if err != nil {
				return 0, err
			}
			ct, err := sealText(to, aad, pt)
			if err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE export_destinations SET auth_header = ? WHERE id = ?`, ct, r.id); err != nil {
				return 0, err
			}
			n++
		}
		if r.signing != "" {
			aad := aadExportSigning(r.id)
			pt, err := openText(from, aad, r.signing)
			if err != nil {
				return 0, err
			}
			ct, err := sealText(to, aad, pt)
			if err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE export_destinations SET signing_secret = ? WHERE id = ?`, ct, r.id); err != nil {
				return 0, err
			}
			n++
		}
	}
	return n, nil
}

func rekeySAML(ctx context.Context, tx *txh, from, to Sealer) (int, error) {
	type row struct {
		tenantID string
		spKey    []byte
	}
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id, sp_key FROM tenant_saml ORDER BY tenant_id`)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.tenantID, &r.spKey); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if len(r.spKey) == 0 {
			continue
		}
		r.spKey = bytes.Clone(r.spKey)
		list = append(list, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var n int
	for _, r := range list {
		aad := aadSAMLKey(r.tenantID)
		pt, err := openBytes(from, aad, r.spKey)
		if err != nil {
			return 0, err
		}
		ct, err := sealBytes(to, aad, pt)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tenant_saml SET sp_key = ? WHERE tenant_id = ?`, ct, r.tenantID); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

// HasDevices reports whether any device was ever enrolled, so Policy Snapshots signed with the
// installation's signing key are in use.
func (s *Store) HasDevices(ctx context.Context) (bool, error) {
	return s.anyRow(ctx, `SELECT COUNT(*) FROM devices`)
}

// HasSealedSecrets reports whether the database holds a value sealed with the installation's
// key encryption key. Such a database is unusable with a newly created key.
func (s *Store) HasSealedSecrets(ctx context.Context) (bool, error) {
	n := len(sealedPrefix)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`SELECT COUNT(*) FROM cas`, nil},
		{`SELECT COUNT(*) FROM local_accounts WHERE totp_secret IS NOT NULL OR totp_pending IS NOT NULL`, nil},
		{`SELECT COUNT(*) FROM tenant_oidc WHERE substr(client_secret, 1, ?) = ?`, []any{n, sealedPrefix}},
		{`SELECT COUNT(*) FROM tenant_signals WHERE substr(client_secret, 1, ?) = ?`, []any{n, sealedPrefix}},
		{`SELECT COUNT(*) FROM export_destinations WHERE substr(auth_header, 1, ?) = ? OR substr(signing_secret, 1, ?) = ?`, []any{n, sealedPrefix, n, sealedPrefix}},
		{`SELECT COUNT(*) FROM tenant_saml WHERE substr(sp_key, 1, ?) = ?`, []any{n, []byte(sealedPrefix)}},
	} {
		if ok, err := s.anyRow(ctx, q.sql, q.args...); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

func (s *Store) anyRow(ctx context.Context, q string, args ...any) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n > 0, err
}
