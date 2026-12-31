package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"cert_returns", "", "kind, id"},
		struct{ name, identity, order string }{"reauth_codes", "", "code_hash"},
	)
}

// ErrNotAllowed is returned by ReturnCert when the certificate expired too long ago and
// nothing else allows the return.
var ErrNotAllowed = errors.New("store: return not allowed")

// Kinds of identity that can return with an expired certificate (ADR-0074).
const (
	ReturnDevice        = "device"
	ReturnConnector     = "connector"
	ReturnIsolationNode = "isolation-node"
)

const (
	// returnRetry is how long a certificate whose return was allowed may ask again, in case the
	// response was lost: the sign-in or the readmission is used up by then.
	returnRetry = time.Hour
	// returnAskedKeep is how long a refused return stays visible to administrators.
	returnAskedKeep = 90 * 24 * time.Hour
)

func returnTable(kind string) (string, error) {
	switch kind {
	case ReturnDevice:
		return "devices", nil
	case ReturnConnector:
		return "connectors", nil
	case ReturnIsolationNode:
		return "isolation_nodes", nil
	}
	return "", fmt.Errorf("store: unknown return kind %q", kind)
}

// ReturnWindowDays returns for how many days after the expiry of their certificate the devices
// and Connectors of a tenant return by themselves; 0 means never.
func (s *Store) ReturnWindowDays(ctx context.Context, tenantID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT return_window_days FROM tenants WHERE id = ?`, tenantID).Scan(&n)
	return n, mapErr(err)
}

// SetReturnWindowDays changes ReturnWindowDays. ErrNotFound if the tenant does not exist.
func (s *Store) SetReturnWindowDays(ctx context.Context, tenantID string, days int) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tenants SET return_window_days = ? WHERE id = ?`, days, tenantID)
	return affected(res, err)
}

// ReturnState is what is remembered about the return of one identity.
type ReturnState struct {
	AskedAt      time.Time // last return that needs a sign-in or a readmission; zero if none
	ReadmitUntil time.Time // zero if not readmitted
	RetrySerial  string
	RetryUntil   time.Time
}

// Allows reports whether the state lets the certificate with this serial return at now.
func (r ReturnState) Allows(serial string, now time.Time) bool {
	return r.ReadmitUntil.After(now) || r.RetrySerial != "" && r.RetrySerial == serial && r.RetryUntil.After(now)
}

const returnCols = `asked_at, readmit_until, retry_serial, retry_until`

func scanReturn(row interface{ Scan(...any) error }, r *ReturnState, more ...any) error {
	var asked, readmit, retry int64
	if err := row.Scan(append([]any{&asked, &readmit, &r.RetrySerial, &retry}, more...)...); err != nil {
		return err
	}
	r.AskedAt, r.ReadmitUntil, r.RetryUntil = timeOrZero(asked), timeOrZero(readmit), timeOrZero(retry)
	return nil
}

// ReturnState returns the state of one identity, empty if nothing is remembered.
func (s *Store) ReturnState(ctx context.Context, kind, id string) (ReturnState, error) {
	var r ReturnState
	err := scanReturn(s.db.QueryRowContext(ctx, `SELECT `+returnCols+` FROM cert_returns WHERE kind = ? AND id = ?`, kind, id), &r)
	if errors.Is(err, sql.ErrNoRows) {
		return ReturnState{}, nil
	}
	return r, mapErr(err)
}

// ReturnStates returns the states of a tenant's identities of one kind, by ID. tenantID is ""
// for isolation nodes.
func (s *Store) ReturnStates(ctx context.Context, kind, tenantID string) (map[string]ReturnState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+returnCols+`, id FROM cert_returns WHERE kind = ? AND tenant_id = ?`, kind, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]ReturnState{}
	for rows.Next() {
		var r ReturnState
		var id string
		if err := scanReturn(rows, &r, &id); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, mapErr(rows.Err())
}

// NoteReturnAsked records that a return needs a sign-in or a readmission.
func (s *Store) NoteReturnAsked(ctx context.Context, kind, tenantID, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO cert_returns(kind, id, tenant_id, asked_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(kind, id) DO UPDATE SET asked_at = excluded.asked_at`, kind, id, tenantID, now.Unix())
	return mapErr(err)
}

// Readmit lets an identity return once until the given time, however long ago its certificate
// expired. ErrNotFound if it does not exist in the tenant or never enrolled, ErrRevoked if it is
// revoked.
func (s *Store) Readmit(ctx context.Context, kind, tenantID, id string, until time.Time) error {
	table, err := returnTable(kind)
	if err != nil {
		return err
	}
	q, args := `SELECT revoked FROM `+table+` WHERE id = ? AND cert_serial != ''`, []any{id} //nolint:gosec // G202: constant table
	if kind != ReturnIsolationNode {
		q, args = q+` AND tenant_id = ?`, append(args, tenantID)
	}
	return s.tx(ctx, func(tx *txh) error {
		var revoked bool
		if err := tx.QueryRowContext(ctx, q, args...).Scan(&revoked); err != nil {
			return mapErr(err)
		}
		if revoked {
			return ErrRevoked
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO cert_returns(kind, id, tenant_id, readmit_until) VALUES (?, ?, ?, ?)
			ON CONFLICT(kind, id) DO UPDATE SET readmit_until = excluded.readmit_until`, kind, id, tenantID, until.Unix())
		return err
	})
}

// CertReturn is a return with an expired certificate.
type CertReturn struct {
	Kind, TenantID, ID   string
	Presented, NewSerial string // certificate serials
	Now                  time.Time
	InWindow             bool       // the return needs nothing else
	CodeHash             string     // of the code of a sign-in, for a device; "" if none
	Key                  *DeviceKey // what was verified about a device's new key
}

// How a return was allowed.
const (
	ReturnByWindow  = "window"
	ReturnBySignIn  = "sign-in"
	ReturnByReadmit = "readmit"
	ReturnByRetry   = "retry"
)

// ReturnCert replaces the certificate serial like RenewDeviceCert, with the same errors, for a
// certificate that has expired. Outside the window it uses up a sign-in code or a readmission in
// the same transaction, and returns ErrNotAllowed if there is none: a return that fails uses
// nothing up. It returns how the return was allowed. A sign-in also counts as the user's last one.
func (s *Store) ReturnCert(ctx context.Context, r CertReturn) (string, error) {
	table, err := returnTable(r.Kind)
	if err != nil {
		return "", err
	}
	var how string
	err = s.tx(ctx, func(tx *txh) error {
		// The certificate first: it locks the row, and a revoked or replaced one ends here.
		if err := renewCertTx(ctx, tx, table, r.ID, r.Presented, r.NewSerial); err != nil {
			return err
		}
		var err error
		if how, err = allowReturnTx(ctx, tx, r); err != nil {
			return err
		}
		if r.Kind == ReturnDevice {
			if err := renewDeviceKeyTx(ctx, tx, r.ID, r.Key); err != nil {
				return err
			}
		}
		if how == ReturnByWindow {
			_, err = tx.ExecContext(ctx, `UPDATE cert_returns SET asked_at = 0 WHERE kind = ? AND id = ?`, r.Kind, r.ID)
			return err
		}
		if how == ReturnByRetry {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO cert_returns(kind, id, tenant_id, retry_serial, retry_until) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(kind, id) DO UPDATE SET asked_at = 0, readmit_until = 0, retry_serial = excluded.retry_serial, retry_until = excluded.retry_until`,
			r.Kind, r.ID, r.TenantID, r.Presented, r.Now.Add(returnRetry).Unix())
		return err
	})
	return how, err
}

func allowReturnTx(ctx context.Context, tx *txh, r CertReturn) (string, error) {
	if r.InWindow {
		return ReturnByWindow, nil
	}
	if r.CodeHash != "" && r.Kind == ReturnDevice {
		authAt, err := takeReauthCode(ctx, tx, r.CodeHash, r.ID, ReauthReturn, r.Now)
		if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE devices SET auth_at = ? WHERE id = ? AND auth_at < ?`, authAt.Unix(), r.ID, authAt.Unix())
			return ReturnBySignIn, err
		}
		if !errors.Is(err, ErrNotFound) {
			return "", err
		}
	}
	var st ReturnState
	err := scanReturn(tx.QueryRowContext(ctx, `SELECT `+returnCols+` FROM cert_returns WHERE kind = ? AND id = ?`, r.Kind, r.ID), &st)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", ErrNotAllowed
	case err != nil:
		return "", err
	case st.RetrySerial == r.Presented && st.RetryUntil.After(r.Now):
		return ReturnByRetry, nil
	case st.ReadmitUntil.After(r.Now):
		return ReturnByReadmit, nil
	}
	return "", ErrNotAllowed
}

// DeleteStaleReturns forgets the return states that no longer say anything, and expired codes.
func (s *Store) DeleteStaleReturns(ctx context.Context, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM reauth_codes WHERE expires_at <= ?`, now.Unix()); err != nil {
		return mapErr(err)
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM cert_returns WHERE readmit_until <= ? AND retry_until <= ? AND asked_at <= ?`,
		now.Unix(), now.Unix(), now.Add(-returnAskedKeep).Unix())
	return mapErr(err)
}
