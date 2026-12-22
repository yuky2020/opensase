package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// ErrLimit is returned when a tenant already has the maximum number of export destinations.
var ErrLimit = errors.New("store: export destination limit reached")

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"export_destinations", "", "id"},
		struct{ name, identity, order string }{"export_cursors", "", "dest_id, stream"},
		struct{ name, identity, order string }{"export_status", "", "dest_id"},
	)
}

// ExportDestination is a stored log export destination of a tenant (ADR-0042), including
// its write-only secrets.
type ExportDestination struct {
	ID            string
	TenantID      string
	Name          string
	Kind          string
	Streams       []string
	Enabled       bool
	Address       string
	CAPEM         string
	URL           string
	Authorization string
	SigningSecret string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ExportRow is one flow or audit row read for log export.
type ExportRow struct {
	ID   int64
	At   time.Time
	JSON []byte
}

const exportDestCols = `id, tenant_id, name, kind, streams, enabled, address, ca_pem, url, auth_header, signing_secret, created_at, updated_at`

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func joinStreams(streams []string) string {
	return strings.Join(streams, ",")
}

func splitStreams(s string) []string {
	if s == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func scanExportDestination(sc interface{ Scan(...any) error }) (ExportDestination, error) {
	var d ExportDestination
	var streams string
	var enabled, createdAt, updatedAt int64
	err := sc.Scan(
		&d.ID, &d.TenantID, &d.Name, &d.Kind, &streams, &enabled,
		&d.Address, &d.CAPEM, &d.URL, &d.Authorization, &d.SigningSecret,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return ExportDestination{}, err
	}
	d.Streams = splitStreams(streams)
	d.Enabled = enabled != 0
	d.CreatedAt = time.Unix(createdAt, 0).UTC()
	d.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return d, nil
}

func (s *Store) openExport(d *ExportDestination) error {
	var err error
	if d.Authorization, err = openText(s.sealer, aadExportAuth(d.ID), d.Authorization); err != nil {
		return err
	}
	if d.SigningSecret, err = openText(s.sealer, aadExportSigning(d.ID), d.SigningSecret); err != nil {
		return err
	}
	return nil
}

func streamMaxID(ctx context.Context, tx *txh, tenantID, stream string) (int64, error) {
	var q string
	switch stream {
	case api.ExportStreamFlows:
		q = `SELECT COALESCE(MAX(id), 0) FROM flows WHERE tenant_id = ?`
	case api.ExportStreamAudit:
		q = `SELECT COALESCE(MAX(id), 0) FROM admin_audit WHERE tenant_id = ?`
	default:
		return 0, fmt.Errorf("store: unknown export stream %q", stream)
	}
	var maxID int64
	if err := tx.QueryRowContext(ctx, q, tenantID).Scan(&maxID); err != nil {
		return 0, err
	}
	return maxID, nil
}

// CreateExportDestination inserts a destination and initialises one cursor per stream at the
// current end of the tenant's tables (no backfill). It returns ErrLimit when the tenant
// already has api.MaxExportDestinations destinations.
func (s *Store) CreateExportDestination(ctx context.Context, d ExportDestination) error {
	if len(d.Streams) == 0 {
		return errors.New("store: at least one export stream is required")
	}
	createdAt := d.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	auth, err := sealText(s.sealer, aadExportAuth(d.ID), d.Authorization)
	if err != nil {
		return err
	}
	signing, err := sealText(s.sealer, aadExportSigning(d.ID), d.SigningSecret)
	if err != nil {
		return err
	}
	return mapErr(s.tx(ctx, func(tx *txh) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM export_destinations WHERE tenant_id = ?`, d.TenantID).Scan(&count); err != nil {
			return err
		}
		if count >= api.MaxExportDestinations {
			return ErrLimit
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO export_destinations(
			id, tenant_id, name, kind, streams, enabled, address, ca_pem, url, auth_header, signing_secret, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.ID, d.TenantID, d.Name, d.Kind, joinStreams(d.Streams), boolInt(d.Enabled),
			d.Address, d.CAPEM, d.URL, auth, signing,
			createdAt.Unix(), updatedAt.Unix()); err != nil {
			return err
		}
		for _, st := range d.Streams {
			lastID, err := streamMaxID(ctx, tx, d.TenantID, st)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO export_cursors(dest_id, stream, last_id, sent, dropped) VALUES (?, ?, ?, 0, 0)`,
				d.ID, st, lastID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO export_status(dest_id, last_success, last_error, last_error_at) VALUES (?, 0, '', 0)`,
			d.ID); err != nil {
			return err
		}
		return nil
	}))
}

// GetExportDestination returns one export destination of tenantID, or ErrNotFound.
func (s *Store) GetExportDestination(ctx context.Context, tenantID, id string) (ExportDestination, error) {
	d, err := scanExportDestination(s.db.QueryRowContext(ctx,
		`SELECT `+exportDestCols+` FROM export_destinations WHERE tenant_id = ? AND id = ?`, tenantID, id))
	if err != nil {
		return ExportDestination{}, mapErr(err)
	}
	if err := s.openExport(&d); err != nil {
		return ExportDestination{}, err
	}
	return d, nil
}

// ListExportDestinations returns every export destination of tenantID, ordered by creation.
func (s *Store) ListExportDestinations(ctx context.Context, tenantID string) ([]ExportDestination, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+exportDestCols+` FROM export_destinations WHERE tenant_id = ? ORDER BY created_at, id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []ExportDestination{}
	for rows.Next() {
		d, err := scanExportDestination(rows)
		if err != nil {
			return nil, err
		}
		if err := s.openExport(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListEnabledExportDestinations returns every enabled export destination across all tenants.
func (s *Store) ListEnabledExportDestinations(ctx context.Context) ([]ExportDestination, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+exportDestCols+` FROM export_destinations WHERE enabled = 1 ORDER BY tenant_id, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []ExportDestination{}
	for rows.Next() {
		d, err := scanExportDestination(rows)
		if err != nil {
			return nil, err
		}
		if err := s.openExport(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateExportDestination updates a destination and adjusts its cursors: newly added streams
// start at the current end of the table, removed streams lose their cursors, and kept streams
// keep their position and counters.
func (s *Store) UpdateExportDestination(ctx context.Context, d ExportDestination) error {
	if len(d.Streams) == 0 {
		return errors.New("store: at least one export stream is required")
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now()
	}
	auth, err := sealText(s.sealer, aadExportAuth(d.ID), d.Authorization)
	if err != nil {
		return err
	}
	signing, err := sealText(s.sealer, aadExportSigning(d.ID), d.SigningSecret)
	if err != nil {
		return err
	}
	return mapErr(s.tx(ctx, func(tx *txh) error {
		res, err := tx.ExecContext(ctx, `UPDATE export_destinations
			SET name = ?, streams = ?, enabled = ?, address = ?, ca_pem = ?, url = ?, auth_header = ?, signing_secret = ?, updated_at = ?
			WHERE tenant_id = ? AND id = ?`,
			d.Name, joinStreams(d.Streams), boolInt(d.Enabled),
			d.Address, d.CAPEM, d.URL, auth, signing, updatedAt.Unix(),
			d.TenantID, d.ID)
		if err := affected(res, err); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT stream FROM export_cursors WHERE dest_id = ?`, d.ID)
		if err != nil {
			return err
		}
		existing := map[string]bool{}
		for rows.Next() {
			var st string
			if err := rows.Scan(&st); err != nil {
				_ = rows.Close()
				return err
			}
			existing[st] = true
		}
		err = rows.Err()
		closeErr := rows.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		wanted := make(map[string]bool, len(d.Streams))
		for _, st := range d.Streams {
			wanted[st] = true
			if !existing[st] {
				lastID, err := streamMaxID(ctx, tx, d.TenantID, st)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO export_cursors(dest_id, stream, last_id, sent, dropped) VALUES (?, ?, ?, 0, 0)`,
					d.ID, st, lastID); err != nil {
					return err
				}
			}
		}
		for st := range existing {
			if !wanted[st] {
				if _, err := tx.ExecContext(ctx, `DELETE FROM export_cursors WHERE dest_id = ? AND stream = ?`, d.ID, st); err != nil {
					return err
				}
			}
		}
		return nil
	}))
}

// DeleteExportDestination deletes a destination of tenantID along with its cursors and status.
func (s *Store) DeleteExportDestination(ctx context.Context, tenantID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM export_destinations WHERE tenant_id = ? AND id = ?`, tenantID, id)
	return affected(res, err)
}

// ExportCursor returns the cursor position and event counters for one destination stream.
func (s *Store) ExportCursor(ctx context.Context, destID, stream string) (lastID, sent, dropped int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT last_id, sent, dropped FROM export_cursors WHERE dest_id = ? AND stream = ?`,
		destID, stream).Scan(&lastID, &sent, &dropped)
	return lastID, sent, dropped, mapErr(err)
}

// AdvanceExportCursor sets last_id and adds n to sent for one destination stream.
func (s *Store) AdvanceExportCursor(ctx context.Context, destID, stream string, lastID, n int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE export_cursors SET last_id = ?, sent = sent + ? WHERE dest_id = ? AND stream = ?`,
		lastID, n, destID, stream)
	return affected(res, err)
}

// SetExportSuccess records a successful delivery and clears any previous error.
func (s *Store) SetExportSuccess(ctx context.Context, destID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO export_status(dest_id, last_success, last_error, last_error_at) VALUES (?, ?, '', 0)
		ON CONFLICT(dest_id) DO UPDATE SET last_success = excluded.last_success, last_error = '', last_error_at = 0`,
		destID, at.Unix())
	return mapErr(err)
}

// SetExportError records a failed delivery while preserving the last success timestamp.
func (s *Store) SetExportError(ctx context.Context, destID, msg string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO export_status(dest_id, last_success, last_error, last_error_at) VALUES (?, 0, ?, ?)
		ON CONFLICT(dest_id) DO UPDATE SET last_error = excluded.last_error, last_error_at = excluded.last_error_at`,
		destID, msg, at.Unix())
	return mapErr(err)
}

// ExportStatus returns the delivery status and summed sent/dropped counters of destID,
// without Lag (compute Lag with ExportLag).
func (s *Store) ExportStatus(ctx context.Context, destID string) (api.ExportStatus, error) {
	var st api.ExportStatus
	var lastSuccess, lastErrorAt int64
	err := s.db.QueryRowContext(ctx, `SELECT last_success, last_error, last_error_at FROM export_status WHERE dest_id = ?`, destID).
		Scan(&lastSuccess, &st.LastError, &lastErrorAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return api.ExportStatus{}, mapErr(err)
	}
	if lastSuccess > 0 {
		st.LastSuccess = time.Unix(lastSuccess, 0).UTC()
	}
	if lastErrorAt > 0 {
		st.LastErrorAt = time.Unix(lastErrorAt, 0).UTC()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT sent, dropped FROM export_cursors WHERE dest_id = ?`, destID)
	if err != nil {
		return api.ExportStatus{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sent, dropped int64
		if err := rows.Scan(&sent, &dropped); err != nil {
			return api.ExportStatus{}, err
		}
		st.Sent += sent
		st.Dropped += dropped
	}
	return st, rows.Err()
}

// ExportLag returns the total number of unsent rows across the destination's streams.
func (s *Store) ExportLag(ctx context.Context, tenantID, destID string) (int64, error) {
	type cursorPos struct {
		stream string
		lastID int64
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.stream, c.last_id
		FROM export_cursors c
		JOIN export_destinations d ON d.id = c.dest_id
		WHERE d.tenant_id = ? AND c.dest_id = ?`, tenantID, destID)
	if err != nil {
		return 0, err
	}
	var cursors []cursorPos
	for rows.Next() {
		var c cursorPos
		if err := rows.Scan(&c.stream, &c.lastID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		cursors = append(cursors, c)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	var total int64
	for _, c := range cursors {
		var q string
		switch c.stream {
		case api.ExportStreamFlows:
			q = `SELECT COUNT(*) FROM flows WHERE tenant_id = ? AND id > ?`
		case api.ExportStreamAudit:
			q = `SELECT COUNT(*) FROM admin_audit WHERE tenant_id = ? AND id > ?`
		default:
			continue
		}
		var n int64
		if err := s.db.QueryRowContext(ctx, q, tenantID, c.lastID).Scan(&n); err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// FlowRowsAfter returns up to limit flow rows of tenantID with id > afterID, ordered by id ascending.
func (s *Store) FlowRowsAfter(ctx context.Context, tenantID string, afterID int64, limit int) ([]ExportRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, start, record FROM flows WHERE tenant_id = ? AND id > ? ORDER BY id ASC LIMIT ?`,
		tenantID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ExportRow
	for rows.Next() {
		var r ExportRow
		var start int64
		var raw string
		if err := rows.Scan(&r.ID, &start, &raw); err != nil {
			return nil, err
		}
		r.At = time.Unix(start, 0).UTC()
		r.JSON = []byte(raw)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AuditRowsAfter returns up to limit audit rows of tenantID with id > afterID, ordered by id ascending.
func (s *Store) AuditRowsAfter(ctx context.Context, tenantID string, afterID int64, limit int) ([]ExportRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, actor, tenant_id, method, path, status FROM admin_audit WHERE tenant_id = ? AND id > ? ORDER BY id ASC LIMIT ?`,
		tenantID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ExportRow
	for rows.Next() {
		var e api.AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.TenantID, &e.Method, &e.Path, &e.Status); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		raw, err := json.Marshal(e)
		if err != nil {
			return nil, fmt.Errorf("store: marshal audit entry: %w", err)
		}
		out = append(out, ExportRow{ID: e.ID, At: e.At, JSON: raw})
	}
	return out, rows.Err()
}
