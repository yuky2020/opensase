package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// ErrRevoked is returned when a row exists but is revoked.
var ErrRevoked = errors.New("store: revoked")

// RenewDeviceCert atomically replaces the certificate serial of a non-revoked device with
// newSerial. presented is the serial of the certificate that authenticated the renewal:
//
//   - the current serial: it becomes the previous serial and newSerial the current one;
//   - the previous serial (the device retries after losing a renewal response): newSerial
//     replaces the current serial, which was never delivered; the previous serial is kept.
//
// Anything else is ErrConflict (e.g. two concurrent renewals with the current cert: only one
// wins). It returns ErrNotFound for an unknown device and ErrRevoked for a revoked one.
//
// key is what was verified about the new key, nil if nothing was. A device whose key is in
// hardware gets ErrHardwareKey unless the new key is too (ADR-0067).
func (s *Store) RenewDeviceCert(ctx context.Context, deviceID, presented, newSerial string, key *DeviceKey) error {
	return s.tx(ctx, func(tx *txh) error {
		// The certificate first: it locks the device, so a parallel renewal cannot change the
		// key's state in between.
		if err := renewCertTx(ctx, tx, "devices", deviceID, presented, newSerial); err != nil {
			return err
		}
		return renewDeviceKeyTx(ctx, tx, deviceID, key)
	})
}

// renewCert is RenewDeviceCert for the other identities. table is a constant.
func (s *Store) renewCert(ctx context.Context, table, id, presented, newSerial string) error {
	return s.tx(ctx, func(tx *txh) error {
		return renewCertTx(ctx, tx, table, id, presented, newSerial)
	})
}

func renewCertTx(ctx context.Context, tx *txh, table, id, presented, newSerial string) error {
	var cur, prev string
	var revoked bool
	err := tx.QueryRowContext(ctx, `SELECT cert_serial, prev_cert_serial, revoked FROM `+table+` WHERE id = ?`, id).Scan(&cur, &prev, &revoked)
	if err != nil {
		return mapErr(err)
	}
	switch {
	case revoked:
		return ErrRevoked
	case presented == "" || newSerial == "" || cur == "":
		return ErrConflict
	case presented == cur:
		prev = cur
	case presented == prev:
	default:
		return ErrConflict
	}
	res, err := tx.ExecContext(ctx, `UPDATE `+table+` SET cert_serial = ?, prev_cert_serial = ? WHERE id = ? AND cert_serial = ? AND revoked = 0`, //nolint:gosec // G202: table is a constant ("devices" or "connectors") from the callers
		newSerial, prev, id, cur)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrConflict) // a parallel renewal was first
	}
	return nil
}

// ForgetPrevDeviceSerial drops the superseded serial of a device once its current serial has
// authenticated: the renewal response evidently arrived, so the old certificate may no
// longer retry POST /v1/renew (ST-02).
func (s *Store) ForgetPrevDeviceSerial(ctx context.Context, id, current string) error {
	return s.forgetPrev(ctx, "devices", id, current)
}

// ForgetPrevConnectorSerial is ForgetPrevDeviceSerial for connectors.
func (s *Store) ForgetPrevConnectorSerial(ctx context.Context, id, current string) error {
	return s.forgetPrev(ctx, "connectors", id, current)
}

func (s *Store) forgetPrev(ctx context.Context, table, id, current string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE `+table+` SET prev_cert_serial = '' WHERE id = ? AND cert_serial = ? AND prev_cert_serial != ''`, id, current) //nolint:gosec // G202: table is a constant from the callers
	return mapErr(err)
}

// Edge is a row of the edges table.
type Edge struct {
	ID        string
	TenantID  string // "" = public multi-tenant edge; else a Private Edge of that tenant (ADR-0014)
	Revoked   bool
	CreatedAt time.Time
}

// CreateEdge registers an edge ID, bound to tenantID if it is not "" (a Private Edge).
// ErrConflict if it exists (revoked or not); ErrNotFound if the tenant does not exist.
func (s *Store) CreateEdge(ctx context.Context, id, tenantID string) error {
	if tenantID != "" {
		if _, err := s.GetTenant(ctx, tenantID); err != nil {
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO edges(id, tenant_id, created_at) VALUES (?, ?, ?)`, id, nullStr(tenantID), time.Now().Unix())
	return mapErr(err)
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// GetEdge returns a registered edge.
func (s *Store) GetEdge(ctx context.Context, id string) (Edge, error) {
	var e Edge
	var ts int64
	var t sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id, tenant_id, revoked, created_at FROM edges WHERE id = ?`, id).Scan(&e.ID, &t, &e.Revoked, &ts)
	e.TenantID, e.CreatedAt = t.String, time.Unix(ts, 0)
	return e, mapErr(err)
}

// ListEdges returns every registered edge, ordered by ID.
func (s *Store) ListEdges(ctx context.Context) ([]Edge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, tenant_id, revoked, created_at FROM edges ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Edge{}
	for rows.Next() {
		var e Edge
		var ts int64
		var t sql.NullString
		if err := rows.Scan(&e.ID, &t, &e.Revoked, &ts); err != nil {
			return nil, err
		}
		e.TenantID, e.CreatedAt = t.String, time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// RevokeEdge revokes an edge and forgets its sessions. Revocation is permanent: the ID
// cannot be registered again.
func (s *Store) RevokeEdge(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *txh) error {
		res, err := tx.ExecContext(ctx, `UPDATE edges SET revoked = 1 WHERE id = ?`, id)
		if err := affected(res, err); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM edge_sessions WHERE edge_id = ?`, id)
		return err
	})
}

// ReportEdgeSessions records that edgeID has live sessions for deviceIDs at now. Unknown
// device IDs, and for a Private Edge devices of other tenants, are ignored. Rows older than now-keep (devices the edge no longer reports) are
// deleted for this edge.
func (s *Store) ReportEdgeSessions(ctx context.Context, edgeID string, deviceIDs []string, now time.Time, keep time.Duration) error {
	return mapErr(s.tx(ctx, func(tx *txh) error {
		// A Private Edge (edges.tenant_id set) records only devices of its tenant (ADR-0014).
		st, err := tx.PrepareContext(ctx, `INSERT INTO edge_sessions(edge_id, device_id, updated_at)
			SELECT e.id, d.id, ? FROM devices d JOIN edges e ON e.id = ?
			WHERE d.id = ? AND d.revoked = 0 AND (e.tenant_id IS NULL OR e.tenant_id = d.tenant_id)
			ON CONFLICT(edge_id, device_id) DO UPDATE SET updated_at = excluded.updated_at`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, d := range deviceIDs {
			if _, err := st.ExecContext(ctx, now.Unix(), edgeID, d); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO edge_reports(edge_id, reported_at) VALUES (?, ?)
			ON CONFLICT(edge_id) DO UPDATE SET reported_at = excluded.reported_at`, edgeID, now.Unix()); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM edge_sessions WHERE edge_id = ? AND updated_at < ?`, edgeID, now.Add(-keep).Unix())
		return err
	}))
}

// EdgeHasSession reports whether edgeID reported a live session for deviceID at or after since.
func (s *Store) EdgeHasSession(ctx context.Context, edgeID, deviceID string, since time.Time) (bool, error) {
	var x int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM edge_sessions WHERE edge_id = ? AND device_id = ? AND updated_at >= ?`,
		edgeID, deviceID, since.Unix()).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// DeleteFlowsBefore deletes flow records that started before t and returns how many.
func (s *Store) DeleteFlowsBefore(ctx context.Context, t time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM flows WHERE start < ?`, t.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// EdgeSessionCounts returns, per Edge, the devices it reported a live session for since
// since (issue #73).
func (s *Store) EdgeSessionCounts(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT edge_id, COUNT(*) FROM edge_sessions WHERE updated_at >= ? GROUP BY edge_id`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// CountActiveDevices returns the number of non-revoked devices (issue #73).
func (s *Store) CountActiveDevices(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE revoked = 0`).Scan(&n)
	return n, err
}

// Ping checks that the database answers (readiness, issue #73).
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// EdgesReportingSince returns the Edges that reported their sessions since since. An Edge
// with no live session still reports, so it counts too (issue #73).
func (s *Store) EdgesReportingSince(ctx context.Context, since time.Time) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT edge_id FROM edge_reports WHERE reported_at >= ?`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// SetEdgeIPS records the last IPS state ("up", "down" or "") reported by edgeID (ADR-0046).
// ReportEdgeSessions creates the edge_reports row first.
func (s *Store) SetEdgeIPS(ctx context.Context, edgeID, state string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE edge_reports SET ips = ? WHERE edge_id = ?`, state, edgeID)
	return mapErr(err)
}

// SetEdgeFeatures records the features that edgeID reported (ADR-0069). ReportEdgeSessions
// creates the edge_reports row first.
func (s *Store) SetEdgeFeatures(ctx context.Context, edgeID string, features []string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE edge_reports SET features = ? WHERE edge_id = ?`, strings.Join(features, " "), edgeID)
	return mapErr(err)
}

// EdgeFeaturesSince returns the features of every Edge that reported since since. An Edge that
// reported none is in the map with an empty list.
func (s *Store) EdgeFeaturesSince(ctx context.Context, since time.Time) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT edge_id, features FROM edge_reports WHERE reported_at >= ?`, since.Unix())
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var id, features string
		if err := rows.Scan(&id, &features); err != nil {
			return nil, mapErr(err)
		}
		out[id] = strings.Fields(features)
	}
	return out, mapErr(rows.Err())
}

// EdgeIPSSince returns edge_id -> ips for Edges that reported a non-empty IPS state since
// since (ADR-0046).
func (s *Store) EdgeIPSSince(ctx context.Context, since time.Time) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT edge_id, ips FROM edge_reports WHERE reported_at >= ? AND ips <> ''`, since.Unix())
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, state string
		if err := rows.Scan(&id, &state); err != nil {
			return nil, mapErr(err)
		}
		out[id] = state
	}
	return out, mapErr(rows.Err())
}

// ReportEdgeEndpoints records the WireGuard outer UDP endpoint the Edge observed for each
// device (ADR-0034). Only rows that ReportEdgeSessions already created for edgeID are
// updated; unknown devices are ignored.
func (s *Store) ReportEdgeEndpoints(ctx context.Context, edgeID string, endpoints map[string]string) error {
	if len(endpoints) == 0 {
		return nil
	}
	return mapErr(s.tx(ctx, func(tx *txh) error {
		st, err := tx.PrepareContext(ctx, `UPDATE edge_sessions SET endpoint = ? WHERE edge_id = ? AND device_id = ?`)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		for deviceID, ep := range endpoints {
			if _, err := st.ExecContext(ctx, ep, edgeID, deviceID); err != nil {
				return err
			}
		}
		return nil
	}))
}

// ReportSessionHandshakes records the Unix time of each device's last WireGuard handshake on
// edgeID (ADR-0050). Only rows that ReportEdgeSessions already created are updated.
func (s *Store) ReportSessionHandshakes(ctx context.Context, edgeID string, handshakes map[string]int64) error {
	if len(handshakes) == 0 {
		return nil
	}
	return mapErr(s.tx(ctx, func(tx *txh) error {
		st, err := tx.PrepareContext(ctx, `UPDATE edge_sessions SET handshake_at = ? WHERE edge_id = ? AND device_id = ?`)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		for deviceID, at := range handshakes {
			if _, err := st.ExecContext(ctx, at, edgeID, deviceID); err != nil {
				return err
			}
		}
		return nil
	}))
}

// DeviceLocations returns, for each of deviceIDs with a session reported at or after since,
// the Edge where it was located last: the session with the most recent WireGuard handshake,
// then the most recent report, then the lowest Edge ID (ADR-0050).
func (s *Store) DeviceLocations(ctx context.Context, deviceIDs []string, since time.Time) (map[string]string, error) {
	out := make(map[string]string)
	for ids := range slices.Chunk(deviceIDs, deviceEndpointsChunk) {
		args := make([]any, 0, len(ids)+1)
		args = append(args, since.Unix())
		for _, id := range ids {
			args = append(args, id)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT device_id, edge_id FROM edge_sessions
			WHERE updated_at >= ? AND device_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)
			ORDER BY device_id, handshake_at DESC, updated_at DESC, edge_id ASC`, args...)
		if err != nil {
			return nil, mapErr(err)
		}
		for rows.Next() {
			var devID, edgeID string
			if err := rows.Scan(&devID, &edgeID); err != nil {
				_ = rows.Close()
				return nil, mapErr(err)
			}
			if _, ok := out[devID]; !ok {
				out[devID] = edgeID
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, mapErr(err)
		}
	}
	return out, nil
}

// DeviceEndpoint returns the most recently updated non-empty endpoint any Edge reported for
// deviceID at or after since, or "" when there is none.
func (s *Store) DeviceEndpoint(ctx context.Context, deviceID string, since time.Time) (string, error) {
	var ep string
	err := s.db.QueryRowContext(ctx, `SELECT endpoint FROM edge_sessions
		WHERE device_id = ? AND updated_at >= ? AND endpoint != ''
		ORDER BY updated_at DESC, edge_id ASC LIMIT 1`,
		deviceID, since.Unix()).Scan(&ep)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", mapErr(err)
	}
	return ep, nil
}

// deviceEndpointsChunk bounds the placeholders of one DeviceEndpoints query, well below the
// SQLite and PostgreSQL parameter limits.
const deviceEndpointsChunk = 500

// DeviceEndpoints is DeviceEndpoint for several devices in one round trip per chunk of
// deviceEndpointsChunk IDs. The map holds an entry only for devices with an endpoint.
func (s *Store) DeviceEndpoints(ctx context.Context, deviceIDs []string, since time.Time) (map[string]string, error) {
	out := make(map[string]string)
	for ids := range slices.Chunk(deviceIDs, deviceEndpointsChunk) {
		args := make([]any, 0, len(ids)+1)
		for _, id := range ids {
			args = append(args, id)
		}
		args = append(args, since.Unix())
		// Rows are ordered so the first one per device is the one DeviceEndpoint returns.
		rows, err := s.db.QueryContext(ctx, `SELECT device_id, endpoint FROM edge_sessions
			WHERE device_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`) AND updated_at >= ? AND endpoint != ''
			ORDER BY device_id, updated_at DESC, edge_id ASC`, args...)
		if err != nil {
			return nil, mapErr(err)
		}
		for rows.Next() {
			var id, ep string
			if err := rows.Scan(&id, &ep); err != nil {
				rows.Close()
				return nil, mapErr(err)
			}
			if _, ok := out[id]; !ok {
				out[id] = ep
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, mapErr(err)
		}
	}
	return out, nil
}
