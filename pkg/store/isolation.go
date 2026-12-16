package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// IsolationNode is a row of the isolation_nodes table (ADR-0059). Nodes belong to the
// deployment, not to a tenant.
type IsolationNode struct {
	ID    string
	Name  string
	Edges []string // edge IDs the node connects to
	// CertSerial is the serial of the current certificate; "" until the node enrolls.
	CertSerial string
	// PrevCertSerial is the serial replaced by the last renewal, valid only to retry a renewal.
	PrevCertSerial string
	Revoked        bool
	CreatedAt      time.Time
}

// Enrolled reports whether the node has been issued a certificate.
func (n IsolationNode) Enrolled() bool { return n.CertSerial != "" }

const isolationNodeCols = `id, name, edges, cert_serial, prev_cert_serial, revoked, created_at`

func scanIsolationNode(sc interface{ Scan(...any) error }) (IsolationNode, error) {
	var n IsolationNode
	var edges string
	var created int64
	if err := sc.Scan(&n.ID, &n.Name, &edges, &n.CertSerial, &n.PrevCertSerial, &n.Revoked, &created); err != nil {
		return n, err
	}
	n.CreatedAt = time.Unix(created, 0)
	if err := json.Unmarshal([]byte(edges), &n.Edges); err != nil {
		return n, err
	}
	return n, nil
}

// CreateIsolationNode inserts a node together with the hash of its single-use provisioning
// key, valid until keyExpires. ErrConflict if the ID is taken.
func (s *Store) CreateIsolationNode(ctx context.Context, n IsolationNode, keyHash []byte, keyExpires time.Time) (IsolationNode, error) {
	if len(keyHash) != 32 {
		return IsolationNode{}, errors.New("store: provisioning key hash must be 32 bytes")
	}
	if n.Edges == nil {
		n.Edges = []string{}
	}
	edges, err := json.Marshal(n.Edges)
	if err != nil {
		return IsolationNode{}, err
	}
	now := time.Now()
	err = s.tx(ctx, func(tx *txh) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO isolation_nodes(id, name, edges, created_at) VALUES (?, ?, ?, ?)`,
			n.ID, n.Name, string(edges), now.Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO isolation_provisioning_keys(key_hash, node_id, expires_at, created_at) VALUES (?, ?, ?, ?)`,
			keyHash, n.ID, keyExpires.Unix(), now.Unix())
		return err
	})
	if err != nil {
		return IsolationNode{}, mapErr(err)
	}
	n.CertSerial, n.PrevCertSerial, n.Revoked = "", "", false
	n.CreatedAt = time.Unix(now.Unix(), 0)
	return n, nil
}

// GetIsolationNode returns a node by ID.
func (s *Store) GetIsolationNode(ctx context.Context, id string) (IsolationNode, error) {
	n, err := scanIsolationNode(s.db.QueryRowContext(ctx, `SELECT `+isolationNodeCols+` FROM isolation_nodes WHERE id = ?`, id))
	return n, mapErr(err)
}

// ListIsolationNodes lists nodes by creation; revoked ones only with includeRevoked.
func (s *Store) ListIsolationNodes(ctx context.Context, includeRevoked bool) ([]IsolationNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+isolationNodeCols+` FROM isolation_nodes
		WHERE (? OR revoked = 0) ORDER BY created_at, id`, includeRevoked)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := []IsolationNode{}
	for rows.Next() {
		n, err := scanIsolationNode(rows)
		if err != nil {
			return nil, mapErr(err)
		}
		out = append(out, n)
	}
	return out, mapErr(rows.Err())
}

// RevokeIsolationNode revokes a node permanently and deletes its unused provisioning keys.
func (s *Store) RevokeIsolationNode(ctx context.Context, id string) error {
	return mapErr(s.tx(ctx, func(tx *txh) error {
		res, err := tx.ExecContext(ctx, `UPDATE isolation_nodes SET revoked = 1 WHERE id = ?`, id)
		if err := affected(res, err); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM isolation_provisioning_keys WHERE node_id = ?`, id)
		return err
	}))
}

// EnrollIsolationNode consumes the single-use provisioning key with the given hash and stores
// the certificate serial returned by sign (called inside the transaction). The key must be
// unused and unexpired at now and the node neither revoked nor enrolled; otherwise
// ErrKeyInvalid. If sign fails, the key is not consumed.
func (s *Store) EnrollIsolationNode(ctx context.Context, hash []byte, now time.Time, sign func(IsolationNode) (serial string, err error)) (IsolationNode, error) {
	var n IsolationNode
	err := s.tx(ctx, func(tx *txh) error {
		var id string
		err := tx.QueryRowContext(ctx, `UPDATE isolation_provisioning_keys SET used = 1
			WHERE key_hash = ? AND used = 0 AND expires_at > ? RETURNING node_id`, hash, now.Unix()).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrKeyInvalid
		}
		if err != nil {
			return err
		}
		n, err = scanIsolationNode(tx.QueryRowContext(ctx, `SELECT `+isolationNodeCols+` FROM isolation_nodes WHERE id = ?`, id))
		if err != nil {
			return err
		}
		if n.Revoked || n.Enrolled() {
			return ErrKeyInvalid
		}
		serial, err := sign(n)
		if err != nil {
			return err
		}
		if serial == "" {
			return errors.New("store: empty certificate serial")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE isolation_nodes SET cert_serial = ? WHERE id = ?`, serial, id); err != nil {
			return err
		}
		n.CertSerial = serial
		return nil
	})
	if errors.Is(err, ErrKeyInvalid) {
		return IsolationNode{}, err
	}
	return n, mapErr(err)
}

// RenewIsolationNodeCert is RenewDeviceCert for isolation nodes.
func (s *Store) RenewIsolationNodeCert(ctx context.Context, id, presented, newSerial string) error {
	return s.renewCert(ctx, "isolation_nodes", id, presented, newSerial)
}

// ForgetPrevIsolationNodeSerial is ForgetPrevDeviceSerial for isolation nodes.
func (s *Store) ForgetPrevIsolationNodeSerial(ctx context.Context, id, current string) error {
	return s.forgetPrev(ctx, "isolation_nodes", id, current)
}

// SetEdgeIsolation records the last isolation report (JSON list of api.EdgeIsolationReport)
// of edgeID. ReportEdgeSessions creates the edge_reports row first.
func (s *Store) SetEdgeIsolation(ctx context.Context, edgeID, reportJSON string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE edge_reports SET isolation = ? WHERE edge_id = ?`, reportJSON, edgeID)
	return mapErr(err)
}

// EdgeIsolationSince returns edge_id -> isolation report JSON for Edges that reported a
// non-empty isolation state since since.
func (s *Store) EdgeIsolationSince(ctx context.Context, since time.Time) (map[string]EdgeIsolation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT edge_id, isolation, reported_at FROM edge_reports WHERE reported_at >= ? AND isolation <> ''`, since.Unix())
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]EdgeIsolation{}
	for rows.Next() {
		var id, rep string
		var at int64
		if err := rows.Scan(&id, &rep, &at); err != nil {
			return nil, mapErr(err)
		}
		out[id] = EdgeIsolation{Report: rep, At: time.Unix(at, 0)}
	}
	return out, mapErr(rows.Err())
}

// EdgeIsolation is an Edge's last isolation report (JSON []api.EdgeIsolationReport) and when
// the Edge sent it.
type EdgeIsolation struct {
	Report string
	At     time.Time
}
