package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func init() {
	copyTables = append(copyTables,
		struct{ name, identity, order string }{"edge_egress", "", "edge_id, tenant_id"},
		struct{ name, identity, order string }{"edge_egress_missing", "", "edge_id"},
	)
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// GetEdgeEgress returns the dedicated egress address assignments for edgeID ordered by
// tenant ID, together with the missing addresses the Edge last reported (nil when none).
func (s *Store) GetEdgeEgress(ctx context.Context, edgeID string) ([]api.EgressAssignment, []string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, addresses FROM edge_egress WHERE edge_id = ? ORDER BY tenant_id`, edgeID)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()

	assignments := []api.EgressAssignment{}
	for rows.Next() {
		var tenantID, raw string
		if err := rows.Scan(&tenantID, &raw); err != nil {
			return nil, nil, mapErr(err)
		}
		addrs := splitCSV(raw)
		if addrs == nil {
			addrs = []string{}
		}
		assignments = append(assignments, api.EgressAssignment{
			TenantID:  tenantID,
			Addresses: addrs,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, nil, mapErr(err)
	}

	var rawMissing string
	err = s.db.QueryRowContext(ctx, `SELECT missing FROM edge_egress_missing WHERE edge_id = ?`, edgeID).Scan(&rawMissing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, mapErr(err)
	}
	return assignments, splitCSV(rawMissing), nil
}

// PutEdgeEgress atomically replaces every egress address assignment on edgeID. An unknown
// tenant returns ErrNotFound and a duplicate tenant in assignments returns ErrConflict.
func (s *Store) PutEdgeEgress(ctx context.Context, edgeID string, assignments []api.EgressAssignment) error {
	return mapErr(s.tx(ctx, func(tx *txh) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM edge_egress WHERE edge_id = ?`, edgeID); err != nil {
			return err
		}
		for _, a := range assignments {
			if _, err := tx.ExecContext(ctx, `INSERT INTO edge_egress(edge_id, tenant_id, addresses) VALUES (?, ?, ?)`,
				edgeID, a.TenantID, strings.Join(a.Addresses, ",")); err != nil {
				return err
			}
		}
		return nil
	}))
}

// SetEdgeEgressMissing replaces the last reported list of assigned egress addresses that
// edgeID did not find on its host network interfaces. An empty slice clears the report.
func (s *Store) SetEdgeEgressMissing(ctx context.Context, edgeID string, missing []string, at time.Time) error {
	if at.IsZero() {
		at = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO edge_egress_missing(edge_id, missing, reported_at) VALUES (?, ?, ?)
		ON CONFLICT(edge_id) DO UPDATE SET missing = excluded.missing, reported_at = excluded.reported_at`,
		edgeID, strings.Join(missing, ","), at.Unix())
	return mapErr(err)
}

// ListTenantEgress returns edgeID -> dedicated egress addresses for tenantID across all
// Edges where the tenant has an assignment.
func (s *Store) ListTenantEgress(ctx context.Context, tenantID string) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT edge_id, addresses FROM edge_egress WHERE tenant_id = ? ORDER BY edge_id`, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()

	out := map[string][]string{}
	for rows.Next() {
		var edgeID, raw string
		if err := rows.Scan(&edgeID, &raw); err != nil {
			return nil, mapErr(err)
		}
		addrs := splitCSV(raw)
		if addrs == nil {
			addrs = []string{}
		}
		out[edgeID] = addrs
	}
	return out, mapErr(rows.Err())
}
