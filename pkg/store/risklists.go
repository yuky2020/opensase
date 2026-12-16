package store

import (
	"context"
	"time"
)

// RiskList is one downloaded risk list (newly registered domains of a day, or the popular
// sites list): domain hashes as in pkg/categories, sorted and unique.
type RiskList struct {
	Name      string // "nrd" or "popular"
	Day       string // YYYY-MM-DD
	Hashes    []uint64
	FetchedAt time.Time
}

// PutRiskList creates or replaces the list of a name and day.
func (s *Store) PutRiskList(ctx context.Context, l RiskList) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO risk_lists(name, day, hashes, count, fetched_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name, day) DO UPDATE SET hashes = excluded.hashes, count = excluded.count, fetched_at = excluded.fetched_at`,
		l.Name, l.Day, packHashes(l.Hashes), len(l.Hashes), l.FetchedAt.Unix())
	return err
}

// RiskListDays returns the days stored for name, oldest first.
func (s *Store) RiskListDays(ctx context.Context, name string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT day FROM risk_lists WHERE name = ? ORDER BY day`, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RiskLists returns the lists of name from day since on (all when since is ""), oldest first.
func (s *Store) RiskLists(ctx context.Context, name, since string) ([]RiskList, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT day, hashes, fetched_at FROM risk_lists WHERE name = ? AND day >= ? ORDER BY day`, name, since)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RiskList
	for rows.Next() {
		l := RiskList{Name: name}
		var raw []byte
		var at int64
		if err := rows.Scan(&l.Day, &raw, &at); err != nil {
			return nil, err
		}
		if l.Hashes, err = unpackHashes(raw); err != nil {
			return nil, err
		}
		l.FetchedAt = time.Unix(at, 0)
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneRiskLists deletes the lists of name older than day before.
func (s *Store) PruneRiskLists(ctx context.Context, name, before string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM risk_lists WHERE name = ? AND day < ?`, name, before)
	return err
}
