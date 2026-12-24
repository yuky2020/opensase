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
	"github.com/yuky2020/opensase/pkg/policy"
)

// Event search (ADR-0070): filtered pages and counts over every stored flow record.

const (
	// FlowPageSize is the number of records in one page of SearchFlows.
	FlowPageSize = 100
	// flowSearches bounds the searches that run at once, so that they never take every
	// connection from the devices.
	flowSearches = 4
	// maxDomainRev is the longest indexed name. A DNS name has at most 253 bytes.
	maxDomainRev = 254
)

// FlowFilter selects flow records of a tenant. A zero field does not filter.
type FlowFilter struct {
	Since    time.Time // inclusive
	Until    time.Time // exclusive
	DeviceID string
	UserID   string // the devices of this user
	Domain   string // this domain and its subdomains
	Blocked  *bool
	Kind     string // an api.FlowKind* value; api.FlowKindAny selects every security event
}

// FlowCursor is the position after the last record of a page: its start time and row ID.
type FlowCursor struct {
	Start int64
	ID    int64
}

// FlowPage is one page of a search, newest first.
type FlowPage struct {
	Records []api.FlowRecord
	Next    *FlowCursor // nil on the last page
	// CompleteFrom is set while older records are not indexed yet and the search could miss
	// some of them: it misses nothing that started at this time or later.
	CompleteFrom time.Time
}

// FlowCounts are the counts of a search.
type FlowCounts struct {
	Blocked      int64
	Kinds        map[string]int64 // api.FlowKind* -> records, kinds without records left out
	CompleteFrom time.Time        // as in FlowPage
}

// flowKind returns the kind of security event of a record, "" for an ordinary flow.
func flowKind(r *api.FlowRecord) string {
	id := r.Decision.RuleID
	for _, k := range []struct{ prefix, kind string }{
		{"dlp:", api.FlowKindDLP},
		{"malware:", api.FlowKindMalware},
		{"url:", api.FlowKindURL},
		{"cat:", api.FlowKindCategory},
		{"safesearch:", api.FlowKindSafeSearch},
		{"saas:", api.FlowKindSaaS},
		{"dns:saas:", api.FlowKindSaaS},
		{"web:", api.FlowKindInspection},
	} {
		if strings.HasPrefix(id, k.prefix) {
			return k.kind
		}
	}
	return ""
}

// reverseDomain turns "www.example.com" into "com.example.www.". The name comes from devices:
// one that cannot be a host name gives "", which no search finds.
func reverseDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if d == "" || len(d) >= maxDomainRev {
		return ""
	}
	for i := range len(d) {
		if d[i] <= ' ' || d[i] >= 0x7f || d[i] == '/' {
			return ""
		}
	}
	labels := strings.Split(d, ".")
	var b strings.Builder
	b.Grow(len(d) + 1)
	for i := len(labels) - 1; i >= 0; i-- {
		if labels[i] == "" {
			return ""
		}
		b.WriteString(labels[i])
		b.WriteByte('.')
	}
	return b.String()
}

// flowIndexValues returns the search columns of a record: domain_rev, blocked and kind.
func flowIndexValues(r *api.FlowRecord) (rev string, blocked int, kind string) {
	if r.Decision.Action == policy.ActionBlock {
		blocked = 1
	}
	return reverseDomain(r.Flow.Domain), blocked, flowKind(r)
}

// errNoMatch means that no record can match a filter.
var errNoMatch = errors.New("store: no record can match")

// where returns the conditions of f. The conditions on blocked, kind and domain_rev are
// written as in the partial indexes, so that both engines can use them.
func (f FlowFilter) where(tenantID string) (string, []any, error) {
	q, args := `tenant_id = ?`, []any{tenantID}
	if !f.Since.IsZero() {
		q, args = q+` AND start >= ?`, append(args, f.Since.Unix())
	}
	if !f.Until.IsZero() {
		q, args = q+` AND start < ?`, append(args, f.Until.Unix())
	}
	if f.DeviceID != "" {
		q, args = q+` AND device_id = ?`, append(args, f.DeviceID)
	}
	if f.UserID != "" {
		q, args = q+` AND device_id IN (SELECT id FROM devices WHERE tenant_id = ? AND user_id = ?)`, append(args, tenantID, f.UserID)
	}
	if f.Domain != "" {
		rev := reverseDomain(f.Domain)
		if rev == "" {
			return "", nil, errNoMatch
		}
		// '/' follows '.', so the range holds rev itself and every name that continues it.
		q, args = q+` AND domain_rev <> '' AND domain_rev >= ? AND domain_rev < ?`, append(args, rev, rev[:len(rev)-1]+"/")
	}
	if f.Blocked != nil {
		if *f.Blocked {
			q += ` AND blocked = 1`
		} else {
			q += ` AND blocked = 0`
		}
	}
	switch f.Kind {
	case "":
	case api.FlowKindAny:
		q += ` AND kind <> ''`
	default:
		q, args = q+` AND kind <> '' AND kind = ?`, append(args, f.Kind)
	}
	return q, args, nil
}

// from names the table and, on SQLite, the index to read. SQLite has no statistics on the
// tables (nothing runs ANALYZE), and without them it can read the whole period for a rare
// domain. PostgreSQL chooses by itself.
func (s *Store) from(f FlowFilter) string {
	if s.db.pg {
		return `flows`
	}
	idx := "flows_time"
	switch {
	case f.DeviceID != "" || f.UserID != "":
		idx = "flows_device"
	case f.Kind != "":
		idx = "flows_kind"
	case f.Domain != "":
		idx = "flows_domain"
	case f.Blocked != nil && *f.Blocked:
		idx = "flows_blocked"
	}
	return `flows INDEXED BY ` + idx
}

// indexed reports whether f uses a column that IndexFlows fills.
func (f FlowFilter) indexed() bool { return f.Domain != "" || f.Blocked != nil || f.Kind != "" }

// beginSearch waits for one of the search slots. The caller calls the returned function when
// its rows are read.
func (s *Store) beginSearch(ctx context.Context) (func(), error) {
	select {
	case s.searches <- struct{}{}:
		return func() { <-s.searches }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SearchFlows returns the page of records of a tenant that match f after the cursor (nil: the
// first page), newest first. The caller bounds its duration with ctx.
func (s *Store) SearchFlows(ctx context.Context, tenantID string, f FlowFilter, after *FlowCursor) (FlowPage, error) {
	out := FlowPage{Records: []api.FlowRecord{}}
	where, args, err := f.where(tenantID)
	if errors.Is(err, errNoMatch) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if after != nil {
		where += ` AND start <= ? AND (start < ? OR id < ?)`
		args = append(args, after.Start, after.Start, after.ID)
	}
	done, err := s.beginSearch(ctx)
	if err != nil {
		return out, err
	}
	defer done()
	// Read before the rows, so that a row indexed in between is not reported as complete.
	if f.indexed() {
		if out.CompleteFrom, err = s.flowsCompleteFrom(ctx, tenantID, f); err != nil {
			return out, err
		}
	}
	// The inner query reads and sorts index entries, not whole records.
	rows, err := s.search.QueryContext(ctx, `SELECT id, start, record, alert FROM flows WHERE id IN (
		SELECT id FROM `+s.from(f)+` WHERE `+where+` ORDER BY start DESC, id DESC LIMIT ?) ORDER BY start DESC, id DESC`,
		append(args, FlowPageSize+1)...)
	if err != nil {
		return out, err
	}
	defer func() { _ = rows.Close() }()
	var last FlowCursor
	for rows.Next() {
		if len(out.Records) == FlowPageSize {
			out.Next = &last
			break
		}
		var raw string
		var alert sql.NullString
		if err := rows.Scan(&last.ID, &last.Start, &raw, &alert); err != nil {
			return out, err
		}
		r, err := decodeFlow(raw, alert)
		if err != nil {
			return out, err
		}
		out.Records = append(out.Records, r)
	}
	return out, rows.Err()
}

// CountFlows counts the blocked records and the security events among the records that match
// f. The caller bounds its duration with ctx.
func (s *Store) CountFlows(ctx context.Context, tenantID string, f FlowFilter) (FlowCounts, error) {
	out := FlowCounts{Kinds: map[string]int64{}}
	where, args, err := f.where(tenantID)
	if errors.Is(err, errNoMatch) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	done, err := s.beginSearch(ctx)
	if err != nil {
		return out, err
	}
	defer done()
	if out.CompleteFrom, err = s.flowsCompleteFrom(ctx, tenantID, f); err != nil {
		return out, err
	}
	blocked := true
	bf, kf := f, f
	bf.Blocked, kf.Kind = &blocked, api.FlowKindAny
	if err := s.search.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+s.from(bf)+` WHERE `+where+` AND blocked = 1`, args...).Scan(&out.Blocked); err != nil {
		return out, err
	}
	rows, err := s.search.QueryContext(ctx, `SELECT kind, COUNT(*) FROM `+s.from(kf)+` WHERE `+where+` AND kind <> '' GROUP BY kind`, args...)
	if err != nil {
		return out, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return out, err
		}
		out.Kinds[k] = n
	}
	return out, rows.Err()
}

// flowsCompleteFrom returns the time from which every record in the period of f is indexed,
// or zero if all of them are.
func (s *Store) flowsCompleteFrom(ctx context.Context, tenantID string, f FlowFilter) (time.Time, error) {
	where, args, err := FlowFilter{Since: f.Since, Until: f.Until}.where(tenantID)
	if err != nil {
		return time.Time{}, err
	}
	var start sql.NullInt64
	err = s.search.QueryRowContext(ctx, `SELECT MAX(start) FROM flows WHERE `+where+` AND domain_rev IS NULL`, args...).Scan(&start)
	if err != nil || !start.Valid {
		return time.Time{}, err
	}
	return time.Unix(start.Int64+1, 0).UTC(), nil
}

// IndexFlows fills the search columns of up to limit records that do not have them: those
// stored before migration 0044 or by an older replica during an upgrade. It takes the newest
// records of a tenant first and returns how many it indexed, 0 when none is left.
func (s *Store) IndexFlows(ctx context.Context, limit int) (int, error) {
	var tenant string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM tenants WHERE EXISTS (
		SELECT 1 FROM flows WHERE flows.tenant_id = tenants.id AND domain_rev IS NULL) ORDER BY id LIMIT 1`).Scan(&tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	err = s.tx(ctx, func(tx *txh) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, record FROM flows WHERE tenant_id = ? AND domain_rev IS NULL ORDER BY start DESC LIMIT ?`, tenant, limit)
		if err != nil {
			return err
		}
		type row struct {
			id  int64
			rec api.FlowRecord
		}
		var todo []row
		for rows.Next() {
			var r row
			var raw string
			if err := rows.Scan(&r.id, &raw); err != nil {
				_ = rows.Close()
				return err
			}
			// An unreadable record gets empty values, so that it does not stop the others.
			if json.Unmarshal([]byte(raw), &r.rec) != nil {
				r.rec = api.FlowRecord{}
			}
			todo = append(todo, r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		st, err := tx.PrepareContext(ctx, `UPDATE flows SET domain_rev = ?, blocked = ?, kind = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		for _, r := range todo {
			rev, blocked, kind := flowIndexValues(&r.rec)
			if _, err := st.ExecContext(ctx, rev, blocked, kind, r.id); err != nil {
				return err
			}
		}
		n = len(todo)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: index flows: %w", err)
	}
	return n, nil
}

// decodeFlow decodes the record and alert columns of a flow.
func decodeFlow(raw string, alert sql.NullString) (api.FlowRecord, error) {
	var r api.FlowRecord
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, fmt.Errorf("store: decode flow: %w", err)
	}
	if r.Alert == nil && alert.Valid && alert.String != "" {
		var a api.FlowAlert
		if err := json.Unmarshal([]byte(alert.String), &a); err != nil {
			return r, fmt.Errorf("store: decode flow alert: %w", err)
		}
		r.Alert = &a
	}
	return r, nil
}
