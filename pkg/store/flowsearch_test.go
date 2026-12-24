package store

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func searchFlow(device, domain, rule string, action policy.Action, at time.Time) api.FlowRecord {
	return api.FlowRecord{
		Start: at.UTC(), DeviceID: device, Where: "edge",
		Flow:     policy.Flow{Domain: domain, DstIP: "192.0.2.1", DstPort: 443, Protocol: "tcp"},
		Decision: policy.Decision{Action: action, RuleID: rule, Layer: "web"},
	}
}

func seedSearch(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	for _, tn := range []string{"acme", "other"} {
		if err := s.CreateTenant(ctx, Tenant{ID: tn, Name: tn}); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []User{{ID: "u1", TenantID: "acme", Email: "1@acme"}, {ID: "u2", TenantID: "acme", Email: "2@acme"}, {ID: "o1", TenantID: "other", Email: "1@other"}} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	for i, d := range [][3]string{{"d1", "acme", "u1"}, {"d2", "acme", "u1"}, {"d3", "acme", "u2"}, {"x1", "other", "o1"}} {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO devices(id, tenant_id, user_id, name, platform, cert_serial, revoked, created_at, tunnel_offset) VALUES (?, ?, ?, 'd', 'linux', ?, 0, 1, ?)`,
			d[0], d[1], d[2], fmt.Sprint(i), i+10); err != nil {
			t.Fatal(err)
		}
	}
}

// allPages reads every page of a search.
func allPages(t *testing.T, s *Store, tenant string, f FlowFilter) []api.FlowRecord {
	t.Helper()
	var out []api.FlowRecord
	var cur *FlowCursor
	for {
		p, err := s.SearchFlows(context.Background(), tenant, f, cur)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Records) > FlowPageSize || p.Next != nil && len(p.Records) != FlowPageSize {
			t.Fatalf("page of %d records, next %v", len(p.Records), p.Next)
		}
		out = append(out, p.Records...)
		if p.Next == nil {
			return out
		}
		cur = p.Next
	}
}

func key(r api.FlowRecord) string {
	return fmt.Sprintf("%d %s %s %s %d", r.Start.Unix(), r.DeviceID, r.Flow.Domain, r.Decision.RuleID, r.BytesIn)
}

// The search must agree with a plain filter over the same records, for every combination of
// filters, on SQLite and PostgreSQL.
func TestSearchFlowsMatchesPlainFilter(t *testing.T) {
	s := open(t)
	seedSearch(t, s)
	ctx := context.Background()
	rnd := rand.New(rand.NewPCG(1, 2))
	base := time.Unix(1_790_000_000, 0)
	domains := []string{"example.com", "www.example.com", "a.b.example.com", "example.com.evil.net", "notexample.com", "example-x.com", "exa.com", "EXAMPLE.org.", "", "xn--bcher-kva.example"}
	rules := []string{"", "r1", "dlp:card", "malware:x", "url:9", "cat:games", "safesearch:g", "saas:drive", "dns:saas:drive", "web:quic", "mcp:s"}
	owner := map[string]string{"d1": "u1", "d2": "u1", "d3": "u2"}
	var all []api.FlowRecord
	for i := range 900 {
		act := policy.ActionAllow
		if rnd.IntN(4) == 0 {
			act = policy.ActionBlock
		}
		r := searchFlow([]string{"d1", "d2", "d3"}[rnd.IntN(3)], domains[rnd.IntN(len(domains))], rules[rnd.IntN(len(rules))], act,
			base.Add(time.Duration(rnd.IntN(200))*time.Second)) // many records share a second
		r.BytesIn = uint64(i)
		all = append(all, r)
	}
	if err := s.InsertFlows(ctx, "acme", all); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFlows(ctx, "other", []api.FlowRecord{searchFlow("x1", "www.example.com", "dlp:x", policy.ActionBlock, base)}); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	for _, dev := range []string{"", "d1", "x1"} {
		for _, user := range []string{"", "u1", "o1"} {
			for _, dom := range []string{"", "example.com", "Example.ORG", "com", "missing.test", "bad name"} {
				for _, bl := range []*bool{nil, &yes, &no} {
					for _, kind := range []string{"", api.FlowKindAny, api.FlowKindSaaS, api.FlowKindInspection} {
						for _, period := range []bool{false, true} {
							f := FlowFilter{DeviceID: dev, UserID: user, Domain: dom, Blocked: bl, Kind: kind}
							if period {
								f.Since, f.Until = base.Add(50*time.Second), base.Add(150*time.Second)
							}
							var want []string
							for _, r := range all {
								d := "." + strings.TrimSuffix(strings.ToLower(r.Flow.Domain), ".")
								k := flowKind(&r)
								if dev != "" && r.DeviceID != dev || user != "" && owner[r.DeviceID] != user ||
									dom != "" && !strings.HasSuffix(d, "."+strings.ToLower(dom)) ||
									bl != nil && *bl != (r.Decision.Action == policy.ActionBlock) ||
									kind == api.FlowKindAny && k == "" || kind != "" && kind != api.FlowKindAny && k != kind ||
									period && (r.Start.Before(f.Since) || !r.Start.Before(f.Until)) {
									continue
								}
								want = append(want, key(r))
							}
							recs := allPages(t, s, "acme", f)
							if !slices.IsSortedFunc(recs, func(a, b api.FlowRecord) int { return b.Start.Compare(a.Start) }) {
								t.Fatalf("%+v: not newest first", f)
							}
							var got []string
							for _, r := range recs {
								got = append(got, key(r))
							}
							slices.Sort(got)
							slices.Sort(want)
							if !slices.Equal(got, want) {
								t.Fatalf("%+v blocked=%v: %d records, want %d", f, bl, len(got), len(want))
							}
							if bl != nil || kind != "" {
								continue
							}
							c, err := s.CountFlows(ctx, "acme", f)
							if err != nil {
								t.Fatal(err)
							}
							var blocked int64
							kinds := map[string]int64{}
							for _, r := range recs {
								if r.Decision.Action == policy.ActionBlock {
									blocked++
								}
								if k := flowKind(&r); k != "" {
									kinds[k]++
								}
							}
							if c.Blocked != blocked || !maps.Equal(c.Kinds, kinds) || !c.CompleteFrom.IsZero() {
								t.Fatalf("%+v: counts %+v, want %d %v", f, c, blocked, kinds)
							}
						}
					}
				}
			}
		}
	}
	if got := allPages(t, s, "other", FlowFilter{Domain: "example.com"}); len(got) != 1 || got[0].DeviceID != "x1" {
		t.Fatalf("other tenant: %v", got)
	}
}

// Records that arrive between two pages must not repeat or hide the others.
func TestSearchFlowsPagesWhileWriting(t *testing.T) {
	s := open(t)
	seedSearch(t, s)
	ctx := context.Background()
	base := time.Unix(1_790_000_000, 0)
	var recs []api.FlowRecord
	for i := range 250 {
		r := searchFlow("d1", "example.com", "", policy.ActionAllow, base.Add(time.Duration(i/90)*time.Second))
		r.BytesIn = uint64(i)
		recs = append(recs, r)
	}
	if err := s.InsertFlows(ctx, "acme", recs); err != nil {
		t.Fatal(err)
	}
	seen := map[uint64]int{}
	var cur *FlowCursor
	for {
		p, err := s.SearchFlows(ctx, "acme", FlowFilter{}, cur)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Records {
			seen[r.BytesIn]++
		}
		if p.Next == nil {
			break
		}
		cur = p.Next
		late := searchFlow("d1", "example.com", "", policy.ActionAllow, base.Add(time.Hour))
		late.BytesIn = 1000
		if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{late}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range uint64(250) {
		if seen[i] != 1 {
			t.Fatalf("record %d seen %d times", i, seen[i])
		}
	}
	if seen[1000] != 0 {
		t.Fatal("a new record appeared in an older page")
	}
}

// Records without the search columns (an older version wrote them) are found once indexed;
// until then the search says from when it is complete.
func TestIndexFlows(t *testing.T) {
	s := open(t)
	seedSearch(t, s)
	ctx := context.Background()
	base := time.Unix(1_790_000_000, 0)
	for i := range 5 {
		at := base.Add(time.Duration(i) * time.Minute)
		for _, x := range [][2]string{{"acme", "d1"}, {"other", "x1"}} {
			if err := s.InsertFlows(ctx, x[0], []api.FlowRecord{searchFlow(x[1], "www.example.com", "dlp:x", policy.ActionBlock, at)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE flows SET domain_rev = NULL, blocked = 0, kind = ''`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO flows(tenant_id, device_id, where_, start, record) VALUES ('acme', 'd1', 'edge', ?, 'not json')`, base.Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	f := FlowFilter{Domain: "example.com", Since: base, Until: base.Add(time.Hour)}
	check := func(records int, complete time.Time) {
		t.Helper()
		p, err := s.SearchFlows(ctx, "acme", f, nil)
		if err != nil || len(p.Records) != records || !p.CompleteFrom.Equal(complete) {
			t.Fatalf("%d records, complete from %v, %v; want %d, %v", len(p.Records), p.CompleteFrom, err, records, complete)
		}
		c, err := s.CountFlows(ctx, "acme", f)
		if err != nil || c.Blocked != int64(records) || c.Kinds[api.FlowKindDLP] != int64(records) || !c.CompleteFrom.Equal(complete) {
			t.Fatalf("counts %+v, %v", c, err)
		}
	}
	index := func(want int) {
		t.Helper()
		if n, err := s.IndexFlows(ctx, 2); err != nil || n != want {
			t.Fatalf("indexed %d, %v; want %d", n, err, want)
		}
	}
	check(0, base.Add(4*time.Minute+time.Second))
	// A search that needs no indexed column misses nothing.
	if p, err := s.SearchFlows(ctx, "acme", FlowFilter{DeviceID: "d1", Since: base}, nil); err != nil || len(p.Records) != 5 || !p.CompleteFrom.IsZero() {
		t.Fatalf("by device: %d records, complete from %v, %v", len(p.Records), p.CompleteFrom, err)
	}
	index(2)
	check(2, base.Add(2*time.Minute+time.Second))
	index(2)
	index(2) // the last one of the period, and the unreadable record
	check(5, time.Time{})
	index(2)
	index(2)
	index(1)
	index(0)
	if got := allPages(t, s, "other", FlowFilter{Kind: api.FlowKindDLP}); len(got) != 5 {
		t.Fatalf("other tenant: %d records", len(got))
	}
}

// The domain comes from devices: no value may make the insert of a batch fail.
func TestInsertFlowsHostileDomains(t *testing.T) {
	s := open(t)
	seedSearch(t, s)
	ctx := context.Background()
	at := time.Unix(1_790_000_000, 0)
	var recs []api.FlowRecord
	for _, d := range []string{"a\x00b.com", "\xff\xfe.com", "..", ".", "a..b", strings.Repeat("a", 5000), "è.com", "a/b.com", "%_.com", "'; DROP TABLE flows;--"} {
		recs = append(recs, searchFlow("d1", d, "", policy.ActionAllow, at))
	}
	if err := s.InsertFlows(ctx, "acme", recs); err != nil {
		t.Fatal(err)
	}
	if got := allPages(t, s, "acme", FlowFilter{}); len(got) != len(recs) {
		t.Fatalf("%d records, want %d", len(got), len(recs))
	}
	if got := allPages(t, s, "acme", FlowFilter{Domain: "com"}); len(got) != 1 || got[0].Flow.Domain != "%_.com" {
		t.Fatalf("under com: %v", got)
	}
}

func TestReverseDomain(t *testing.T) {
	for in, want := range map[string]string{
		"": "", ".": "", "com": "com.", "WWW.Example.com": "com.example.www.", "example.com.": "com.example.",
		"a..b": "", "a b.com": "", "a/b": "", strings.Repeat("a", 254): "", strings.Repeat("a", 253): strings.Repeat("a", 253) + ".",
	} {
		if got := reverseDomain(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A search on a SQLite file has connections of its own: it works while a write transaction
// holds the only connection of the devices, and it cannot write.
func TestSearchFlowsApartFromWriter(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	seedSearch(t, s)
	if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{searchFlow("d1", "example.com", "", policy.ActionAllow, time.Unix(1_790_000_000, 0))}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if p, err := s.SearchFlows(sctx, "acme", FlowFilter{Domain: "example.com"}, nil); err != nil || len(p.Records) != 1 {
		t.Fatalf("%d records, %v", len(p.Records), err)
	}
	if _, err := s.search.ExecContext(sctx, `DELETE FROM flows`); err == nil {
		t.Fatal("the search connection can write")
	}
	// With every slot taken, a search waits and gives up with its context.
	for range flowSearches {
		s.searches <- struct{}{}
	}
	wctx, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	if _, err := s.SearchFlows(wctx, "acme", FlowFilter{}, nil); err == nil {
		t.Fatal("search ran without a slot")
	}
}

// Every filter must be answered from an index: a full scan would be slow only in production.
func TestSearchFlowsUsesIndexes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	yes := true
	since := time.Unix(1_790_000_000, 0)
	for _, c := range []struct {
		f     FlowFilter
		index string
	}{
		{FlowFilter{}, "flows_time"},
		{FlowFilter{Since: since}, "flows_time"},
		{FlowFilter{DeviceID: "d", Since: since}, "flows_device"},
		{FlowFilter{UserID: "u", Since: since}, "flows_device"},
		{FlowFilter{Domain: "example.com", Since: since}, "flows_domain"},
		{FlowFilter{Domain: "example.com"}, "flows_domain"},
		{FlowFilter{Blocked: &yes, Since: since}, "flows_blocked"},
		{FlowFilter{Kind: api.FlowKindDLP, Since: since}, "flows_kind"},
	} {
		where, args, err := c.f.where("acme")
		if err != nil {
			t.Fatal(err)
		}
		rows, err := s.search.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT id FROM `+s.from(c.f)+` WHERE `+where+` ORDER BY start DESC, id DESC LIMIT 101`, args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var a, b, d int
			var line string
			if err := rows.Scan(&a, &b, &d, &line); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, line)
		}
		_ = rows.Close()
		if p := strings.Join(plan, "; "); !strings.Contains(p, "SEARCH flows USING") || !strings.Contains(p, "INDEX "+c.index+" (") {
			t.Errorf("%+v: want %s, plan: %s", c.f, c.index, p)
		}
	}
}
