package controlplane

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

// Event search (ADR-0070).

const (
	flowSearchTimeout  = 5 * time.Second
	flowSearchPerAdmin = 4 // searches one admin credential may run at once
	// flowSearchAuditEvery is how long an audited search covers the next ones by the same admin
	// for the same person or device and no longer period: more pages, refreshes, counts.
	flowSearchAuditEvery = 10 * time.Minute

	flowIndexBatch = 500                    // records indexed per transaction
	flowIndexPause = 100 * time.Millisecond // between transactions, for the other writers
	flowIndexEvery = 10 * time.Minute       // checks for records of an older replica
)

// flowSearches is the state of the event search of this replica.
type flowSearches struct {
	mu      sync.Mutex
	running map[string]int // admin actor -> searches running
	audited map[flowSubject]auditedPeriod
}

// flowSubject is whose events an admin searches.
type flowSubject struct{ actor, tenant, device, user string }

// auditedPeriod is the period of the last audited search, in Unix seconds.
type auditedPeriod struct {
	since, until int64
	at           time.Time
}

func newFlowSearches() *flowSearches {
	return &flowSearches{running: map[string]int{}, audited: map[flowSubject]auditedPeriod{}}
}

// begin takes a search slot of actor; the caller calls end if it is granted.
func (f *flowSearches) begin(actor string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running[actor] >= flowSearchPerAdmin {
		return false
	}
	f.running[actor]++
	return true
}

func (f *flowSearches) end(actor string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running[actor]--; f.running[actor] <= 0 {
		delete(f.running, actor)
	}
}

func (f *flowSearches) covered(sub flowSubject, p auditedPeriod) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	last, ok := f.audited[sub]
	return ok && p.at.Sub(last.at) < flowSearchAuditEvery && p.since >= last.since && p.until <= last.until
}

func (f *flowSearches) setAudited(sub flowSubject, p auditedPeriod) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audited[sub] = p
}

// prune forgets the audited searches that no longer cover new ones.
func (f *flowSearches) prune(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, p := range f.audited {
		if now.Sub(p.at) >= flowSearchAuditEvery {
			delete(f.audited, k)
		}
	}
}

// parseFlowFilter reads the filter parameters. Any parameter outside allowed is an error, so
// that a misspelled filter never returns more than was asked.
func parseFlowFilter(q url.Values, allowed ...string) (store.FlowFilter, error) {
	var f store.FlowFilter
	known := map[string]bool{"since": true, "until": true, "device": true, "user": true, "domain": true}
	for _, a := range allowed {
		known[a] = true
	}
	for k, v := range q {
		if !known[k] {
			return f, fmt.Errorf("unknown parameter %q", k)
		}
		if len(v) > 1 {
			return f, fmt.Errorf("parameter %q is repeated", k)
		}
	}
	for _, p := range []struct {
		name string
		to   *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		v := q.Get(p.name)
		if v == "" {
			continue
		}
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil || sec <= 0 || sec > math.MaxInt32*8 {
			return f, fmt.Errorf("%s must be a time in Unix seconds", p.name)
		}
		*p.to = time.Unix(sec, 0)
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && !f.Since.Before(f.Until) {
		return f, errors.New("since must be before until")
	}
	f.DeviceID, f.UserID = q.Get("device"), q.Get("user")
	if d := strings.TrimSpace(q.Get("domain")); d != "" {
		d = strings.Trim(strings.TrimPrefix(d, "*."), ".")
		ascii, err := idna.Punycode.ToASCII(strings.ToLower(d))
		if err != nil || ascii == "" || len(ascii) > maxDomainLen || strings.ContainsAny(ascii, " /:*") {
			return f, errors.New("domain must be a host name, without a scheme or a path")
		}
		f.Domain = ascii
	}
	switch v := q.Get("blocked"); v {
	case "":
	case "true", "false":
		b := v == "true"
		f.Blocked = &b
	default:
		return f, errors.New("blocked must be true or false")
	}
	switch f.Kind = q.Get("kind"); f.Kind {
	case "", api.FlowKindAny, api.FlowKindDLP, api.FlowKindMalware, api.FlowKindURL, api.FlowKindCategory,
		api.FlowKindSafeSearch, api.FlowKindSaaS, api.FlowKindInspection:
	default:
		return f, errors.New("unknown kind")
	}
	return f, nil
}

// parseFlowCursor reads the "after" parameter, "<start>-<id>" as in FlowPage.Next.
func parseFlowCursor(v string) (*store.FlowCursor, error) {
	if v == "" {
		return nil, nil
	}
	a, b, ok := strings.Cut(v, "-")
	start, err1 := strconv.ParseInt(a, 10, 64)
	id, err2 := strconv.ParseInt(b, 10, 64)
	if !ok || err1 != nil || err2 != nil || id <= 0 {
		return nil, errors.New("after is not a page of this search")
	}
	return &store.FlowCursor{Start: start, ID: id}, nil
}

func (s *Server) handleSearchFlows(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := parseFlowFilter(q, "blocked", "kind", "after")
	var after *store.FlowCursor
	if err == nil {
		after, err = parseFlowCursor(q.Get("after"))
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.runFlowSearch(w, r, f, func(ctx context.Context, tenant string) (any, error) {
		p, err := s.cfg.Store.SearchFlows(ctx, tenant, f, after)
		out := api.FlowPage{Records: p.Records, CompleteFrom: p.CompleteFrom}
		if p.Next != nil {
			out.Next = fmt.Sprintf("%d-%d", p.Next.Start, p.Next.ID)
		}
		return out, err
	})
}

func (s *Server) handleCountFlows(w http.ResponseWriter, r *http.Request) {
	f, err := parseFlowFilter(r.URL.Query())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.runFlowSearch(w, r, f, func(ctx context.Context, tenant string) (any, error) {
		c, err := s.cfg.Store.CountFlows(ctx, tenant, f)
		return api.FlowCounts{Blocked: c.Blocked, Kinds: c.Kinds, CompleteFrom: c.CompleteFrom}, err
	})
}

// runFlowSearch runs one search within the limits and answers with its result. The result of
// a search about a person or a device is sent only once its audit entry is stored.
func (s *Server) runFlowSearch(w http.ResponseWriter, r *http.Request, f store.FlowFilter, search func(context.Context, string) (any, error)) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	if f.DeviceID != "" {
		d, err := s.cfg.Store.GetDevice(r.Context(), f.DeviceID)
		if errors.Is(err, store.ErrNotFound) || err == nil && d.TenantID != t {
			writeErr(w, http.StatusNotFound, "unknown device")
			return
		}
		if err != nil {
			s.internalErr(w, r, "get device", err)
			return
		}
	}
	if f.UserID != "" {
		if _, err := s.cfg.Store.GetUser(r.Context(), t, f.UserID); errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown user")
			return
		} else if err != nil {
			s.internalErr(w, r, "get user", err)
			return
		}
	}
	actor := adminFrom(r).actor()
	if !s.flowSearch.begin(actor) {
		w.Header().Set("Retry-After", "2")
		writeErr(w, http.StatusTooManyRequests, "too many searches at once; retry in a moment")
		return
	}
	defer s.flowSearch.end(actor)
	ctx, cancel := context.WithTimeout(r.Context(), flowSearchTimeout)
	defer cancel()
	out, err := search(ctx, t)
	if err != nil {
		if r.Context().Err() == nil && ctx.Err() != nil {
			writeErr(w, http.StatusUnprocessableEntity, "the search took too long; choose a shorter period or add a filter")
			return
		}
		s.internalErr(w, r, "search flows", err)
		return
	}
	if err := s.auditFlowSearch(r, t, f); err != nil {
		s.internalErr(w, r, "audit flow search", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// auditFlowSearch records who searched the events of which person or device, and for which
// period. The domain is left out: it would put browsing habits in the audit log.
func (s *Server) auditFlowSearch(r *http.Request, tenant string, f store.FlowFilter) error {
	if f.DeviceID == "" && f.UserID == "" {
		return nil
	}
	now := s.now()
	sub := flowSubject{actor: adminFrom(r).actor(), tenant: tenant, device: f.DeviceID, user: f.UserID}
	p := auditedPeriod{since: 0, until: math.MaxInt64, at: now}
	q := url.Values{}
	if f.DeviceID != "" {
		q.Set("device", f.DeviceID)
	}
	if f.UserID != "" {
		q.Set("user", f.UserID)
	}
	if !f.Since.IsZero() {
		p.since = f.Since.Unix()
		q.Set("since", f.Since.UTC().Format(time.RFC3339))
	}
	if !f.Until.IsZero() {
		p.until = f.Until.Unix()
		q.Set("until", f.Until.UTC().Format(time.RFC3339))
	}
	if s.flowSearch.covered(sub, p) {
		return nil
	}
	e := store.AuditEntry{At: now, Actor: sub.actor, TenantID: tenant, Method: r.Method, Path: r.URL.Path + "?" + q.Encode(), Status: http.StatusOK}
	if err := s.cfg.Store.AddAudit(r.Context(), e); err != nil {
		return err
	}
	s.flowSearch.setAudited(sub, p)
	return nil
}

// flowIndexLoop indexes the flow records stored by older versions, in small transactions.
func (s *Server) flowIndexLoop(ctx context.Context) {
	total := 0
	for {
		wait := flowIndexEvery
		if s.cfg.Store.IsLeader() {
			n, err := s.cfg.Store.IndexFlows(ctx, flowIndexBatch)
			switch {
			case err != nil:
				if ctx.Err() == nil {
					s.log.Warn("flow record indexing failed", "err", err)
				}
			case n > 0:
				total, wait = total+n, flowIndexPause
			case total > 0:
				s.log.Info("older flow records indexed for search", "count", total)
				total = 0
			}
		} else {
			wait = 30 * time.Second // leadership is taken shortly after the start
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
