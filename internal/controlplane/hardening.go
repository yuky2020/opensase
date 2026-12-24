package controlplane

import (
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/saas"
	"github.com/yuky2020/opensase/pkg/store"
)

// --- certificate renewal (security review #4) ---

// handleRenew issues a new device certificate for a NEW key and atomically replaces the
// serial on record, so the presented certificate stops working on every other route.
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var req api.RenewRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	csr, err := pki.ParseCSR([]byte(req.CSRPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid CSR")
		return
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if k, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || k.Equal(leaf.PublicKey) {
		writeErr(w, http.StatusBadRequest, "renewal requires a newly generated key")
		return
	}
	ca, err := s.cfg.Authority.TenantCA(r.Context(), p.device.TenantID)
	if err != nil {
		s.internalErr(w, r, "tenant CA", err)
		return
	}
	chain, cert, err := ca.SignDeviceCSR([]byte(req.CSRPEM), p.device.TenantID, p.device.ID, pki.DeviceValidity)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "CSR rejected: device key must be ECDSA P-256")
		return
	}
	old, err := s.cfg.Store.DeviceKey(r.Context(), p.device.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalErr(w, r, "device key", err)
		return
	}
	key, err := s.checkAttestation(r.Context(), req.Attestation, csr.PublicKey, renewSubject(p.device.ID), old.InHardware())
	if err != nil {
		s.internalErr(w, r, "attestation", err)
		return
	}
	err = s.cfg.Store.RenewDeviceCert(r.Context(), p.device.ID, leaf.SerialNumber.String(), cert.SerialNumber.String(), key)
	switch {
	case errors.Is(err, store.ErrHardwareKey):
		s.log.WarnContext(r.Context(), "renewal refused: the device's key is in hardware and the new one is not verified",
			"tenant", p.device.TenantID, "device", p.device.ID, "result", keyInfo(key).KeyResult, "attestationOn", s.attest != nil)
		writeErr(w, http.StatusUnprocessableEntity, "this device needs a new key in its security hardware, with a valid attestation")
		return
	case errors.Is(err, store.ErrRevoked), errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusForbidden, "device revoked")
		return
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "certificate was renewed concurrently; use the newest certificate")
		return
	case err != nil:
		s.internalErr(w, r, "renew", err)
		return
	}
	s.log.InfoContext(r.Context(), "device certificate renewed", "tenant", p.device.TenantID, "device", p.device.ID, "notAfter", cert.NotAfter, "key", keyInfo(key).KeyProtection)
	writeJSON(w, http.StatusOK, api.RenewResponse{
		CertificatePEM: string(chain),
		CAPEM:          string(append(s.cfg.Authority.Root.CertPEM(), ca.CertPEM()...)),
	})
}

// --- edge registry and live sessions (security review #9) ---

// EdgeSessions is the body of POST /v1/edge/sessions: the devices that currently have a
// WireGuard peer on the reporting edge, and the connectors with a live broker connection.
type EdgeSessions = api.EdgeSessions

// AdminEdge is the admin view of a registered edge.
type AdminEdge = api.AdminEdge

func (s *Server) handleEdgeSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var b EdgeSessions
	if !decodeJSON(w, r, &b) {
		return
	}
	if len(b.DeviceIDs)+len(b.ConnectorIDs) > maxSessionIDs {
		writeErr(w, http.StatusRequestEntityTooLarge, "too many IDs")
		return
	}
	edge, err := s.cfg.Store.GetEdge(r.Context(), p.id.EdgeID)
	if err != nil {
		s.internalErr(w, r, "edge", err)
		return
	}
	if err := s.cfg.Store.ReportEdgeSessions(r.Context(), p.id.EdgeID, b.DeviceIDs, s.now(), edgeFlowGrace); err != nil {
		s.internalErr(w, r, "edge sessions", err)
		return
	}
	// A Private Edge already records only its tenant's devices: ReportEdgeEndpoints updates
	// only rows that ReportEdgeSessions created, so no extra tenant check is needed.
	if filtered := filterEdgeEndpoints(b.DeviceIDs, b.Endpoints); len(filtered) > 0 {
		if err := s.cfg.Store.ReportEdgeEndpoints(r.Context(), p.id.EdgeID, filtered); err != nil {
			s.internalErr(w, r, "edge endpoints", err)
			return
		}
	}
	if hs := filterHandshakes(b.DeviceIDs, b.Handshakes); len(hs) > 0 {
		if err := s.cfg.Store.ReportSessionHandshakes(r.Context(), p.id.EdgeID, hs); err != nil {
			s.internalErr(w, r, "session handshakes", err)
			return
		}
	}
	if err := s.cfg.Store.TouchConnectors(r.Context(), edge.TenantID, b.ConnectorIDs, s.now()); err != nil {
		s.internalErr(w, r, "connector last seen", err)
		return
	}
	if err := s.cfg.Store.SetEdgeEgressMissing(r.Context(), p.id.EdgeID, filterEgressMissing(b.EgressMissing), s.now()); err != nil {
		s.internalErr(w, r, "edge egress missing", err)
		return
	}
	if err := s.cfg.Store.SetEdgeIPS(r.Context(), p.id.EdgeID, filterEdgeIPS(b.IPS)); err != nil {
		s.internalErr(w, r, "edge ips", err)
		return
	}
	if err := s.cfg.Store.SetEdgeFeatures(r.Context(), p.id.EdgeID, filterEdgeFeatures(b.Features)); err != nil {
		s.internalErr(w, r, "edge features", err)
		return
	}
	reps, err := s.filterIsolationReports(r.Context(), edge, b.Isolation)
	if err != nil {
		s.internalErr(w, r, "isolation report", err)
		return
	}
	var repJSON string
	if len(reps) > 0 {
		j, _ := json.Marshal(reps)
		repJSON = string(j)
	}
	if err := s.cfg.Store.SetEdgeIsolation(r.Context(), p.id.EdgeID, repJSON); err != nil {
		s.internalErr(w, r, "edge isolation", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// filterEdgeIPS keeps only "up" or "down"; any other value becomes "" (ADR-0046).
func filterEdgeIPS(raw string) string {
	switch raw {
	case "up", "down":
		return raw
	default:
		return ""
	}
}

// filterEdgeEndpoints keeps only well-formed, usable outer UDP endpoints for devices
// included in deviceIDs, canonicalized with AddrPort.String (ADR-0034). At most
// maxSessionIDs entries are considered; the rest are dropped.
func filterEdgeEndpoints(deviceIDs []string, endpoints map[string]string) map[string]string {
	if len(deviceIDs) == 0 || len(endpoints) == 0 {
		return nil
	}
	var filtered map[string]string
	for i, id := range deviceIDs {
		if i >= maxSessionIDs {
			break
		}
		raw, ok := endpoints[id]
		if !ok {
			continue
		}
		if _, done := filtered[id]; done {
			continue
		}
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || !ap.IsValid() || ap.Port() == 0 {
			continue
		}
		addr := ap.Addr().Unmap()
		if addr.Zone() != "" || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		if filtered == nil {
			filtered = make(map[string]string, min(len(deviceIDs), len(endpoints), maxSessionIDs))
		}
		filtered[id] = netip.AddrPortFrom(addr, ap.Port()).String()
	}
	return filtered
}

// edgeDevice returns the device an edge acts for, only if it is not revoked, belongs to the
// edge's tenant when the edge is a Private Edge, and the edge reported a live session for it
// at most maxAge ago.
func (s *Server) edgeDevice(r *http.Request, edgeID, deviceID string, maxAge time.Duration) (store.Device, bool, error) {
	d, err := s.cfg.Store.GetDevice(r.Context(), deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return d, false, nil
	}
	if err != nil {
		return d, false, err
	}
	if d.Revoked {
		return d, false, nil
	}
	// A Private Edge acts only for devices of its own tenant (ADR-0014).
	e, err := s.cfg.Store.GetEdge(r.Context(), edgeID)
	if err != nil {
		return d, false, err
	}
	if e.TenantID != "" && e.TenantID != d.TenantID {
		return d, false, nil
	}
	ok, err := s.cfg.Store.EdgeHasSession(r.Context(), edgeID, deviceID, s.now().Add(-maxAge))
	return d, ok, err
}

func (s *Server) handleCreateEdge(w http.ResponseWriter, r *http.Request) {
	var e AdminEdge
	if !decodeJSON(w, r, &e) {
		return
	}
	if !pki.ValidID(e.ID) || e.Revoked || (e.TenantID != "" && !pki.ValidID(e.TenantID)) {
		writeErr(w, http.StatusBadRequest, "id (and tenantId, if set) must be valid identifiers")
		return
	}
	err := s.cfg.Store.CreateEdge(r.Context(), e.ID, e.TenantID)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "edge exists (revoked edge IDs cannot be reused)")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown tenant")
		return
	}
	if err != nil {
		s.internalErr(w, r, "create edge", err)
		return
	}
	s.wake(r.Context(), notifyEdges)
	s.log.InfoContext(r.Context(), "edge registered", "edge", e.ID, "tenant", e.TenantID)
	writeJSON(w, http.StatusCreated, AdminEdge{ID: e.ID, TenantID: e.TenantID})
}

func (s *Server) handleListEdges(w http.ResponseWriter, r *http.Request) {
	es, err := s.cfg.Store.ListEdges(r.Context())
	if err != nil {
		s.internalErr(w, r, "list edges", err)
		return
	}
	out := make([]AdminEdge, 0, len(es))
	for _, e := range es {
		out = append(out, AdminEdge{ID: e.ID, TenantID: e.TenantID, Revoked: e.Revoked, CreatedAt: e.CreatedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeEdge(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "e")
	err := s.cfg.Store.RevokeEdge(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown edge")
		return
	}
	if err != nil {
		s.internalErr(w, r, "revoke edge", err)
		return
	}
	s.wake(r.Context(), notifyEdges)
	s.log.InfoContext(r.Context(), "edge revoked", "edge", id)
	w.WriteHeader(http.StatusNoContent)
}

// --- resource limits (security reviews #8, #10) ---

// pollLimiter caps concurrent snapshot long-polls per device.
type pollLimiter struct {
	max int
	mu  sync.Mutex
	n   map[string]int
}

func newPollLimiter(limit int) *pollLimiter { return &pollLimiter{max: limit, n: map[string]int{}} }

func (l *pollLimiter) acquire(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[id] >= l.max {
		return false
	}
	l.n[id]++
	return true
}

func (l *pollLimiter) release(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[id]--; l.n[id] <= 0 {
		delete(l.n, id)
	}
}

// limitKey names the source of a request for a per-source limit: the IPv4 address of the TCP
// peer, or its IPv6 /64, since one host can use any address of its /64.
func limitKey(remote string) string {
	a := sourceAddr(remote)
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// limitEnroll caps FAILED enrollment attempts per source IP (ST-05):
// provisioning keys are high-entropy, but unlimited guessing still costs CPU (CSR checks)
// and log volume. Successful enrollments are free, so many devices behind one NAT can enroll
// at once. Over the limit: 429 with Retry-After. The source is the TCP peer (no proxy
// headers trusted). There is deliberately no global cap: a few sources could spend it and
// block every enrollment; provisioning keys carry 256 random bits, so distributed guessing is moot.
func (s *Server) limitEnroll(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := limitKey(r.RemoteAddr)
		// Counted before the attempt runs and given back unless it fails, so a burst of
		// parallel attempts cannot pass the limit.
		release, ok := s.enrollLimit.reserve(ip)
		if !ok {
			if s.enrollLimit.first("log:" + ip) {
				s.log.WarnContext(r.Context(), "enroll rate limit hit", "remote", ip)
			}
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "too many failed enrollment attempts; retry later")
			return
		}
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(sw, r)
		if sw.code < 400 || sw.code >= 500 {
			release()
		}
	})
}

// limitSignInStart caps how many browser sign-ins one source may start per minute, successful
// or not: each one stores a pending sign-in. Over the limit: 429 with Retry-After.
func (s *Server) limitSignInStart(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := limitKey(r.RemoteAddr)
		if s.signInLimit.take(ip, 1) == 0 {
			if s.signInLimit.first("log:" + ip) {
				s.log.WarnContext(r.Context(), "sign-in start limit hit", "remote", ip)
			}
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "too many sign-ins started; retry later")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the response status code.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection, so that setDeadline works on
// audited routes.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// rateLimiter is a fixed-window counter per key (device ID).
type rateLimiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu sync.Mutex
	m  map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	n     int
}

func newRateLimiter(limit int, window time.Duration, now func() time.Time) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, now: now, m: map[string]*rateWindow{}}
}

// take reserves up to n units for key and returns how many were granted.
func (l *rateLimiter) take(key string, n int) int {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.m[key]
	if !ok || now.Sub(w.start) >= l.window {
		w = &rateWindow{start: now}
		l.m[key] = w
	}
	got := min(n, l.limit-w.n)
	if got <= 0 {
		return 0
	}
	w.n += got
	return got
}

// reserve takes one unit for key. release gives it back, in the window it was taken from.
func (l *rateLimiter) reserve(key string) (release func(), ok bool) {
	if l.take(key, 1) == 0 {
		return nil, false
	}
	l.mu.Lock()
	w := l.m[key]
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if w != nil && w.n > 0 {
			w.n--
		}
	}, true
}

// first reports whether this is the first call for key in its current window.
func (l *rateLimiter) first(key string) bool { return l.take(key, l.limit) == l.limit }

// has reports whether key still has room under limit in its current window.
func (l *rateLimiter) has(key string, limit int) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.m[key]
	return !ok || now.Sub(w.start) >= l.window || w.n < limit
}

// prune forgets expired windows.
func (l *rateLimiter) prune() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, w := range l.m {
		if now.Sub(w.start) >= l.window {
			delete(l.m, k)
		}
	}
}

// maxSessionIDs bounds one POST /v1/edge/sessions body (1 MiB body limit applies too).
const maxSessionIDs = 20000

// Bounds applied to device- and edge-reported flow records.
const (
	flowPast       = 24 * time.Hour
	flowFuture     = 5 * time.Minute
	maxFlowBytes   = 1 << 40 // 1 TiB per flow
	maxDomainLen   = 253
	maxStringLen   = 256
	maxRuleIDLen   = 128
	maxDstIPLen    = 45
	maxProtoLen    = 8
	maxNetworkLen  = 16
	maxAlertSigLen = 256
	maxAlertCatLen = 128
)

func clampTime(t, lo, hi time.Time) time.Time {
	switch {
	case t.Before(lo):
		return lo
	case t.After(hi):
		return hi
	}
	return t
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// truncateUTF8 shortens s to at most maxBytes bytes without splitting a UTF-8 rune.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		end = i
	}
	return s[:end]
}

// sanitizeAlert returns a copy of a with its free-form strings capped on UTF-8 boundaries
// (ADR-0046).
func sanitizeAlert(a *api.FlowAlert) *api.FlowAlert {
	if a == nil {
		return nil
	}
	cp := *a
	cp.Signature = truncateUTF8(cp.Signature, maxAlertSigLen)
	cp.Category = truncateUTF8(cp.Category, maxAlertCatLen)
	return &cp
}

// sanitizeFlow clamps the times of a reported record to [now-24h, now+5m] (End is never
// before Start), the byte counters to 1 TiB, and the free-form strings to sane lengths.
func sanitizeFlow(rec api.FlowRecord, now time.Time) api.FlowRecord {
	lo, hi := now.Add(-flowPast), now.Add(flowFuture)
	rec.Start = clampTime(rec.Start, lo, hi)
	if !rec.End.IsZero() {
		rec.End = clampTime(rec.End, rec.Start, hi)
	}
	rec.BytesIn, rec.BytesOut = min(rec.BytesIn, maxFlowBytes), min(rec.BytesOut, maxFlowBytes)
	f := &rec.Flow
	f.Domain = truncate(f.Domain, maxDomainLen)
	f.App = truncate(f.App, maxStringLen)
	f.DstIP = truncate(f.DstIP, maxDstIPLen)
	f.SrcIP = truncate(f.SrcIP, maxDstIPLen)
	f.Protocol = truncate(f.Protocol, maxProtoLen)
	f.Network = policy.NetworkType(truncate(string(f.Network), maxNetworkLen))
	rec.Decision.RuleID = truncate(rec.Decision.RuleID, maxRuleIDLen)
	rec.Decision.Layer = truncate(rec.Decision.Layer, maxProtoLen*2)
	// SaaS discovery (ADR-0017): derived here from the hostname, never taken from the reporter.
	rec.SaaSApp = ""
	if a, ok := saas.Lookup(f.Domain); ok {
		rec.SaaSApp = a.ID
	}
	rec.Categories = nil
	rec.Country = ""
	// Alerts are only accepted from authenticated Edges on IPS records (ADR-0046); handleFlows
	// re-attaches a sanitised copy when both hold.
	rec.Alert = nil
	// Likewise the exit of a forwarded flow (ADR-0060).
	rec.Egress, rec.ForwardRule = "", ""
	// And the MCP messages, which only the Edge reads (ADR-0069).
	rec.MCP = nil
	return rec
}

// maxFlowCategories bounds the categories stored on one flow record.
const maxFlowCategories = 3

// tagCategories sets the web categories (issue #27) and destination country (ADR-0044) of a
// record from the loaded data.
func (s *Server) tagCategories(rec *api.FlowRecord) {
	if st := s.categoryState(); st != nil && rec.Flow.Domain != "" {
		rec.Categories = st.db.Match(rec.Flow.Domain, maxFlowCategories)
	}
	s.tagCountry(rec)
}

// tagCountry sets rec.Country from the loaded geo data, always overwriting any value sent by
// a device or Edge (ADR-0044).
func (s *Server) tagCountry(rec *api.FlowRecord) {
	rec.Country = ""
	if db := s.geoDB(); db != nil && rec.Flow.DstIP != "" {
		if ip, err := netip.ParseAddr(rec.Flow.DstIP); err == nil {
			rec.Country, _ = db.Lookup(ip)
		}
	}
}

// filterHandshakes keeps the handshake times of reported devices only, with plausible values
// (positive, not in the future beyond a minute of clock skew); the input is untrusted.
func filterHandshakes(ids []string, hs map[string]int64) map[string]int64 {
	if len(hs) == 0 {
		return nil
	}
	reported := make(map[string]bool, len(ids))
	for _, id := range ids {
		reported[id] = true
	}
	limit := time.Now().Add(time.Minute).Unix()
	out := make(map[string]int64, len(hs))
	for id, at := range hs {
		if reported[id] && at > 0 && at <= limit {
			out[id] = at
		}
	}
	return out
}
