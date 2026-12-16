package controlplane

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash/fnv"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

// Isolation nodes (ADR-0059): deployment-owned remote browser hosts that dial out to Edges.

const (
	// isolationKeyPrefix distinguishes isolation node provisioning keys ("osi_" + base64url(32
	// random bytes)) from device and connector keys.
	isolationKeyPrefix   = "osi_"
	isolationKeyValidity = 24 * time.Hour
	// isolateMinClientVersion is the first client that knows the isolate outcome. Older
	// clients, prereleases of it and clients that never reported a version get isolate
	// rewritten to block in their snapshot.
	isolateMinClientVersion = "1.1.0"
	// isolationFresh is how recent an Edge report must be to count a node as available.
	isolationFresh       = 2 * time.Minute
	maxIsolationReports  = 64
	maxIsolationNodeName = 64
)

func notifyIsolationNode(id string) string { return "isolation/" + id }
func isolationPollKey(id string) string    { return "isolation/" + id }
func isolationNodeValidity() time.Duration { return pki.DeviceValidity }

// --- version gate ---

// isolateCapable reports whether a client version knows the isolate outcome: semantic
// version order, a prerelease sorting before its release, unparsable versions not capable.
func isolateCapable(v string) bool {
	return semverAtLeast(v, isolateMinClientVersion)
}

// semverAtLeast reports v >= minV for versions "[v]MAJOR.MINOR.PATCH[-pre][+build]". minV
// must be a release. An unparsable v is false.
func semverAtLeast(v, minV string) bool {
	core, pre, ok := splitSemver(v)
	if !ok {
		return false
	}
	want, _, _ := splitSemver(minV)
	for i := range 3 {
		if core[i] != want[i] {
			return core[i] > want[i]
		}
	}
	return !pre // equal core: a prerelease is older than the release
}

func splitSemver(v string) ([3]int, bool, bool) {
	var core [3]int
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	pre := false
	if i := strings.IndexByte(v, '-'); i >= 0 {
		if i == len(v)-1 {
			return core, false, false
		}
		v, pre = v[:i], true
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return core, false, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || (len(p) > 1 && p[0] == '0') {
			return core, false, false
		}
		core[i] = n
	}
	return core, pre, true
}

// usesIsolate reports whether the tenant policy has an isolate URL or category rule.
func usesIsolate(tp api.TenantPolicy) bool {
	for _, r := range tp.Web.Rules {
		if r.Action == policy.ActionIsolate {
			return true
		}
	}
	for _, r := range tp.Web.CategoryRules {
		if r.Action == policy.ActionIsolate {
			return true
		}
	}
	return false
}

// downgradeIsolate rewrites a snapshot for a client that does not know isolate: isolate URL
// rules become block, isolate category rules move into the blocked Categories. It never
// modifies slices it does not own: the rules are copied.
func downgradeIsolate(s *policy.Snapshot) {
	if len(s.Web.Rules) > 0 {
		rules := slices.Clone(s.Web.Rules)
		for i := range rules {
			if rules[i].Action == policy.ActionIsolate {
				rules[i].Action = policy.ActionBlock
			}
		}
		s.Web.Rules = rules
	}
	var keep []policy.CategoryRule
	cats := slices.Clone(s.Categories)
	for _, r := range s.Web.CategoryRules {
		if r.Action != policy.ActionIsolate {
			keep = append(keep, r)
			continue
		}
		if !slices.Contains(cats, r.Category) {
			cats = append(cats, r.Category)
		}
	}
	s.Web.CategoryRules = keep
	s.Categories = cats
}

// --- admin (super-admin) ---

func (s *Server) toAdminIsolationNode(n store.IsolationNode) api.AdminIsolationNode {
	return api.AdminIsolationNode{
		ID: n.ID, Name: n.Name, Edges: slices.Clone(n.Edges), CreatedAt: n.CreatedAt,
		Enrolled: n.Enrolled(), Revoked: n.Revoked,
	}
}

func (s *Server) handleCreateIsolationNode(w http.ResponseWriter, r *http.Request) {
	var req api.AdminIsolationNodeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > maxIsolationNodeName {
		writeErr(w, http.StatusBadRequest, "name is required (at most 64 characters)")
		return
	}
	if len(req.Edges) == 0 || len(req.Edges) > 64 {
		writeErr(w, http.StatusBadRequest, "edges must list 1 to 64 edge IDs")
		return
	}
	edges := slices.Clone(req.Edges)
	slices.Sort(edges)
	edges = slices.Compact(edges)
	for _, id := range edges {
		if !pki.ValidID(id) {
			writeErr(w, http.StatusBadRequest, "invalid edge ID "+strconv.Quote(id))
			return
		}
		e, err := s.cfg.Store.GetEdge(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && e.Revoked) {
			writeErr(w, http.StatusBadRequest, "unknown edge "+strconv.Quote(id))
			return
		}
		if err != nil {
			s.internalErr(w, r, "edge", err)
			return
		}
	}
	key, hash, err := newKey(isolationKeyPrefix)
	if err != nil {
		s.internalErr(w, r, "isolation key", err)
		return
	}
	n, err := s.cfg.Store.CreateIsolationNode(r.Context(), store.IsolationNode{ID: uuid.NewString(), Name: req.Name, Edges: edges},
		hash[:], s.now().Add(isolationKeyValidity))
	if err != nil {
		s.internalErr(w, r, "create isolation node", err)
		return
	}
	s.log.InfoContext(r.Context(), "isolation node created", "node", n.ID, "edges", n.Edges)
	writeJSON(w, http.StatusCreated, api.AdminIsolationNodeCreated{Node: s.toAdminIsolationNode(n), ProvisioningKey: key})
}

func (s *Server) handleListIsolationNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.cfg.Store.ListIsolationNodes(r.Context(), true)
	if err != nil {
		s.internalErr(w, r, "list isolation nodes", err)
		return
	}
	reports, err := s.isolationReports(r.Context())
	if err != nil {
		s.internalErr(w, r, "isolation reports", err)
		return
	}
	out := make([]api.AdminIsolationNode, 0, len(nodes))
	for _, n := range nodes {
		a := s.toAdminIsolationNode(n)
		for _, rep := range reports {
			if rep.NodeID != n.ID {
				continue
			}
			a.EdgesConnected = append(a.EdgesConnected, rep.edgeID)
			if rep.at.After(a.LastSeen) {
				a.LastSeen = rep.at
				// Slots and versions are the node's own: take the newest report. InUse is
				// the node's total, which every Edge sees the same way.
				a.Slots, a.InUse = rep.Slots, rep.InUse
				a.Version, a.ChromiumVersion, a.ChromiumBuilt = rep.Version, rep.ChromiumVersion, rep.ChromiumBuilt
			}
		}
		slices.Sort(a.EdgesConnected)
		out = append(out, a)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeIsolationNode(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "n")
	err := s.cfg.Store.RevokeIsolationNode(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "no such isolation node")
		return
	}
	if err != nil {
		s.internalErr(w, r, "revoke isolation node", err)
		return
	}
	s.log.InfoContext(r.Context(), "isolation node revoked", "node", id)
	s.notify.notify(notifyIsolationNode(id))
	s.notify.notify(notifyEdges)
	w.WriteHeader(http.StatusNoContent)
}

// --- tenant status ---

func (s *Server) handleIsolationStatus(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	edges, err := s.edgesFor(r.Context(), t, false)
	if err != nil {
		s.internalErr(w, r, "edges", err)
		return
	}
	reports, err := s.isolationReports(r.Context())
	if err != nil {
		s.internalErr(w, r, "isolation reports", err)
		return
	}
	var st api.IsolationStatus
	for _, rep := range reports {
		if !slices.ContainsFunc(edges, func(e api.EdgeInfo) bool { return e.ID == rep.edgeID }) {
			continue
		}
		st.Available = true
		st.Sessions += rep.PerTenant[t]
	}
	devs, err := s.cfg.Store.ListDevices(r.Context(), store.DeviceFilter{TenantID: t})
	if err != nil {
		s.internalErr(w, r, "list devices", err)
		return
	}
	for _, d := range devs {
		v, err := s.clientVersion(r.Context(), d.ID)
		if err != nil {
			s.internalErr(w, r, "device posture", err)
			return
		}
		if !isolateCapable(v) {
			st.OldClients++
		}
	}
	writeJSON(w, http.StatusOK, st)
}

// clientVersion is the client version of a device's last posture report, "" if none.
func (s *Server) clientVersion(ctx context.Context, deviceID string) (string, error) {
	dp, err := s.cfg.Store.DevicePosture(ctx, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return dp.Posture.ClientVersion, err
}

// isolationReport is one node as reported by one Edge.
type isolationReport struct {
	api.EdgeIsolationReport
	edgeID string
	at     time.Time
}

// isolationReports returns the isolation reports of Edges that reported in the last
// isolationFresh, for nodes that still exist and are not revoked.
func (s *Server) isolationReports(ctx context.Context) ([]isolationReport, error) {
	rows, err := s.cfg.Store.EdgeIsolationSince(ctx, s.now().Add(-isolationFresh))
	if err != nil {
		return nil, err
	}
	var out []isolationReport
	for edgeID, row := range rows {
		var reps []api.EdgeIsolationReport
		if err := json.Unmarshal([]byte(row.Report), &reps); err != nil {
			continue // written by this server; a bad row is ignored, not fatal
		}
		for _, rep := range reps {
			out = append(out, isolationReport{EdgeIsolationReport: rep, edgeID: edgeID, at: row.At})
		}
	}
	return out, nil
}

// filterIsolationReports keeps the reports for nodes assigned to edgeID and not revoked; a
// Private Edge keeps only its tenant's session counts. At most maxIsolationReports entries.
func (s *Server) filterIsolationReports(ctx context.Context, edge store.Edge, reps []api.EdgeIsolationReport) ([]api.EdgeIsolationReport, error) {
	if len(reps) == 0 {
		return nil, nil
	}
	nodes, err := s.cfg.Store.ListIsolationNodes(ctx, false)
	if err != nil {
		return nil, err
	}
	var out []api.EdgeIsolationReport
	for _, rep := range reps[:min(len(reps), maxIsolationReports)] {
		assigned := slices.ContainsFunc(nodes, func(n store.IsolationNode) bool {
			return n.ID == rep.NodeID && slices.Contains(n.Edges, edge.ID)
		})
		if !assigned || rep.Slots < 0 || rep.InUse < 0 || rep.Slots > 1024 || rep.InUse > rep.Slots {
			continue
		}
		rep.Version = clip(rep.Version, 64)
		rep.ChromiumVersion = clip(rep.ChromiumVersion, 64)
		per := map[string]int{}
		for t, n := range rep.PerTenant {
			if n <= 0 || !pki.ValidID(t) || (edge.TenantID != "" && t != edge.TenantID) {
				continue
			}
			per[t] = min(n, rep.Slots)
		}
		rep.PerTenant = per
		out = append(out, rep)
	}
	return out, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// edgeIsolationNodes are the enrolled, non-revoked nodes assigned to edgeID (EdgePeers).
func (s *Server) edgeIsolationNodes(ctx context.Context, edgeID string) ([]api.EdgeIsolationNode, error) {
	nodes, err := s.cfg.Store.ListIsolationNodes(ctx, false)
	if err != nil {
		return nil, err
	}
	var out []api.EdgeIsolationNode
	for _, n := range nodes {
		if n.Enrolled() && slices.Contains(n.Edges, edgeID) {
			out = append(out, api.EdgeIsolationNode{NodeID: n.ID, Name: n.Name, CertSerial: n.CertSerial})
		}
	}
	return out, nil
}

// hasIsolationNode reports whether a non-revoked isolation node exists.
func (s *Server) hasIsolationNode(ctx context.Context) (bool, error) {
	nodes, err := s.cfg.Store.ListIsolationNodes(ctx, false)
	return len(nodes) > 0, err
}

// --- node endpoints ---

func (s *Server) authIsolationNode(r *http.Request, id pki.Identity, allowPrev bool) (store.IsolationNode, int, error) {
	n, err := s.cfg.Store.GetIsolationNode(r.Context(), id.NodeID)
	if errors.Is(err, store.ErrNotFound) {
		return n, http.StatusForbidden, errors.New("unknown isolation node")
	}
	if err != nil {
		return n, http.StatusInternalServerError, err
	}
	serial := r.TLS.VerifiedChains[0][0].SerialNumber.String()
	match := (n.CertSerial != "" && n.CertSerial == serial) || (allowPrev && n.PrevCertSerial != "" && n.PrevCertSerial == serial)
	if !match {
		return n, http.StatusForbidden, errors.New("certificate does not match isolation node")
	}
	if n.Revoked {
		return n, http.StatusForbidden, errors.New("isolation node revoked")
	}
	if n.PrevCertSerial != "" && serial == n.CertSerial {
		if err := s.cfg.Store.ForgetPrevIsolationNodeSerial(r.Context(), n.ID, serial); err != nil {
			return n, http.StatusInternalServerError, err
		}
		n.PrevCertSerial = ""
	}
	return n, 0, nil
}

func (s *Server) handleIsolationEnroll(w http.ResponseWriter, r *http.Request) {
	var req api.IsolationEnrollRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !strings.HasPrefix(req.ProvisioningKey, isolationKeyPrefix) || len(req.CSR) == 0 {
		writeErr(w, http.StatusBadRequest, "provisioningKey and csr are required")
		return
	}
	if _, err := pki.ParseCSR(req.CSR); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid CSR")
		return
	}
	hash := sha256.Sum256([]byte(req.ProvisioningKey))
	var certPEM []byte
	errBadKey := errors.New("bad isolation node key")
	n, err := s.cfg.Store.EnrollIsolationNode(r.Context(), hash[:], s.now(), func(n store.IsolationNode) (string, error) {
		pemCert, leaf, err := s.cfg.Authority.Root.SignIsolationNodeCSR(req.CSR, n.ID, isolationNodeValidity())
		if err != nil {
			return "", errors.Join(errBadKey, err)
		}
		certPEM = pemCert
		return leaf.SerialNumber.String(), nil
	})
	switch {
	case errors.Is(err, store.ErrKeyInvalid):
		s.obs.enrollFails.Inc()
		s.log.WarnContext(r.Context(), "isolation node enrollment rejected: provisioning key invalid")
		writeErr(w, http.StatusForbidden, "provisioning key invalid, expired or used")
		return
	case errors.Is(err, errBadKey):
		writeErr(w, http.StatusBadRequest, "CSR rejected: isolation node key must be ECDSA P-256")
		return
	case err != nil:
		s.internalErr(w, r, "isolation node enroll", err)
		return
	}
	s.log.InfoContext(r.Context(), "isolation node enrolled", "node", n.ID)
	s.notify.notify(notifyEdges)
	writeJSON(w, http.StatusOK, api.IsolationEnrollResponse{NodeID: n.ID, Cert: certPEM, CABundle: s.cfg.Authority.Root.CertPEM()})
}

func (s *Server) handleIsolationRenew(w http.ResponseWriter, r *http.Request) {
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
	n := p.node
	certPEM, cert, err := s.cfg.Authority.Root.SignIsolationNodeCSR([]byte(req.CSRPEM), n.ID, isolationNodeValidity())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "CSR rejected: isolation node key must be ECDSA P-256")
		return
	}
	err = s.cfg.Store.RenewIsolationNodeCert(r.Context(), n.ID, leaf.SerialNumber.String(), cert.SerialNumber.String())
	switch {
	case errors.Is(err, store.ErrRevoked), errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusForbidden, "isolation node revoked")
		return
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "certificate was renewed concurrently; use the newest certificate")
		return
	case err != nil:
		s.internalErr(w, r, "isolation node renew", err)
		return
	}
	s.log.InfoContext(r.Context(), "isolation node certificate renewed", "node", n.ID, "notAfter", cert.NotAfter)
	s.notify.notify(notifyEdges)
	writeJSON(w, http.StatusOK, api.RenewResponse{CertificatePEM: string(certPEM), CAPEM: string(s.cfg.Authority.Root.CertPEM())})
}

// isolationConfig is the node's config and a version derived from its content.
func (s *Server) isolationConfig(n store.IsolationNode) (api.IsolationNodeConfig, uint64) {
	cfg := api.IsolationNodeConfig{NodeID: n.ID, Edges: []api.IsolationEdge{}}
	for _, e := range s.cfg.Edges {
		if e.BrokerAddr != "" && slices.Contains(n.Edges, e.ID) {
			cfg.Edges = append(cfg.Edges, api.IsolationEdge{EdgeID: e.ID, Addr: e.BrokerAddr})
		}
	}
	b, _ := json.Marshal(cfg)
	h := fnv.New64a()
	_, _ = h.Write(b)
	return cfg, h.Sum64() | 1 // never 0
}

func (s *Server) handleIsolationConfig(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	have, hasHave := parseETag(r.Header.Get("If-None-Match"))
	var wait time.Duration
	if ws := r.URL.Query().Get("wait"); ws != "" {
		n, err := strconv.Atoi(ws)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "wait must be a non-negative number of seconds")
			return
		}
		wait = min(time.Duration(n)*time.Second, MaxLongPoll)
	}
	setDeadline(w, wait+longPollSlack)
	var deadline <-chan time.Time
	if wait > 0 {
		key := isolationPollKey(p.node.ID)
		if !s.polls.acquire(key) {
			writeErr(w, http.StatusTooManyRequests, "too many concurrent config long-polls for this node")
			return
		}
		defer s.polls.release(key)
		t := time.NewTimer(wait)
		defer t.Stop()
		deadline = t.C
	}
	for {
		chSelf := s.notify.wait(notifyIsolationNode(p.node.ID))
		cur, err := s.cfg.Store.GetIsolationNode(r.Context(), p.node.ID)
		if err != nil {
			s.internalErr(w, r, "load isolation node", err)
			return
		}
		if cur.Revoked {
			writeErr(w, http.StatusForbidden, "isolation node revoked")
			return
		}
		cfg, v := s.isolationConfig(cur)
		w.Header().Set("ETag", etag(v))
		if !hasHave || v != have {
			writeJSON(w, http.StatusOK, cfg)
			return
		}
		if deadline == nil {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		select {
		case <-chSelf:
		case <-deadline:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}
