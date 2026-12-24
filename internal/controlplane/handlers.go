package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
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
	"github.com/yuky2020/opensase/pkg/version"
)

// Provisioning key format: "osk_" + base64url(32 random bytes).
const provisioningKeyPrefix = "osk_"

var platforms = map[string]bool{"android": true, "linux": true, "windows": true, "macos": true, "ios": true}

// errPolicyChanged aborts a conditional policy write whose If-Match no longer matches.
var errPolicyChanged = errors.New("policy changed since it was read")

// --- device endpoints ---

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !strings.HasPrefix(req.ProvisioningKey, provisioningKeyPrefix) || req.CSRPEM == "" {
		writeErr(w, http.StatusBadRequest, "provisioningKey and csrPem are required")
		return
	}
	if !platforms[req.Platform] {
		writeErr(w, http.StatusBadRequest, "unknown platform")
		return
	}
	if req.DeviceName == "" || len(req.DeviceName) > 128 {
		writeErr(w, http.StatusBadRequest, "deviceName must be 1-128 characters")
		return
	}
	if _, err := pki.ParseCSR([]byte(req.CSRPEM)); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid CSR")
		return
	}
	hash := sha256.Sum256([]byte(req.ProvisioningKey))
	var certPEM, tenantCAPEM []byte
	// The tenant CA may have to be read from (or created in) the store. SQLite has one
	// connection, so inside the enrolment transaction that would wait for itself.
	keyTenant, ca, err := s.keyTenantCA(r.Context(), hash[:], s.cfg.Store.ProvisioningKeyTenant)
	if err != nil {
		s.internalErr(w, r, "enroll", err)
		return
	}
	dev, err := s.cfg.Store.Enroll(r.Context(), hash[:], s.now(), func(e store.Enrollment) (store.Device, error) { //nolint:contextcheck // runs synchronously inside the store transaction and uses r.Context()
		if req.Posture != nil {
			tp := api.TenantPolicy{Posture: e.Posture} // read in the enrolment transaction
			os := req.Posture.OS
			if os == "" {
				os = req.Platform
			}
			if minOS, ok := tp.Posture.MinOSVersion[os]; ok && minOS != "" {
				if compareVersions(req.Posture.OSVersion, minOS) < 0 {
					return store.Device{}, &postureError{msg: fmt.Sprintf("posture: OS version below the minimum %s", minOS)}
				}
			}
			if tp.Posture.MinClientVersion != "" {
				if compareVersions(req.Posture.ClientVersion, tp.Posture.MinClientVersion) < 0 {
					return store.Device{}, &postureError{msg: fmt.Sprintf("posture: client version below the minimum %s", tp.Posture.MinClientVersion)}
				}
			}
		}
		if ca == nil || e.TenantID != keyTenant {
			return store.Device{}, errKeyTenantChanged
		}
		id := uuid.NewString()
		pemChain, leaf, err := ca.SignDeviceCSR([]byte(req.CSRPEM), e.TenantID, id, pki.DeviceValidity)
		if err != nil {
			return store.Device{}, err
		}
		certPEM, tenantCAPEM = pemChain, ca.CertPEM()
		return store.Device{ID: id, Name: req.DeviceName, Platform: req.Platform, CertSerial: leaf.SerialNumber.String(), JoinSite: strings.TrimSpace(req.Site)}, nil
	})
	var pe *postureError
	if errors.As(err, &pe) {
		writeErr(w, http.StatusForbidden, pe.msg)
		return
	}
	if errors.Is(err, store.ErrSiteNotFound) {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	if errors.Is(err, store.ErrSiteFull) {
		writeErr(w, http.StatusConflict, "the site has two connectors already")
		return
	}
	if errors.Is(err, store.ErrKeyInvalid) {
		s.obs.enrollFails.Inc()
		s.log.WarnContext(r.Context(), "enrollment rejected: provisioning key invalid")
		writeErr(w, http.StatusForbidden, "provisioning key invalid, expired or used up")
		return
	}
	if err != nil {
		s.internalErr(w, r, "enroll", err)
		return
	}
	if req.Posture != nil {
		p := *req.Posture
		if p.OS == "" {
			p.OS = dev.Platform
		}
		now := s.now().UTC()
		if p.CollectedAt.IsZero() {
			p.CollectedAt = now
		}
		tp, err := s.tenantPolicy(r.Context(), dev.TenantID)
		if err != nil {
			s.internalErr(w, r, "tenant policy", err)
			return
		}
		failing := postureFailing(tp.Posture, &p)
		if err := s.cfg.Store.SetDevicePosture(r.Context(), dev.TenantID, dev.ID, p, failing, now); err != nil {
			s.internalErr(w, r, "store initial posture", err)
			return
		}
	}
	if strings.TrimSpace(req.Site) != "" {
		if err := s.recompileTenant(r.Context(), dev.TenantID); err != nil {
			s.internalErr(w, r, "initial snapshot", err)
			return
		}
	} else if _, err := s.compileDevices(r.Context(), dev.TenantID, []store.Device{dev}); err != nil {
		s.internalErr(w, r, "initial snapshot", err)
		return
	}
	edges, err := s.edgesFor(r.Context(), dev.TenantID, false)
	if err != nil {
		s.internalErr(w, r, "edges", err)
		return
	}
	s.log.InfoContext(r.Context(), "device enrolled", "tenant", dev.TenantID, "user", dev.UserID, "device", dev.ID, "platform", dev.Platform)
	writeJSON(w, http.StatusOK, api.EnrollResponse{
		TenantID:       dev.TenantID,
		UserID:         dev.UserID,
		DeviceID:       dev.ID,
		CertificatePEM: string(certPEM),
		// Root (anchors the Control Plane and Edge server certs) followed by the tenant CA, so
		// that clients verifying the device cert against CAPEM alone succeed.
		CAPEM:        string(append(s.cfg.Authority.Root.CertPEM(), tenantCAPEM...)),
		Edges:        edges,
		SnapshotKeys: s.signingKeys(),
		ControlURL:   s.cfg.ControlURL,
	})
}

func etag(v uint64) string { return `"` + strconv.FormatUint(v, 10) + `"` }

// parseETag accepts `"7"`, `W/"7"` and `7`.
func parseETag(h string) (uint64, bool) {
	h = strings.TrimPrefix(strings.TrimSpace(h), "W/")
	v, err := strconv.ParseUint(strings.Trim(h, `"`), 10, 64)
	return v, err == nil
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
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
		if !s.polls.acquire(p.device.ID) {
			writeErr(w, http.StatusTooManyRequests, "too many concurrent snapshot long-polls for this device")
			return
		}
		defer s.polls.release(p.device.ID)
		t := time.NewTimer(wait)
		defer t.Stop()
		deadline = t.C
	}
	for {
		// Subscribe before reading so an update between the read and the wait is not lost.
		ch := s.notify.wait(p.device.ID)
		rec, err := s.cfg.Store.LatestSnapshot(r.Context(), p.device.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalErr(w, r, "load snapshot", err)
			return
		}
		if err == nil && (!hasHave || rec.Version != have) {
			w.Header().Set("ETag", etag(rec.Version))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(rec.Envelope)
			return
		}
		if err == nil && rec.Version == have && deadline == nil {
			w.Header().Set("ETag", etag(rec.Version))
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if deadline == nil {
			writeErr(w, http.StatusNotFound, "no snapshot yet")
			return
		}
		select {
		case <-ch:
		case <-deadline:
			if err == nil {
				w.Header().Set("ETag", etag(rec.Version))
			}
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// handleGetSelfRules returns the stored, unmerged user layer (empty if none was set).
func (s *Server) handleGetSelfRules(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	ur, err := s.cfg.Store.GetUserRules(r.Context(), p.device.TenantID, p.device.UserID)
	if errors.Is(err, store.ErrNotFound) {
		ur, err = api.UserRules{}, nil
	}
	if err != nil {
		s.internalErr(w, r, "load user rules", err)
		return
	}
	if ur.Rules == nil {
		ur.Rules = []policy.Rule{}
	}
	if ur.Apps == nil {
		ur.Apps = map[string]policy.AppPolicy{}
	}
	writeJSON(w, http.StatusOK, ur)
}

func (s *Server) handleSelfRules(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var ur api.UserRules
	if !decodeJSON(w, r, &ur) {
		return
	}
	tp, err := s.tenantPolicy(r.Context(), p.device.TenantID)
	if err != nil {
		s.internalErr(w, r, "load tenant policy", err)
		return
	}
	if !tp.AllowUserRules {
		writeErr(w, http.StatusForbidden, "tenant does not allow user rules")
		return
	}
	for i := range ur.Rules {
		ur.Rules[i].Source = policy.SourceUser
	}
	if err := validateUserRules(tp, ur); err != nil {
		writeValidationErr(w, err)
		return
	}
	if err := s.cfg.Store.PutUserRules(r.Context(), p.device.TenantID, p.device.UserID, ur); err != nil {
		s.internalErr(w, r, "store user rules", err)
		return
	}
	devs, err := s.cfg.Store.ListDevices(r.Context(), store.DeviceFilter{TenantID: p.device.TenantID, UserID: p.device.UserID})
	if err != nil {
		s.internalErr(w, r, "list devices", err)
		return
	}
	recs, err := s.compileDevices(r.Context(), p.device.TenantID, devs)
	if err != nil {
		s.internalErr(w, r, "recompile", err)
		return
	}
	rec := recs[p.device.ID]
	w.Header().Set("ETag", etag(rec.Version))
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(rec.Envelope)
}

// handleDecide evaluates the device snapshot; if the verdict is still "ask", the tenant's
// cloud-only data (DecideBlockDomains, DecideBlockCIDRs, DecideDefault) decides.
//
// Edges call this route with their edge certificate and "?device=<id>" to resolve "ask"
// verdicts for tunnel traffic (edgeMode evaluation), as documented in pkg/api.
func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var req api.DecideRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	dev, edgeMode := p.device, false
	if p.id.Kind == pki.PeerEdge {
		d, live, err := s.edgeDevice(r, p.id.EdgeID, r.URL.Query().Get("device"), edgeSessionTTL)
		if err != nil {
			s.internalErr(w, r, "edge device", err)
			return
		}
		if !live {
			writeErr(w, http.StatusForbidden, "device has no live session on this edge")
			return
		}
		dev, edgeMode = d, true
		req.Flow.App, req.Flow.UID, req.Flow.Network = "", 0, ""
	}
	rec, err := s.cfg.Store.LatestSnapshot(r.Context(), dev.ID)
	if err != nil {
		s.internalErr(w, r, "load snapshot", err)
		return
	}
	c, err := s.compiled.get(rec)
	if err != nil {
		s.internalErr(w, r, "compile snapshot", err)
		return
	}
	s.fillGeo(&req.Flow)
	d := c.Evaluate(req.Flow, edgeMode)
	ttl := DecideTTL
	if d.StepUp() {
		// The owner must sign in again (ADR-0048): block until a snapshot with a newer AuthAt
		// arrives, and keep the verdict short so the device asks again soon after.
		d.Action, ttl = policy.ActionBlock, stepUpDecideTTL
	}
	if d.Action == policy.ActionAsk {
		de, err := s.decideFor(r.Context(), dev.TenantID)
		if err != nil {
			s.internalErr(w, r, "decide data", err)
			return
		}
		d = de.cloudDecide(req.Flow)
	}
	now := s.now()
	// Cloud decisions are recorded with Where="cloud" and count against the device's flow rate.
	req.Flow = sanitizeFlow(api.FlowRecord{Flow: req.Flow}, now).Flow
	// When rate limited the verdict is still returned; only the record is dropped.
	if s.flowLimit.take(dev.ID, 1) == 1 {
		rec := api.FlowRecord{Start: now, Flow: req.Flow, Decision: d, Where: "cloud", DeviceID: dev.ID}
		s.tagCountry(&rec)
		if err := s.cfg.Store.InsertFlows(r.Context(), dev.TenantID, []api.FlowRecord{rec}); err != nil {
			s.log.WarnContext(r.Context(), "record decision", "err", err)
		}
	}
	writeJSON(w, http.StatusOK, api.DecideResponse{Decision: d, TTL: ttl})
}

// stepUpDecideTTL is the cache lifetime in seconds of a step-up block from /v1/decide.
const stepUpDecideTTL = 30

// handleFlows stores flow records. Devices may only report their own flows; Edges report
// flows of any device they serve (the tenant is taken from the device).
//
// Devices post their records with the device certificate, and Edges their Where="edge" and
// "isolation" records with the edge certificate (pkg/api).
func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var b api.FlowBatch
	if !decodeJSON(w, r, &b) {
		return
	}
	if len(b.Records) > maxFlowRecords {
		writeErr(w, http.StatusRequestEntityTooLarge, "too many records")
		return
	}
	now := s.now()
	byTenant := map[string][]api.FlowRecord{}
	byDevice := map[string]int{} // records per device in this batch, for the rate limit
	dropped := 0
	var validProbes []api.ExperienceSample
	if p.id.Kind == pki.PeerDevice {
		for _, rec := range b.Records {
			rec = sanitizeFlow(rec, now)
			s.tagCategories(&rec)
			rec.DeviceID = p.device.ID
			if rec.Where != "device-mesh" {
				rec.Where = "device"
			}
			byTenant[p.device.TenantID] = append(byTenant[p.device.TenantID], rec)
		}
		probes := b.Probes
		if len(probes) > 60 {
			dropped += len(probes) - 60
			probes = probes[:60]
		}
		for _, pr := range probes {
			if s.validateProbe(r.Context(), pr, now) {
				validProbes = append(validProbes, pr)
			} else {
				dropped++
			}
		}
		byDevice[p.device.ID] = len(b.Records) + len(validProbes)
	} else {
		// An edge may only report flows of devices that have, or just had, a session on it.
		tenants := map[string]string{} // device -> tenant, "" if not allowed
		for _, rec := range b.Records {
			t, ok := tenants[rec.DeviceID]
			if !ok {
				d, live, err := s.edgeDevice(r, p.id.EdgeID, rec.DeviceID, edgeFlowGrace)
				if err != nil {
					s.internalErr(w, r, "edge device", err)
					return
				}
				if live {
					t = d.TenantID
				}
				tenants[rec.DeviceID] = t
			}
			if t == "" {
				dropped++
				continue
			}
			origAlert, egress, fwdRule, origMCP := rec.Alert, rec.Egress, rec.ForwardRule, rec.MCP
			rec = sanitizeFlow(rec, now)
			// Only an Edge knows where a flow left the network (ADR-0060).
			rec.Egress, rec.ForwardRule = truncate(egress, maxStringLen), truncate(fwdRule, maxRuleIDLen)
			if rec.Decision.Layer == policy.LayerIPS && origAlert != nil {
				rec.Alert = sanitizeAlert(origAlert)
			}
			if rec.Decision.Layer == "web" && origMCP != nil {
				rec.MCP = sanitizeMCP(origMCP)
			}
			s.tagCategories(&rec)
			if rec.Where != "isolation" { // the remote browser's own requests (ADR-0059)
				rec.Where = "edge"
			}
			byTenant[t] = append(byTenant[t], rec)
			byDevice[rec.DeviceID]++
		}
	}
	// Per-device rate limit: keep the first granted records of each device.
	granted := map[string]int{}
	for d, n := range byDevice {
		granted[d] = s.flowLimit.take(d, n)
		dropped += n - granted[d]
	}
	for t, recs := range byTenant {
		kept := recs[:0]
		for _, rec := range recs {
			if granted[rec.DeviceID] > 0 {
				granted[rec.DeviceID]--
				kept = append(kept, rec)
			}
		}
		byTenant[t] = kept
	}
	var keptProbes []api.ExperienceSample
	if p.id.Kind == pki.PeerDevice {
		for _, pr := range validProbes {
			if granted[p.device.ID] > 0 {
				granted[p.device.ID]--
				keptProbes = append(keptProbes, pr)
			}
		}
	}
	if dropped > 0 {
		s.log.WarnContext(r.Context(), "flow records dropped (rate limit or no live session)", "count", dropped)
	}
	for t, recs := range byTenant {
		if err := s.cfg.Store.InsertFlows(r.Context(), t, recs); err != nil {
			s.internalErr(w, r, "store flows", err)
			return
		}
	}
	if len(keptProbes) > 0 {
		if err := s.cfg.Store.InsertExperience(r.Context(), p.device.TenantID, p.device.ID, keptProbes); err != nil {
			s.internalErr(w, r, "store experience", err)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

// A Private Edge (ADR-0014) gets only the devices and connectors of its tenant.
func (s *Server) handleEdgePeers(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	edge, err := s.cfg.Store.GetEdge(r.Context(), p.id.EdgeID)
	if err != nil {
		s.internalErr(w, r, "edge", err)
		return
	}
	scoped := func(tenantID string) bool { return edge.TenantID == "" || edge.TenantID == tenantID }
	act, err := s.cfg.Store.ActiveSnapshots(r.Context())
	if err != nil {
		s.internalErr(w, r, "active snapshots", err)
		return
	}
	cs, err := s.cfg.Store.ListConnectors(r.Context(), store.ConnectorFilter{EnrolledOnly: true})
	if err != nil {
		s.internalErr(w, r, "list connectors", err)
		return
	}
	routes, err := s.cfg.Store.AllDeviceRoutes(r.Context())
	if err != nil {
		s.internalErr(w, r, "all device routes", err)
		return
	}
	// Routed sites (ADR-0041): the active connector carries the site's subnets; the
	// standby gets none until it claims the site.
	siteRoutes, err := s.cfg.Store.ActiveRoutedSiteRoutes(r.Context())
	if err != nil {
		s.internalErr(w, r, "site routes", err)
		return
	}
	for dev, ps := range siteRoutes {
		routes[dev] = append(routes[dev], ps...)
	}
	egressRows, _, err := s.cfg.Store.GetEdgeEgress(r.Context(), p.id.EdgeID)
	if err != nil {
		s.internalErr(w, r, "edge egress", err)
		return
	}
	out := api.EdgePeers{Devices: make([]api.EdgeDevice, 0, len(act)), Connectors: make([]api.EdgeConnector, 0, len(cs))}
	if out.IsolationNodes, err = s.edgeIsolationNodes(r.Context(), p.id.EdgeID); err != nil {
		s.internalErr(w, r, "isolation nodes", err)
		return
	}
	for _, a := range egressRows {
		if !scoped(a.TenantID) || len(a.Addresses) == 0 {
			continue
		}
		if out.Egress == nil {
			out.Egress = make(map[string][]string, len(egressRows))
		}
		out.Egress[a.TenantID] = a.Addresses
	}
	for _, c := range cs {
		if !scoped(c.TenantID) {
			continue
		}
		out.Connectors = append(out.Connectors, api.EdgeConnector{ConnectorID: c.ID, TenantID: c.TenantID, Group: c.Group, CertSerial: c.CertSerial})
	}
	names := deviceDNSNames(act)
	for _, a := range act {
		if !scoped(a.Device.TenantID) {
			continue
		}
		var env policy.Envelope
		if err := json.Unmarshal(a.Snapshot.Envelope, &env); err != nil {
			s.internalErr(w, r, "decode envelope", err)
			return
		}
		var routeStrs []string
		if prs := routes[a.Device.ID]; len(prs) > 0 {
			routeStrs = make([]string, 0, len(prs))
			for _, p := range prs {
				routeStrs = append(routeStrs, p.String())
			}
		}
		out.Devices = append(out.Devices, api.EdgeDevice{
			DeviceID:     a.Device.ID,
			TenantID:     a.Device.TenantID,
			Snapshot:     env,
			CertSerial:   a.Device.CertSerial,
			Routes:       routeStrs,
			TunnelOffset: a.Device.TunnelOffset,
			DNSName:      names[a.Device.ID],
		})
	}
	backbone, err := s.backbonePeers(r.Context(), edge)
	if err != nil {
		s.internalErr(w, r, "backbone peers", err)
		return
	}
	if len(backbone) > 0 {
		out.Backbone = backbone
		if len(out.Devices) > 0 {
			ids := make([]string, len(out.Devices))
			for i, d := range out.Devices {
				ids[i] = d.DeviceID
			}
			// Sessions reported in the last minute (Edges report every 10 s), so an Edge that
			// stopped reporting a device drops out quickly; the newest handshake wins.
			locs, err := s.cfg.Store.DeviceLocations(r.Context(), ids, s.now().Add(-backboneLocationWindow))
			if err != nil {
				s.internalErr(w, r, "device locations", err)
				return
			}
			inBackbone := make(map[string]bool, len(backbone))
			for _, bp := range backbone {
				inBackbone[bp.EdgeID] = true
			}
			for _, id := range ids {
				edgeID, ok := locs[id]
				if !ok || !inBackbone[edgeID] {
					continue
				}
				if out.Locations == nil {
					out.Locations = make(map[string]string)
				}
				out.Locations[id] = edgeID
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// backboneLocationWindow is how recent a session report must be to locate a device on the
// backbone (ADR-0050).
const backboneLocationWindow = time.Minute

// backbonePeers returns the other backbone Edges that edge may link to, sorted by EdgeID
// (ADR-0050). It returns nil when edge has no BackboneEndpoint configured.
func (s *Server) backbonePeers(ctx context.Context, edge store.Edge) ([]api.BackbonePeer, error) {
	hasBackbone := false
	for _, ei := range s.cfg.Edges {
		if ei.ID == edge.ID && ei.BackboneEndpoint != "" {
			hasBackbone = true
			break
		}
	}
	if !hasBackbone {
		return nil, nil
	}
	reg, err := s.cfg.Store.ListEdges(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]store.Edge, len(reg))
	for _, e := range reg {
		byID[e.ID] = e
	}
	var peers []api.BackbonePeer
	for _, ei := range s.cfg.Edges {
		if ei.ID == edge.ID || ei.BackboneEndpoint == "" {
			continue
		}
		re, registered := byID[ei.ID]
		if !registered || re.Revoked {
			continue
		}
		// A Private Edge links only to public Edges and Private Edges of its own tenant.
		if edge.TenantID != "" && re.TenantID != "" && re.TenantID != edge.TenantID {
			continue
		}
		peers = append(peers, api.BackbonePeer{
			EdgeID:      ei.ID,
			Endpoint:    ei.BackboneEndpoint,
			WGPublicKey: ei.WGPublicKey,
			TenantID:    re.TenantID,
		})
	}
	slices.SortFunc(peers, func(a, b api.BackbonePeer) int {
		return strings.Compare(a.EdgeID, b.EdgeID)
	})
	return peers, nil
}

// handleDeviceEdges returns the Edges the calling device may use (issue #71) and any
// recommended or requested client update (ADR-0043, ADR-0065).
func (s *Server) handleDeviceEdges(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	edges, err := s.edgesFor(r.Context(), p.device.TenantID, false)
	if err != nil {
		s.internalErr(w, r, "edges", err)
		return
	}
	update, err := s.deviceClientUpdate(r.Context(), p.device)
	if err != nil {
		s.internalErr(w, r, "client updates", err)
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceEdges{Edges: edges, Update: update})
}

// --- admin endpoints ---

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var t api.AdminTenant
	if !decodeJSON(w, r, &t) {
		return
	}
	if t.ID == "" {
		t.ID = uuid.NewString()
	}
	if !pki.ValidID(t.ID) || t.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required and id must match [a-zA-Z0-9][a-zA-Z0-9._-]*")
		return
	}
	err := s.cfg.Store.CreateTenant(r.Context(), store.Tenant{ID: t.ID, Name: t.Name})
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "tenant exists")
		return
	}
	if err != nil {
		s.internalErr(w, r, "create tenant", err)
		return
	}
	if _, err := s.cfg.Authority.TenantCA(r.Context(), t.ID); err != nil {
		s.internalErr(w, r, "tenant CA", err)
		return
	}
	if _, err := s.cfg.Store.UpdateTenantPolicy(r.Context(), t.ID, store.PolicyChange{At: s.now(), Actor: adminFrom(r).actor()}, func(cur api.TenantPolicy, exists bool) (api.TenantPolicy, error) {
		if exists {
			return cur, nil
		}
		return defaultTenantPolicy(), nil
	}); err != nil {
		s.internalErr(w, r, "default policy", err)
		return
	}
	s.pool.Store(s.cfg.Authority.ClientCAPool())
	s.log.InfoContext(r.Context(), "tenant created", "tenant", t.ID)
	writeJSON(w, http.StatusCreated, t)
}

// tenantParam loads {t}; it writes 404 and returns false if the tenant does not exist.
func (s *Server) tenantParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	t := chi.URLParam(r, "t")
	if _, err := s.cfg.Store.GetTenant(r.Context(), t); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown tenant")
		} else {
			s.internalErr(w, r, "get tenant", err)
		}
		return "", false
	}
	return t, true
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var u api.AdminUser
	if !decodeJSON(w, r, &u) {
		return
	}
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if !pki.ValidID(u.ID) || u.Email == "" {
		writeErr(w, http.StatusBadRequest, "email is required and id must be a valid identifier")
		return
	}
	err := s.cfg.Store.CreateUser(r.Context(), store.User{ID: u.ID, TenantID: t, Email: u.Email, Name: u.Name})
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "user exists")
		return
	}
	if err != nil {
		s.internalErr(w, r, "create user", err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.ProvisioningKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.MaxUses < 1 {
		req.MaxUses = 1
	}
	validFor := time.Duration(req.ValidFor) * time.Second
	if validFor <= 0 {
		validFor = 24 * time.Hour
	}
	validFor = min(validFor, 30*24*time.Hour)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	key := provisioningKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	hash := sha256.Sum256([]byte(key))
	exp := s.now().Add(validFor).UTC().Truncate(time.Second)
	err := s.cfg.Store.CreateProvisioningKey(r.Context(), store.ProvisioningKey{Hash: hash[:], TenantID: t, UserID: req.UserID, MaxUses: req.MaxUses, ExpiresAt: exp})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown user")
		return
	}
	if err != nil {
		s.internalErr(w, r, "create key", err)
		return
	}
	s.log.InfoContext(r.Context(), "provisioning key created", "tenant", t, "user", req.UserID, "maxUses", req.MaxUses, "expires", exp)
	writeJSON(w, http.StatusCreated, api.ProvisioningKey{Key: key, UserID: req.UserID, ExpiresAt: exp})
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var tp api.TenantPolicy
	if !decodeJSON(w, r, &tp) {
		return
	}
	note, err := policyNote(r.URL.Query().Get("note"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var within int
	if v := r.URL.Query().Get("confirmWithin"); v != "" {
		if within, err = strconv.Atoi(v); err != nil || within == 0 {
			writeErr(w, http.StatusBadRequest, errConfirmWithin.Error())
			return
		}
	}
	confirmBy, err := s.confirmBy(within)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := s.savePolicy(w, r, t, tp, store.PolicyChange{Note: note, ConfirmBy: confirmBy}); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// checkPolicy normalizes tp and validates it against the tenant as it is now. The error is a
// *policy.ValidationError, or an internal error.
func (s *Server) checkPolicy(ctx context.Context, t string, tp *api.TenantPolicy) error {
	normalizePrivateApps(tp.PrivateApps)
	if err := validateTenantPolicy(*tp); err != nil {
		return err
	}
	if err := refuseMCPEnforce(tp.Web.MCP); err != nil {
		return err
	}
	if err := s.validateCategories("categories", tp.Categories); err != nil {
		return err
	}
	names := make([]string, len(tp.Web.CategoryRules))
	for i, r := range tp.Web.CategoryRules {
		names[i] = r.Category
	}
	if err := s.validateCategories("web.categoryRules", names); err != nil {
		return err
	}
	if err := validateLists(*tp); err != nil {
		return err
	}
	if usesIsolate(*tp) {
		ok, err := s.hasIsolationNode(ctx)
		if err != nil {
			return fmt.Errorf("isolation nodes: %w", err)
		}
		if !ok {
			return &policy.ValidationError{Field: "web", Msg: "isolate requires an isolation node"}
		}
	}
	if hasMeshSites(tp.Mesh) {
		sites, err := s.cfg.Store.ListSites(ctx, t)
		if err != nil {
			return fmt.Errorf("list sites: %w", err)
		}
		if err := validateMeshSites(tp.Mesh, sites); err != nil {
			return err
		}
	}
	if err := s.validateForwardingTargets(ctx, t, tp.Forwarding); err != nil {
		return err
	}
	if err := s.validateDNSForwarders(ctx, t, tp.DNS.Forwarders); err != nil {
		return err
	}
	for i := range tp.Rules {
		tp.Rules[i].Source = policy.SourceTenant
	}
	return nil
}

// savePolicy validates tp, stores it as a new version and sends it to the devices. It sets
// the ETag of the answer; on failure it has answered and returns false.
func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request, t string, tp api.TenantPolicy, change store.PolicyChange) (store.PolicyVersion, bool) {
	if err := s.checkPolicy(r.Context(), t, &tp); err != nil {
		var ve *policy.ValidationError
		if errors.As(err, &ve) {
			writeValidationErr(w, err)
		} else {
			s.internalErr(w, r, "validate policy", err)
		}
		return store.PolicyVersion{}, false
	}
	change.At, change.Actor = s.now(), adminFrom(r).actor()
	// Optimistic concurrency (issue #19): with If-Match, the policy must not have changed
	// since the client read it. The check and the write are one database transaction, so
	// this also holds across Control Plane replicas (issue #66).
	want := r.Header.Get("If-Match")
	var current api.TenantPolicy
	v, err := s.cfg.Store.UpdateTenantPolicy(r.Context(), t, change, func(cur api.TenantPolicy, _ bool) (api.TenantPolicy, error) {
		if want != "" && want != "*" && policyETag(cur) != want {
			current = cur
			return api.TenantPolicy{}, errPolicyChanged
		}
		return tp, nil
	})
	if errors.Is(err, errPolicyChanged) {
		w.Header().Set("ETag", policyETag(current))
		writeErr(w, http.StatusPreconditionFailed, "the policy changed since it was read; reload it and apply the change again")
		return v, false
	}
	switch {
	case errors.Is(err, store.ErrPolicyPending):
		writeErr(w, http.StatusConflict, "another policy change waits for confirmation: confirm or undo it first")
		return v, false
	case errors.Is(err, store.ErrNoPreviousPolicy):
		writeErr(w, http.StatusBadRequest, "confirmWithin needs an earlier policy to go back to")
		return v, false
	case err != nil:
		s.internalErr(w, r, "store policy", err)
		return v, false
	}
	setAuditDetail(r, policyAuditDetail(v))
	w.Header().Set("ETag", policyETag(tp))
	if err := s.applyPolicy(r.Context(), t); err != nil {
		s.internalErr(w, r, "recompile", err)
		return v, false
	}
	return v, true
}

func policyAuditDetail(v store.PolicyVersion) url.Values {
	q := url.Values{"version": {strconv.FormatUint(v.Version, 10)}, "sha256": {hex.EncodeToString(v.SHA256)}}
	if !v.ConfirmBy.IsZero() {
		q.Set("confirmBy", v.ConfirmBy.UTC().Format(time.RFC3339))
	}
	return q
}

// applyPolicy sends the stored policy of a tenant to everything that uses it.
func (s *Server) applyPolicy(ctx context.Context, t string) error {
	s.invalidateDecide(t)
	s.kickLists()                // download lists the policy added (issue #63)
	s.wake(ctx, notifyTenant(t)) // connector configs (ADR-0013)
	return s.recompileTenant(ctx, t)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	tp, err := s.tenantPolicy(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "load policy", err)
		return
	}
	w.Header().Set("ETag", policyETag(tp))
	writeJSON(w, http.StatusOK, tp)
}

// policyETag is a strong validator of a tenant policy: a hash of its JSON form.
func policyETag(tp api.TenantPolicy) string {
	b, _ := json.Marshal(tp)
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:12]) + `"`
}

// handleAdminInfo describes the Control Plane to admin clients (issue #19): the control URL
// with the root pin that enrollment QR codes need, and the build version.
func (s *Server) handleAdminInfo(w http.ResponseWriter, _ *http.Request) {
	sum := sha256.Sum256(s.cfg.Authority.Root.Cert.Raw)
	pin := hex.EncodeToString(sum[:])
	control := s.cfg.ControlURL
	if i := strings.IndexByte(control, '#'); i >= 0 {
		control = control[:i]
	}
	if control != "" {
		control += "#sha256=" + pin
	}
	info := api.AdminInfo{ControlURL: control, RootSHA256: pin, Version: buildVersion()}
	if s.categoryState() != nil {
		info.Features = append(info.Features, "categories")
	}
	info.Features = append(info.Features, "tenant-roles", "policy-etag", "signin-etag", "policy-history", "policy-confirm")
	writeJSON(w, http.StatusOK, info)
}

// buildVersion is the release version, the VCS revision of the binary, or "dev".
func buildVersion() string {
	if v := version.Release(); v != "" {
		return v
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			return s.Value[:12]
		}
	}
	if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	recs, err := s.cfg.Store.ListFlows(r.Context(), t, limit)
	if err != nil {
		s.internalErr(w, r, "list flows", err)
		return
	}
	writeJSON(w, http.StatusOK, api.FlowBatch{Records: recs})
}

// AdminDevice is the admin view of a device, answered by GET /v1/admin/tenants/{t}/devices.
type AdminDevice struct {
	ID        string    `json:"id"`
	UserID    string    `json:"userId"`
	Name      string    `json:"name"`
	Platform  string    `json:"platform"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	devs, err := s.cfg.Store.ListDevices(r.Context(), store.DeviceFilter{TenantID: t, IncludeRevoked: true})
	if err != nil {
		s.internalErr(w, r, "list devices", err)
		return
	}
	out := make([]AdminDevice, 0, len(devs))
	for _, d := range devs {
		out = append(out, AdminDevice{ID: d.ID, UserID: d.UserID, Name: d.Name, Platform: d.Platform, Revoked: d.Revoked, CreatedAt: d.CreatedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	d := chi.URLParam(r, "d")
	err := s.cfg.Store.RevokeDevice(r.Context(), t, d)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown device")
		return
	}
	if err != nil {
		s.internalErr(w, r, "revoke", err)
		return
	}
	s.wake(r.Context(), d)
	if tp, err := s.tenantPolicy(r.Context(), t); err == nil && hasMeshSites(tp.Mesh) {
		if err := s.recompileTenant(r.Context(), t); err != nil {
			s.log.WarnContext(r.Context(), "recompile after device revoke failed", "tenant", t, "device", d, "err", err)
		}
	}
	s.log.InfoContext(r.Context(), "device revoked", "tenant", t, "device", d)
	w.WriteHeader(http.StatusNoContent)
}

// handlePolicyTest evaluates a sample flow against a device's latest signed snapshot, as
// the device (or, with Edge set, the Edge) would, resolving "ask" like POST /v1/decide.
// Nothing is recorded (issue #75).
func (s *Server) handlePolicyTest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.PolicyTestRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	dev, err := s.cfg.Store.GetDevice(r.Context(), req.DeviceID)
	if errors.Is(err, store.ErrNotFound) || err == nil && dev.TenantID != t {
		writeErr(w, http.StatusNotFound, "unknown device")
		return
	}
	if err != nil {
		s.internalErr(w, r, "load device", err)
		return
	}
	rec, err := s.cfg.Store.LatestSnapshot(r.Context(), dev.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "device has no snapshot yet")
		return
	}
	if err != nil {
		s.internalErr(w, r, "load snapshot", err)
		return
	}
	c, err := s.compiled.get(rec)
	if err != nil {
		s.internalErr(w, r, "compile snapshot", err)
		return
	}
	if req.Edge {
		req.Flow.App, req.Flow.UID, req.Flow.Network = "", 0, ""
	}
	s.fillGeo(&req.Flow)
	d := c.Evaluate(req.Flow, req.Edge)
	if d.Action == policy.ActionAsk {
		de, err := s.decideFor(r.Context(), dev.TenantID)
		if err != nil {
			s.internalErr(w, r, "decide data", err)
			return
		}
		d = de.cloudDecide(req.Flow)
	}
	exit, err := s.policyTestExit(r.Context(), c, dev, req.Flow, d)
	if err != nil {
		s.internalErr(w, r, "forwarding exit", err)
		return
	}
	writeJSON(w, http.StatusOK, api.PolicyTestResult{Decision: d, SnapshotVersion: rec.Version, Exit: exit})
}
