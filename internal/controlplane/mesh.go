package controlplane

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
	"github.com/yuky2020/opensase/pkg/tunneladdr"
)

const (
	meshCandidateTTL      = 5 * time.Minute
	meshPeersPollAfterSec = 60
)

var meshSyntheticPrefix = netip.MustParsePrefix(policy.SyntheticPrefix)

// meshReserved6 is the whole OpenSASE IPv6 range: device tunnel pool, IPv6 synthetic
// addresses (policy.SyntheticPrefix6) and the dev network. Never a direct-link candidate.
var meshReserved6 = netip.MustParsePrefix("fd7a:5a5e::/32")

// meshSelects reports whether sel selects device d (ADR-0034). Sites are ignored: site
// traffic never uses direct links (ADR-0053).
func meshSelects(sel api.MeshSelector, d store.Device) bool {
	return sel.All || slices.Contains(sel.Users, d.UserID) || slices.Contains(sel.Devices, d.ID)
}

// meshPairAllowed reports whether any rule allows direct or relayed mesh traffic between
// a and b in at least one direction (ADR-0034).
func meshPairAllowed(rules []api.MeshRule, a, b store.Device) bool {
	for _, r := range rules {
		if (meshSelects(r.From, a) && meshSelects(r.To, b)) ||
			(meshSelects(r.From, b) && meshSelects(r.To, a)) {
			return true
		}
	}
	return false
}

// validWGPublicKey reports whether s is canonical standard base64 of a non-zero 32-byte key.
func validWGPublicKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != s {
		return false
	}
	var acc byte
	for _, b := range raw {
		acc |= b
	}
	return acc != 0
}

var meshLANPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// meshLANAddr reports whether addr is a private (RFC 1918) or unique local address, the only
// kind a device may report as a LAN candidate. Public addresses come only from the Edge, so a
// device cannot steer its peers' direct-link attempts at arbitrary Internet hosts.
func meshLANAddr(addr netip.Addr) bool {
	for _, p := range meshLANPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// meshAddrAllowed reports whether an unmapped, zoneless IP address may be advertised as a
// mesh direct-link candidate.
func meshAddrAllowed(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return false
	}
	if tunneladdr.Prefix4.Contains(addr) || meshReserved6.Contains(addr) || meshSyntheticPrefix.Contains(addr) {
		return false
	}
	return true
}

// meshPublicCandidate builds a public direct-link candidate from the Edge-observed outer
// UDP endpoint's IP address and the device's mesh UDP port (ADR-0034).
func meshPublicCandidate(ep string, meshPort uint16) (api.MeshCandidate, bool) {
	if meshPort == 0 || meshPort == math.MaxUint16 {
		return api.MeshCandidate{}, false
	}
	ap, err := netip.ParseAddrPort(ep)
	if err != nil || !ap.IsValid() {
		return api.MeshCandidate{}, false
	}
	addr := ap.Addr()
	if addr.Zone() != "" {
		return api.MeshCandidate{}, false
	}
	addr = addr.Unmap()
	if !meshAddrAllowed(addr) {
		return api.MeshCandidate{}, false
	}
	return api.MeshCandidate{
		Addr: netip.AddrPortFrom(addr, meshPort).String(),
		Kind: api.MeshCandidatePublic,
	}, true
}

func snapshotDirectLinks(rawEnvelope []byte) (bool, error) {
	var env policy.Envelope
	if err := json.Unmarshal(rawEnvelope, &env); err != nil {
		return false, err
	}
	var snap policy.Snapshot
	if err := json.Unmarshal(env.Payload, &snap); err != nil {
		return false, err
	}
	return snap.MeshDirectLinks, nil
}

// handleMeshCandidates validates and stores a device's mesh WireGuard public key, UDP port
// and LAN endpoint candidates (POST /v1/mesh/candidates, ADR-0034).
func (s *Server) handleMeshCandidates(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	if s.meshLimit.take("mesh:"+p.device.ID, 1) == 0 {
		writeErr(w, http.StatusTooManyRequests, "too many mesh discovery requests")
		return
	}
	var req api.MeshCandidatesRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validWGPublicKey(req.WGPublicKey) {
		writeErr(w, http.StatusBadRequest, "wgPublicKey must be a non-zero 32-byte base64 key")
		return
	}
	if req.MeshPort == 0 || req.MeshPort == math.MaxUint16 {
		writeErr(w, http.StatusBadRequest, "meshPort must be in 1..65534")
		return
	}
	if len(req.Candidates) > api.MaxMeshCandidates {
		writeErr(w, http.StatusBadRequest, "too many mesh candidates")
		return
	}
	cands := make([]api.MeshCandidate, 0, len(req.Candidates))
	seen := make(map[string]struct{}, len(req.Candidates))
	for _, c := range req.Candidates {
		if c.Kind != api.MeshCandidateLAN {
			writeErr(w, http.StatusBadRequest, "candidate kind must be lan")
			return
		}
		ap, err := netip.ParseAddrPort(c.Addr)
		if err != nil || !ap.IsValid() {
			writeErr(w, http.StatusBadRequest, "invalid candidate address")
			return
		}
		if ap.Port() != req.MeshPort {
			writeErr(w, http.StatusBadRequest, "candidate port must equal meshPort")
			return
		}
		addr := ap.Addr()
		if addr.Zone() != "" {
			writeErr(w, http.StatusBadRequest, "candidate address must not include a zone")
			return
		}
		addr = addr.Unmap()
		if !meshAddrAllowed(addr) || !meshLANAddr(addr) {
			writeErr(w, http.StatusBadRequest, "candidate address is not allowed (LAN candidates must be private addresses)")
			return
		}
		canon := netip.AddrPortFrom(addr, ap.Port()).String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		cands = append(cands, api.MeshCandidate{Addr: canon, Kind: api.MeshCandidateLAN})
	}
	now := s.now().UTC()
	// A mesh WireGuard key belongs to one device: a device that registered a peer's key would
	// make a third device rewrite its WireGuard peer for that key (review of #61).
	existing, err := s.cfg.Store.ListMeshCandidates(r.Context(), p.device.TenantID, now)
	if err != nil {
		s.internalErr(w, r, "list mesh candidates", err)
		return
	}
	for _, e := range existing {
		if e.DeviceID != p.device.ID && e.WGPublicKey == req.WGPublicKey {
			writeErr(w, http.StatusConflict, "wgPublicKey is registered by another device")
			return
		}
	}
	err = s.cfg.Store.UpsertMeshCandidates(r.Context(), store.MeshEntry{
		DeviceID:    p.device.ID,
		TenantID:    p.device.TenantID,
		WGPublicKey: req.WGPublicKey,
		MeshPort:    req.MeshPort,
		Candidates:  cands,
		UpdatedAt:   now,
		ExpiresAt:   now.Add(meshCandidateTTL),
	})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusForbidden, "device revoked or unknown")
		return
	}
	if err != nil {
		s.internalErr(w, r, "store mesh candidates", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleMeshPeers returns the same-tenant devices the caller may connect to directly
// (GET /v1/mesh/peers, ADR-0034).
func (s *Server) handleMeshPeers(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	if s.meshLimit.take("mesh:"+p.device.ID, 1) == 0 {
		writeErr(w, http.StatusTooManyRequests, "too many mesh discovery requests")
		return
	}
	empty := api.MeshPeersResponse{
		Peers:            []api.MeshPeer{},
		PollAfterSeconds: meshPeersPollAfterSec,
	}
	tp, err := s.tenantPolicy(r.Context(), p.device.TenantID)
	if err != nil {
		s.internalErr(w, r, "load tenant policy", err)
		return
	}
	if !tp.Mesh.DirectLinks {
		writeJSON(w, http.StatusOK, empty)
		return
	}
	tenantAct, err := s.cfg.Store.ActiveSnapshotsForTenant(r.Context(), p.device.TenantID)
	if err != nil {
		s.internalErr(w, r, "active snapshots", err)
		return
	}
	direct := make(map[string]bool, len(tenantAct))
	for _, a := range tenantAct {
		dl, err := snapshotDirectLinks(a.Snapshot.Envelope)
		if err != nil {
			s.internalErr(w, r, "decode snapshot", err)
			return
		}
		direct[a.Device.ID] = dl
	}
	if !direct[p.device.ID] {
		writeJSON(w, http.StatusOK, empty)
		return
	}
	now := s.now().UTC()
	entries, err := s.cfg.Store.ListMeshCandidates(r.Context(), p.device.TenantID, now)
	if err != nil {
		s.internalErr(w, r, "list mesh candidates", err)
		return
	}
	byDevice := make(map[string]store.MeshEntry, len(entries))
	for _, e := range entries {
		byDevice[e.DeviceID] = e
	}
	names := deviceDNSNames(tenantAct)
	var listed []store.Device
	for _, a := range tenantAct {
		d := a.Device
		if d.ID == p.device.ID || !direct[d.ID] {
			continue
		}
		if _, ok := byDevice[d.ID]; !ok {
			continue
		}
		if !meshPairAllowed(tp.Mesh.Rules, p.device, d) {
			continue
		}
		listed = append(listed, d)
	}
	ids := make([]string, len(listed))
	for i, d := range listed {
		ids[i] = d.ID
	}
	endpoints, err := s.cfg.Store.DeviceEndpoints(r.Context(), ids, now.Add(-edgeSessionTTL))
	if err != nil {
		s.internalErr(w, r, "device endpoints", err)
		return
	}
	peers := make([]api.MeshPeer, 0, len(listed))
	for _, d := range listed {
		entry := byDevice[d.ID]
		ip4, ip6 := tunneladdr.AddrAt(d.TunnelOffset)
		cands := slices.Clone(entry.Candidates)
		if ep := endpoints[d.ID]; ep != "" {
			if pub, ok := meshPublicCandidate(ep, entry.MeshPort); ok {
				cands = append(cands, pub)
			}
		}
		peers = append(peers, api.MeshPeer{
			DeviceID:    d.ID,
			UserID:      d.UserID,
			DNSName:     names[d.ID],
			TunnelIPv4:  ip4.String(),
			TunnelIPv6:  ip6.String(),
			WGPublicKey: entry.WGPublicKey,
			MeshPort:    entry.MeshPort,
			CertSerial:  d.CertSerial,
			Candidates:  cands,
		})
	}
	slices.SortFunc(peers, func(a, b api.MeshPeer) int {
		return cmp.Compare(a.DeviceID, b.DeviceID)
	})
	writeJSON(w, http.StatusOK, api.MeshPeersResponse{
		Peers:            peers,
		PollAfterSeconds: meshPeersPollAfterSec,
	})
}
