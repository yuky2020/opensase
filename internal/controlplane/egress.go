package controlplane

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

const maxEgressMissing = 1024

// validEgressAddr parses raw and checks that it is a global unicast IPv4 or IPv6 address
// suitable as an Edge egress source (ADR-0045). Private RFC 1918 and ULA addresses are
// accepted because Edges may sit behind 1:1 NAT; loopback, link-local, multicast,
// unspecified, zoned and IPv4-mapped IPv6 addresses are rejected.
func validEgressAddr(raw string) (netip.Addr, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return netip.Addr{}, fmt.Errorf("invalid egress address %q", raw)
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || !a.IsValid() || a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("invalid egress address %q", raw)
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() || a.IsMulticast() || !a.IsGlobalUnicast() {
		return netip.Addr{}, fmt.Errorf("egress address %q must be a global unicast address", raw)
	}
	return a, nil
}

// filterEgressMissing keeps well-formed IP addresses reported missing on an Edge host,
// canonicalised, deduplicated and sorted (ADR-0045).
func filterEgressMissing(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, min(len(raw), maxEgressMissing))
	out := make([]string, 0, min(len(raw), maxEgressMissing))
	for _, s := range raw {
		if len(out) >= maxEgressMissing {
			break
		}
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !a.IsValid() || a.Zone() != "" || a.Is4In6() {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a.String())
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func (s *Server) handleGetEdgeEgress(w http.ResponseWriter, r *http.Request) {
	edgeID := chi.URLParam(r, "e")
	if _, err := s.cfg.Store.GetEdge(r.Context(), edgeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "edge not found")
			return
		}
		s.internalErr(w, r, "get edge", err)
		return
	}
	assignments, missing, err := s.cfg.Store.GetEdgeEgress(r.Context(), edgeID)
	if err != nil {
		s.internalErr(w, r, "get edge egress", err)
		return
	}
	writeJSON(w, http.StatusOK, api.EdgeEgress{
		Assignments: assignments,
		Missing:     missing,
	})
}

func (s *Server) handlePutEdgeEgress(w http.ResponseWriter, r *http.Request) {
	edgeID := chi.URLParam(r, "e")
	edge, err := s.cfg.Store.GetEdge(r.Context(), edgeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "edge not found")
			return
		}
		s.internalErr(w, r, "get edge", err)
		return
	}
	if edge.Revoked {
		writeErr(w, http.StatusConflict, "edge is revoked")
		return
	}

	var req api.EdgeEgress
	if !decodeJSON(w, r, &req) {
		return
	}

	seenTenants := make(map[string]struct{}, len(req.Assignments))
	usedAddrs := make(map[netip.Addr]string, len(req.Assignments)*2)
	clean := make([]api.EgressAssignment, 0, len(req.Assignments))

	for _, a := range req.Assignments {
		if a.TenantID == "" {
			writeErr(w, http.StatusBadRequest, "tenantId is required")
			return
		}
		if _, dup := seenTenants[a.TenantID]; dup {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("duplicate assignment for tenant %q", a.TenantID))
			return
		}
		seenTenants[a.TenantID] = struct{}{}

		if edge.TenantID != "" && a.TenantID != edge.TenantID {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("private edge %q only accepts assignments for tenant %q", edgeID, edge.TenantID))
			return
		}
		if _, err := s.cfg.Store.GetTenant(r.Context(), a.TenantID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown tenant %q", a.TenantID))
				return
			}
			s.internalErr(w, r, "get tenant", err)
			return
		}
		if len(a.Addresses) < 1 || len(a.Addresses) > 2 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("tenant %q must have 1 or 2 egress addresses", a.TenantID))
			return
		}
		var hasV4, hasV6 bool
		addrs := make([]string, 0, len(a.Addresses))
		for _, raw := range a.Addresses {
			addr, err := validEgressAddr(raw)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if addr.Is4() {
				if hasV4 {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("tenant %q has more than one IPv4 egress address", a.TenantID))
					return
				}
				hasV4 = true
			} else {
				if hasV6 {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("tenant %q has more than one IPv6 egress address", a.TenantID))
					return
				}
				hasV6 = true
			}
			if other, dup := usedAddrs[addr]; dup {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("egress address %s is already assigned to tenant %q on this edge", addr, other))
				return
			}
			usedAddrs[addr] = a.TenantID
			addrs = append(addrs, addr.String())
		}
		clean = append(clean, api.EgressAssignment{
			TenantID:  a.TenantID,
			Addresses: addrs,
		})
	}

	slices.SortFunc(clean, func(a, b api.EgressAssignment) int {
		return strings.Compare(a.TenantID, b.TenantID)
	})

	if err := s.cfg.Store.PutEdgeEgress(r.Context(), edgeID, clean); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusBadRequest, "unknown tenant")
			return
		}
		s.internalErr(w, r, "put edge egress", err)
		return
	}
	assignments, missing, err := s.cfg.Store.GetEdgeEgress(r.Context(), edgeID)
	if err != nil {
		s.internalErr(w, r, "get edge egress", err)
		return
	}
	s.log.InfoContext(r.Context(), "edge egress updated", "edge", edgeID, "tenants", len(assignments))
	writeJSON(w, http.StatusOK, api.EdgeEgress{
		Assignments: assignments,
		Missing:     missing,
	})
}

func (s *Server) handleGetTenantEgress(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	if _, err := s.cfg.Store.GetTenant(r.Context(), t); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "tenant not found")
			return
		}
		s.internalErr(w, r, "get tenant", err)
		return
	}
	edges, err := s.edgesFor(r.Context(), t, false)
	if err != nil {
		s.internalErr(w, r, "edges", err)
		return
	}
	assigned, err := s.cfg.Store.ListTenantEgress(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "list tenant egress", err)
		return
	}
	out := api.TenantEgress{Edges: make([]api.TenantEdgeEgress, 0, len(edges))}
	for _, ei := range edges {
		addrs := assigned[ei.ID]
		if addrs == nil {
			addrs = []string{}
		}
		out.Edges = append(out.Edges, api.TenantEdgeEgress{
			EdgeID:    ei.ID,
			Region:    ei.Region,
			Addresses: addrs,
		})
	}
	writeJSON(w, http.StatusOK, out)
}
