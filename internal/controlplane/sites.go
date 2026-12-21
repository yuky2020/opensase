package controlplane

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

// Branch sites and the active/standby connector pair (ADR-0041).

const (
	maxSiteNameLen = 64
	maxSiteSubnets = 32
	// siteAntiFlap refuses switching the active connector back within this window while the
	// current active one still has a live session.
	siteAntiFlap = 5 * time.Second
)

func parseSiteMappings(raw []api.SiteMapping) ([]store.SiteMapping, string) {
	if len(raw) > maxSiteSubnets {
		return nil, "mappings must list at most 32 entries"
	}
	if len(raw) == 0 {
		return nil, ""
	}
	out := make([]store.SiteMapping, 0, len(raw))
	for _, m := range raw {
		sub, err := netip.ParsePrefix(strings.TrimSpace(m.Subnet))
		if err != nil {
			return nil, "invalid mapping subnet: " + err.Error()
		}
		dst, err := netip.ParsePrefix(strings.TrimSpace(m.MappedTo))
		if err != nil {
			return nil, "invalid mapping target: " + err.Error()
		}
		out = append(out, store.SiteMapping{Subnet: sub.Masked(), MappedTo: dst.Masked()})
	}
	return out, ""
}

// siteFromRequest validates the writable fields of a site.
func siteFromRequest(req api.Site) (store.Site, string) {
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > maxSiteNameLen {
		return store.Site{}, "name must be 1-64 characters"
	}
	if req.Mode != api.SiteModeNAT && req.Mode != api.SiteModeRouted {
		return store.Site{}, "mode must be nat or routed"
	}
	if len(req.Subnets) == 0 || len(req.Subnets) > maxSiteSubnets {
		return store.Site{}, "subnets must list 1-32 CIDRs"
	}
	subnets := make([]netip.Prefix, 0, len(req.Subnets))
	for _, raw := range req.Subnets {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return store.Site{}, "invalid subnet: " + err.Error()
		}
		subnets = append(subnets, p.Masked())
	}
	mappings, msg := parseSiteMappings(req.Mappings)
	if msg != "" {
		return store.Site{}, msg
	}
	if len(req.Connectors) > api.MaxSiteConnectors {
		return store.Site{}, "a site has at most 2 connectors"
	}
	return store.Site{Name: name, Mode: req.Mode, Egress: req.Egress, Subnets: subnets, Mappings: mappings, Connectors: req.Connectors}, ""
}

// writeSiteStoreErr maps store errors of site writes to HTTP answers; it reports false for
// errors it does not know.
func writeSiteStoreErr(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "site not found")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "a site with this name exists")
	case errors.Is(err, store.ErrRouteOverlap), errors.Is(err, store.ErrDeviceInOtherSite), errors.Is(err, store.ErrSiteFull):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrSiteMappingMismatch):
		writeErr(w, http.StatusConflict, "connector mappings differ from the site")
	case errors.Is(err, store.ErrInvalidRoute), errors.Is(err, store.ErrInvalidSiteConnector), errors.Is(err, store.ErrInvalidSiteMapping):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		return false
	}
	return true
}

// siteView builds the API form of st with the live state of its connectors.
func (s *Server) siteView(ctx context.Context, st store.Site) (api.Site, error) {
	out := api.Site{
		ID: st.ID, Name: st.Name, Mode: st.Mode, Egress: st.Egress, Connectors: st.Connectors, Active: st.Active,
		Epoch: st.Epoch, CreatedAt: st.CreatedAt, UpdatedAt: st.UpdatedAt,
		Subnets: make([]string, 0, len(st.Subnets)),
	}
	for _, p := range st.Subnets {
		out.Subnets = append(out.Subnets, p.String())
	}
	if len(st.Mappings) > 0 {
		out.Mappings = make([]api.SiteMapping, 0, len(st.Mappings))
		for _, m := range st.Mappings {
			out.Mappings = append(out.Mappings, api.SiteMapping{Subnet: m.Subnet.String(), MappedTo: m.MappedTo.String()})
		}
	}
	if len(st.Connectors) == 0 {
		return out, nil
	}
	sessions, err := s.cfg.Store.DeviceSessions(ctx, st.Connectors)
	if err != nil {
		return api.Site{}, err
	}
	now := s.now()
	for _, id := range st.Connectors {
		cs := api.SiteConnectorStatus{DeviceID: id, Active: id == st.Active}
		if d, err := s.cfg.Store.GetDevice(ctx, id); err == nil {
			cs.Name = d.Name
		} else if !errors.Is(err, store.ErrNotFound) {
			return api.Site{}, err
		}
		if sess, ok := sessions[id]; ok {
			cs.EdgeID, cs.LastSeen = sess.EdgeID, sess.UpdatedAt
			cs.Online = now.Sub(sess.UpdatedAt) <= edgeSessionTTL
		}
		if p, err := s.cfg.Store.DevicePosture(ctx, id); err == nil {
			cs.Version = p.ClientVersion
		} else if !errors.Is(err, store.ErrNotFound) {
			return api.Site{}, err
		}
		out.Status = append(out.Status, cs)
	}
	return out, nil
}

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	sites, err := s.cfg.Store.ListSites(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "list sites", err)
		return
	}
	out := make([]api.Site, 0, len(sites))
	for _, st := range sites {
		v, err := s.siteView(r.Context(), st)
		if err != nil {
			s.internalErr(w, r, "site status", err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetSite(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	st, err := s.cfg.Store.GetSite(r.Context(), t, chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get site", err)
		return
	}
	v, err := s.siteView(r.Context(), st)
	if err != nil {
		s.internalErr(w, r, "site status", err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.Site
	if !decodeJSON(w, r, &req) {
		return
	}
	st, msg := siteFromRequest(req)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	st.ID, st.TenantID = uuid.NewString(), t
	st, err := s.cfg.Store.CreateSite(r.Context(), st, s.now())
	if err != nil {
		if !writeSiteStoreErr(w, err) {
			s.internalErr(w, r, "create site", err)
		}
		return
	}
	if err := errors.Join(s.recompileSiteRules(r.Context(), t), s.recompileEgress(r.Context(), t, st)); err != nil {
		s.internalErr(w, r, "recompile", err)
		return
	}
	v, err := s.siteView(r.Context(), st)
	if err != nil {
		s.internalErr(w, r, "site status", err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handlePutSite(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.Site
	if !decodeJSON(w, r, &req) {
		return
	}
	st, msg := siteFromRequest(req)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	st.ID, st.TenantID = chi.URLParam(r, "id"), t
	prev, err := s.cfg.Store.GetSite(r.Context(), t, st.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get site", err)
		return
	}
	st, err = s.cfg.Store.UpdateSite(r.Context(), st, s.now())
	if err != nil {
		if !writeSiteStoreErr(w, err) {
			s.internalErr(w, r, "update site", err)
		}
		return
	}
	if err := errors.Join(s.recompileSiteRules(r.Context(), t), s.recompileEgress(r.Context(), t, prev, st)); err != nil {
		s.internalErr(w, r, "recompile", err)
		return
	}
	v, err := s.siteView(r.Context(), st)
	if err != nil {
		s.internalErr(w, r, "site status", err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	prev, err := s.cfg.Store.GetSite(r.Context(), t, chi.URLParam(r, "id"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalErr(w, r, "get site", err)
		return
	}
	if err := s.cfg.Store.DeleteSite(r.Context(), t, chi.URLParam(r, "id")); err != nil {
		if !writeSiteStoreErr(w, err) {
			s.internalErr(w, r, "delete site", err)
		}
		return
	}
	if err := errors.Join(s.recompileSiteRules(r.Context(), t), s.recompileEgress(r.Context(), t, prev)); err != nil {
		s.internalErr(w, r, "recompile", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleSiteActive is POST /v1/site/active: the calling Branch Connector became the VRRP
// master of its site and claims the site's routes (ADR-0041).
func (s *Server) handleSiteActive(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	var req api.SiteActiveRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.SiteID == "" {
		writeErr(w, http.StatusBadRequest, "siteId is required")
		return
	}
	mappings, msg := parseSiteMappings(req.Mappings)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	st, changed, err := s.cfg.Store.ClaimSiteActive(r.Context(), p.device.TenantID, req.SiteID, p.device.ID, mappings, s.now(), siteAntiFlap, edgeSessionTTL)
	if errors.Is(err, store.ErrSiteForbidden) {
		writeErr(w, http.StatusForbidden, "not a connector of this site")
		return
	}
	if err != nil {
		if !writeSiteStoreErr(w, err) {
			s.internalErr(w, r, "claim site", err)
		}
		return
	}
	if changed {
		s.log.InfoContext(r.Context(), "site active connector changed", "tenant", st.TenantID, "site", st.ID, "active", st.Active, "epoch", st.Epoch)
		if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), store.AuditEntry{
			At: s.now(), Actor: "device:" + p.device.ID, TenantID: st.TenantID, Method: "site.active",
			Path: "site=" + st.ID + " epoch=" + strconv.FormatUint(st.Epoch, 10), Status: http.StatusOK,
		}); err != nil {
			s.log.ErrorContext(r.Context(), "audit write failed", "err", err)
		}
		// The site exit moves with the active connector (ADR-0060).
		if full, err := s.cfg.Store.GetSite(r.Context(), st.TenantID, st.ID); err != nil {
			s.internalErr(w, r, "get site", err)
			return
		} else if err := s.recompileEgress(r.Context(), st.TenantID, full); err != nil {
			s.internalErr(w, r, "recompile", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, api.SiteActiveResponse{SiteID: st.ID, Active: st.Active, Epoch: st.Epoch})
}
