package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
	"github.com/yuky2020/opensase/pkg/version"
)

func (s *Server) releaseVersion() string {
	if s.cfg.Version != "" {
		v, ok := version.Parse(s.cfg.Version)
		if !ok {
			return ""
		}
		return v
	}
	return version.Release()
}

func (s *Server) effectiveClientVersion(u store.TenantClientUpdates) string {
	if u.RecommendedVersion != "" {
		return u.RecommendedVersion
	}
	return s.releaseVersion()
}

func (s *Server) clientReleaseURL(ver string) string {
	if ver == "" {
		return ""
	}
	u := strings.ReplaceAll(s.cfg.ClientReleaseURL, "{version}", ver)
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u
}

func (s *Server) clientUpdatesResponse(u store.TenantClientUpdates) api.TenantClientUpdates {
	eff := s.effectiveClientVersion(u)
	auto := u.AutoUpdate
	if auto == "" {
		auto = "off"
	}
	return api.TenantClientUpdates{
		RecommendedVersion: u.RecommendedVersion,
		AutoUpdate:         auto,
		EffectiveVersion:   eff,
		ReleaseURL:         s.clientReleaseURL(eff),
	}
}

// deviceClientUpdate returns the client release offered to dev on GET /v1/edges (ADR-0043,
// ADR-0065). An open update request for dev that is newer than its reported version, or when
// its version is unknown, overrides the tenant version and release URL and sets Request.
func (s *Server) deviceClientUpdate(ctx context.Context, dev store.Device) (*api.ClientUpdate, error) {
	u, err := s.cfg.Store.GetTenantClientUpdates(ctx, dev.TenantID)
	if err != nil {
		return nil, err
	}
	auto := u.AutoUpdate
	if auto == "" {
		auto = "off"
	}
	req, err := s.cfg.Store.ClientUpdateRequest(ctx, dev.ID, s.now())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err == nil {
		dp, perr := s.cfg.Store.DevicePosture(ctx, dev.ID)
		if perr != nil && !errors.Is(perr, store.ErrNotFound) {
			return nil, perr
		}
		clientVer := ""
		if perr == nil {
			clientVer = dp.ClientVersion
		}
		if !clientVersionUpToDate(clientVer, req.Version) {
			return &api.ClientUpdate{
				Version:    req.Version,
				ReleaseURL: s.clientReleaseURL(req.Version),
				AutoUpdate: auto,
				Request: &api.ClientUpdateRequest{
					ID:            req.ID,
					PostponeHours: clientUpdatePostponeHours,
				},
			}, nil
		}
	}
	eff := s.effectiveClientVersion(u)
	if eff == "" {
		return nil, nil
	}
	return &api.ClientUpdate{
		Version:    eff,
		ReleaseURL: s.clientReleaseURL(eff),
		AutoUpdate: auto,
	}, nil
}

func validateAutoUpdate(s string) bool {
	if s == "off" {
		return true
	}
	if len(s) != 11 || s[2] != ':' || s[5] != '-' || s[8] != ':' {
		return false
	}
	sh, ok1 := parseTwoDigits(s[0:2], 23)
	sm, ok2 := parseTwoDigits(s[3:5], 59)
	eh, ok3 := parseTwoDigits(s[6:8], 23)
	em, ok4 := parseTwoDigits(s[9:11], 59)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return false
	}
	return sh != eh || sm != em
}

func parseTwoDigits(s string, maxVal int) (int, bool) {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return 0, false
	}
	v := int(s[0]-'0')*10 + int(s[1]-'0')
	if v > maxVal {
		return 0, false
	}
	return v, true
}

func (s *Server) handleGetTenantClientUpdates(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	stored, err := s.cfg.Store.GetTenantClientUpdates(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant client updates", err)
		return
	}
	writeJSON(w, http.StatusOK, s.clientUpdatesResponse(stored))
}

func (s *Server) handlePutTenantClientUpdates(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.TenantClientUpdates
	if !decodeJSON(w, r, &req) {
		return
	}
	rec := req.RecommendedVersion
	if rec != "" {
		norm, ok := version.Parse(rec)
		if !ok {
			writeErr(w, http.StatusBadRequest, "recommendedVersion must be empty or a valid semver")
			return
		}
		rec = norm
	}
	if !validateAutoUpdate(req.AutoUpdate) {
		writeErr(w, http.StatusBadRequest, `autoUpdate must be "off" or "HH:MM-HH:MM" with start != end`)
		return
	}
	row := store.TenantClientUpdates{
		RecommendedVersion: rec,
		AutoUpdate:         req.AutoUpdate,
	}
	if err := s.cfg.Store.PutTenantClientUpdates(r.Context(), t, row); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "tenant not found")
			return
		}
		s.internalErr(w, r, "store tenant client updates", err)
		return
	}
	writeJSON(w, http.StatusOK, s.clientUpdatesResponse(row))
}
