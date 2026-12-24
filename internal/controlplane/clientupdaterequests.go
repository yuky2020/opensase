package controlplane

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
	"github.com/yuky2020/opensase/pkg/version"
)

// Client update request lifetimes and validation limits (ADR-0065).
const (
	clientUpdateRequestTTL    = 30 * 24 * time.Hour
	clientUpdatePostponeHours = 24
	clientUpdateMaxDevices    = 500
	clientUpdateStatusMaxBody = 4 << 10
	clientUpdateMaxRequestID  = 64
	clientUpdateMaxErrorBytes = 200
)

// clientVersionUpToDate reports whether clientVersion parses as a release semver and is
// equal to or newer than target (ADR-0065). Empty, "dev" or unparseable versions and an
// empty or invalid target are never up to date.
func clientVersionUpToDate(clientVersion, target string) bool {
	t, ok := version.Parse(target)
	if !ok {
		return false
	}
	cur, ok := version.Parse(clientVersion)
	if !ok {
		return false
	}
	return !version.Newer(t, cur)
}

// dedupStrings returns in without duplicate elements, keeping the first occurrence of each.
func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func validUpdatePhase(phase string) bool {
	switch phase {
	case api.UpdatePhaseIdle,
		api.UpdatePhaseWaiting,
		api.UpdatePhaseDownloading,
		api.UpdatePhaseVerifying,
		api.UpdatePhaseInstalling,
		api.UpdatePhaseDone,
		api.UpdatePhaseFailed:
		return true
	default:
		return false
	}
}

func validUpdateRequestID(id string) bool {
	if len(id) > clientUpdateMaxRequestID {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		digit := c >= '0' && c <= '9'
		if !letter && !digit && c != '-' {
			return false
		}
	}
	return true
}

// cleanUpdateError sanitizes an untrusted error string reported by a device (ADR-0065):
// it keeps only valid UTF-8, replaces control characters with spaces, drops Unicode format
// characters (such as bidi overrides), collapses whitespace and cuts the result to at most
// 200 bytes without splitting a rune.
func cleanUpdateError(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			b.WriteByte(' ')
		case unicode.Is(unicode.Cf, r):
		default:
			b.WriteRune(r)
		}
	}
	collapsed := strings.Join(strings.Fields(b.String()), " ")
	return strings.TrimSpace(truncateUTF8(collapsed, clientUpdateMaxErrorBytes))
}

// handleCreateClientUpdateRequests stores update requests for the selected devices of a
// tenant and recompiles their snapshots so connected devices wake up (ADR-0065).
func (s *Server) handleCreateClientUpdateRequests(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.ClientUpdateRequestCreate
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.DeviceIDs) == 0 || len(req.DeviceIDs) > clientUpdateMaxDevices {
		writeErr(w, http.StatusBadRequest, "deviceIds must contain 1 to 500 devices")
		return
	}
	ids := dedupStrings(req.DeviceIDs)

	target := req.Version
	if target == "" {
		u, err := s.cfg.Store.GetTenantClientUpdates(r.Context(), t)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown tenant")
			return
		}
		if err != nil {
			s.internalErr(w, r, "get tenant client updates", err)
			return
		}
		target = s.effectiveClientVersion(u)
		if target == "" {
			writeErr(w, http.StatusBadRequest, "no version to request")
			return
		}
	} else {
		norm, valid := version.Parse(target)
		if !valid {
			writeErr(w, http.StatusBadRequest, "version must be a valid semver")
			return
		}
		target = norm
	}

	devs, err := s.cfg.Store.ListDevices(r.Context(), store.DeviceFilter{TenantID: t, IncludeRevoked: false})
	if err != nil {
		s.internalErr(w, r, "list devices", err)
		return
	}
	byID := make(map[string]store.Device, len(devs))
	for _, d := range devs {
		byID[d.ID] = d
	}
	for _, id := range ids {
		if _, found := byID[id]; !found {
			writeErr(w, http.StatusBadRequest, "unknown or revoked device")
			return
		}
	}

	postures, err := s.cfg.Store.DevicePostures(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "load device postures", err)
		return
	}

	now := s.now().UTC()
	expiresAt := now.Add(clientUpdateRequestTTL)
	actor := adminFrom(r).actor()

	requested := make([]string, 0, len(ids))
	upToDate := make([]string, 0)
	toStore := make([]store.ClientUpdateRequest, 0, len(ids))
	toCompile := make([]store.Device, 0, len(ids))
	reqIDs := make([]string, 0, len(ids))

	for _, id := range ids {
		if clientVersionUpToDate(postures[id].ClientVersion, target) {
			upToDate = append(upToDate, id)
			continue
		}
		reqID := uuid.NewString()
		requested = append(requested, id)
		reqIDs = append(reqIDs, reqID)
		toStore = append(toStore, store.ClientUpdateRequest{
			ID:          reqID,
			TenantID:    t,
			DeviceID:    id,
			Version:     target,
			RequestedBy: actor,
			CreatedAt:   now,
			ExpiresAt:   expiresAt,
		})
		toCompile = append(toCompile, byID[id])
	}

	if len(toStore) > 0 {
		if err := s.cfg.Store.PutClientUpdateRequests(r.Context(), toStore); err != nil {
			s.internalErr(w, r, "store client update requests", err)
			return
		}
		if _, err := s.compileDevices(r.Context(), t, toCompile); err != nil {
			// The requests are stored; devices will pick them up on their next hourly refresh.
			s.log.WarnContext(r.Context(), "recompile snapshots after client update request failed",
				"tenant", t, "version", target, "devices", requested, "err", err)
		}
		s.log.InfoContext(r.Context(), "client update requested",
			"tenant", t, "version", target, "devices", requested, "requests", reqIDs)
	}

	writeJSON(w, http.StatusOK, api.ClientUpdateRequestResult{
		Version:   target,
		Requested: requested,
		UpToDate:  upToDate,
	})
}

// handleCancelClientUpdateRequest deletes one open update request and recompiles its
// device's snapshot so connected devices learn of the cancellation (ADR-0065).
func (s *Server) handleCancelClientUpdateRequest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	deviceID, err := s.cfg.Store.DeleteClientUpdateRequest(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown update request")
		return
	}
	if err != nil {
		s.internalErr(w, r, "delete client update request", err)
		return
	}
	dev, err := s.cfg.Store.GetDevice(r.Context(), deviceID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.WarnContext(r.Context(), "load device after cancelling client update request",
				"tenant", t, "device", deviceID, "request", id, "err", err)
		}
	} else if !dev.Revoked {
		if _, err := s.compileDevices(r.Context(), t, []store.Device{dev}); err != nil {
			s.log.WarnContext(r.Context(), "recompile snapshot after cancelling client update request",
				"tenant", t, "device", deviceID, "request", id, "err", err)
		}
	}
	s.log.InfoContext(r.Context(), "client update request cancelled",
		"tenant", t, "device", deviceID, "request", id, "by", adminFrom(r).actor())
	w.WriteHeader(http.StatusNoContent)
}

// handleListClientUpdateDevices returns the update state of every non-revoked device of a
// tenant using by-tenant store maps (ADR-0065).
func (s *Server) handleListClientUpdateDevices(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	u, err := s.cfg.Store.GetTenantClientUpdates(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown tenant")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant client updates", err)
		return
	}
	eff := s.effectiveClientVersion(u)

	devs, err := s.cfg.Store.ListDevices(r.Context(), store.DeviceFilter{TenantID: t, IncludeRevoked: false})
	if err != nil {
		s.internalErr(w, r, "list devices", err)
		return
	}
	if len(devs) == 0 {
		writeJSON(w, http.StatusOK, []api.ClientUpdateDevice{})
		return
	}
	postures, err := s.cfg.Store.DevicePostures(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "load device postures", err)
		return
	}
	reqs, err := s.cfg.Store.ClientUpdateRequests(r.Context(), t, s.now())
	if err != nil {
		s.internalErr(w, r, "load client update requests", err)
		return
	}
	statuses, err := s.cfg.Store.ClientUpdateStatuses(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "load client update statuses", err)
		return
	}

	out := make([]api.ClientUpdateDevice, 0, len(devs))
	for _, d := range devs {
		clientVer := postures[d.ID].ClientVersion
		target := eff
		item := api.ClientUpdateDevice{
			DeviceID:      d.ID,
			ClientVersion: clientVer,
		}
		if req, hasReq := reqs[d.ID]; hasReq {
			target = req.Version
			item.Request = &api.PendingClientUpdate{
				ID:          req.ID,
				Version:     req.Version,
				RequestedBy: req.RequestedBy,
				CreatedAt:   req.CreatedAt.UTC(),
				ExpiresAt:   req.ExpiresAt.UTC(),
			}
		}
		item.UpToDate = clientVersionUpToDate(clientVer, target)
		if st, hasStatus := statuses[d.ID]; hasStatus {
			stCopy := st
			item.Status = &stCopy
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleClientUpdateStatus records a device's latest update status report (POST /v1/update-status,
// ADR-0065).
func (s *Server) handleClientUpdateStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := peerFrom(r.Context())
	if s.flowLimit.take("update:"+p.device.ID, 1) == 0 {
		writeErr(w, http.StatusTooManyRequests, "too many update status reports")
		return
	}
	var st api.ClientUpdateStatus
	if !decodeJSONLimit(w, r, &st, clientUpdateStatusMaxBody) {
		return
	}
	if !validUpdatePhase(st.Phase) {
		writeErr(w, http.StatusBadRequest, "unknown update phase")
		return
	}
	if !validUpdateRequestID(st.RequestID) {
		writeErr(w, http.StatusBadRequest, "requestId must be at most 64 letters, digits or hyphens")
		return
	}
	if st.Version != "" {
		norm, valid := version.Parse(st.Version)
		if !valid {
			writeErr(w, http.StatusBadRequest, "version must be empty or a valid semver")
			return
		}
		st.Version = norm
	}
	st.Error = cleanUpdateError(st.Error)
	st.ReportedAt = time.Time{}
	if err := s.cfg.Store.SetClientUpdateStatus(r.Context(), p.device.TenantID, p.device.ID, st, s.now().UTC()); err != nil {
		s.internalErr(w, r, "store client update status", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
