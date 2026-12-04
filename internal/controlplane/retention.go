package controlplane

import (
	"errors"
	"net/http"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

func (s *Server) retentionResponse(r store.TenantRetention) api.TenantRetention {
	flow := s.cfg.FlowRetention
	if flow <= 0 {
		flow = DefaultFlowRetention
	}
	audit := s.cfg.AuditRetention
	if audit <= 0 {
		audit = DefaultAuditRetention
	}
	return api.TenantRetention{
		FlowDays:        r.FlowDays,
		ExperienceDays:  r.ExperienceDays,
		DefaultFlowDays: int(flow / (24 * time.Hour)),
		AuditDays:       int(audit / (24 * time.Hour)),
	}
}

func (s *Server) handleGetTenantRetention(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	stored, err := s.cfg.Store.GetTenantRetention(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get tenant retention", err)
		return
	}
	writeJSON(w, http.StatusOK, s.retentionResponse(stored))
}

func (s *Server) handlePutTenantRetention(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.TenantRetention
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.FlowDays < 0 || req.FlowDays > api.MaxRetentionDays || req.ExperienceDays < 0 || req.ExperienceDays > api.MaxRetentionDays {
		writeErr(w, http.StatusBadRequest, "flowDays and experienceDays must be between 0 and 365")
		return
	}
	row := store.TenantRetention{
		FlowDays:       req.FlowDays,
		ExperienceDays: req.ExperienceDays,
	}
	if err := s.cfg.Store.PutTenantRetention(r.Context(), t, row); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "tenant not found")
			return
		}
		s.internalErr(w, r, "store tenant retention", err)
		return
	}
	writeJSON(w, http.StatusOK, s.retentionResponse(row))
}
