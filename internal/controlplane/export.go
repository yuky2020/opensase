package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

const (
	exportIDPrefix   = "exp_"
	maxExportNameLen = 64
	maxExportCAPEM   = 65536
	maxExportURLLen  = 2048
	maxExportAuthLen = 4096
	minExportSecret  = 16
	maxExportSecret  = 256
)

func validateExportRequest(req *api.ExportDestination) error {
	req.Name = strings.TrimSpace(req.Name)
	if n := utf8.RuneCountInString(req.Name); n < 1 || n > maxExportNameLen {
		return errors.New("name must be 1 to 64 characters")
	}
	if len(req.Streams) == 0 {
		return errors.New("streams must not be empty")
	}
	seen := make(map[string]bool, len(req.Streams))
	for _, st := range req.Streams {
		if st != api.ExportStreamFlows && st != api.ExportStreamAudit {
			return errors.New("streams must contain only flows or audit")
		}
		if seen[st] {
			return errors.New("streams must not contain duplicates")
		}
		seen[st] = true
	}

	switch req.Kind {
	case api.ExportKindSyslog:
		if req.URL != "" || req.Authorization != "" || req.SigningSecret != "" || req.ClearAuthorization || req.ClearSigningSecret {
			return errors.New("webhook fields must be empty for syslog destinations")
		}
		if strings.TrimSpace(req.Address) != req.Address {
			return errors.New("syslog address must be host:port")
		}
		host, portStr, err := net.SplitHostPort(req.Address)
		if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n") {
			return errors.New("syslog address must be host:port")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
			return errors.New("syslog port must be between 1 and 65535")
		}
		if len(req.CAPEM) > maxExportCAPEM {
			return errors.New("caPem must be at most 65536 bytes")
		}
		if req.CAPEM != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(req.CAPEM)) {
				return errors.New("caPem must contain at least one PEM certificate")
			}
		}
		return nil

	case api.ExportKindWebhook:
		if req.Address != "" || req.CAPEM != "" {
			return errors.New("syslog fields must be empty for webhook destinations")
		}
		if req.URL == "" || len(req.URL) > maxExportURLLen || strings.TrimSpace(req.URL) != req.URL {
			return errors.New("webhook url must be a valid https:// URL (at most 2048 characters)")
		}
		u, err := url.Parse(req.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(u.Hostname(), " \t\r\n") {
			return errors.New("webhook url must use https:// with a host and no credentials")
		}
		if p := u.Port(); p != "" {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != p {
				return errors.New("webhook url port must be between 1 and 65535")
			}
		}
		if len(req.Authorization) > maxExportAuthLen {
			return errors.New("authorization must be at most 4096 bytes")
		}
		if strings.ContainsAny(req.Authorization, "\r\n") {
			return errors.New("authorization must not contain CR or LF")
		}
		if req.ClearAuthorization && req.Authorization != "" {
			return errors.New("cannot both set and clear authorization")
		}
		if req.SigningSecret != "" && (len(req.SigningSecret) < minExportSecret || len(req.SigningSecret) > maxExportSecret) {
			return errors.New("signingSecret must be between 16 and 256 bytes")
		}
		if req.ClearSigningSecret && req.SigningSecret != "" {
			return errors.New("cannot both set and clear signingSecret")
		}
		return nil

	default:
		return errors.New("kind must be syslog or webhook")
	}
}

func toAPIExportDestination(d store.ExportDestination, st *api.ExportStatus) api.ExportDestination {
	streams := append([]string(nil), d.Streams...)
	if streams == nil {
		streams = []string{}
	}
	return api.ExportDestination{
		ID:               d.ID,
		Name:             d.Name,
		Kind:             d.Kind,
		Streams:          streams,
		Enabled:          d.Enabled,
		Address:          d.Address,
		CAPEM:            d.CAPEM,
		URL:              d.URL,
		HasAuthorization: d.Authorization != "",
		HasSigningSecret: d.SigningSecret != "",
		Status:           st,
	}
}

func (s *Server) exportStatusWithLag(ctx context.Context, tenantID, destID string) (*api.ExportStatus, error) {
	st, err := s.cfg.Store.ExportStatus(ctx, destID)
	if err != nil {
		return nil, err
	}
	lag, err := s.cfg.Store.ExportLag(ctx, tenantID, destID)
	if err != nil {
		return nil, err
	}
	st.Lag = lag
	return &st, nil
}

func (s *Server) handleListExports(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	dests, err := s.cfg.Store.ListExportDestinations(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "list export destinations", err)
		return
	}
	out := make([]api.ExportDestination, 0, len(dests))
	for _, d := range dests {
		st, err := s.exportStatusWithLag(r.Context(), t, d.ID)
		if err != nil {
			s.internalErr(w, r, "export status", err)
			return
		}
		out = append(out, toAPIExportDestination(d, st))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetExport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	d, err := s.cfg.Store.GetExportDestination(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown export destination")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get export destination", err)
		return
	}
	st, err := s.exportStatusWithLag(r.Context(), t, d.ID)
	if err != nil {
		s.internalErr(w, r, "export status", err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIExportDestination(d, st))
}

func (s *Server) handleCreateExport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.ExportDestination
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := validateExportRequest(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	now := s.now().UTC()
	row := store.ExportDestination{
		ID:            exportIDPrefix + hex.EncodeToString(raw),
		TenantID:      t,
		Name:          req.Name,
		Kind:          req.Kind,
		Streams:       append([]string(nil), req.Streams...),
		Enabled:       req.Enabled,
		Address:       req.Address,
		CAPEM:         req.CAPEM,
		URL:           req.URL,
		Authorization: req.Authorization,
		SigningSecret: req.SigningSecret,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.cfg.Store.CreateExportDestination(r.Context(), row); err != nil {
		switch {
		case errors.Is(err, store.ErrLimit):
			writeErr(w, http.StatusConflict, "at most 4 export destinations per tenant")
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusNotFound, "unknown tenant")
		default:
			s.internalErr(w, r, "create export destination", err)
		}
		return
	}
	s.log.InfoContext(r.Context(), "export destination created", "tenant", t, "id", row.ID, "kind", row.Kind)
	writeJSON(w, http.StatusCreated, toAPIExportDestination(row, &api.ExportStatus{}))
}

func (s *Server) handleUpdateExport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	existing, err := s.cfg.Store.GetExportDestination(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown export destination")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get export destination", err)
		return
	}
	var req api.ExportDestination
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Kind != existing.Kind {
		writeErr(w, http.StatusBadRequest, "export kind cannot be changed")
		return
	}
	if err := validateExportRequest(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	auth := existing.Authorization
	if req.ClearAuthorization {
		auth = ""
	} else if req.Authorization != "" {
		auth = req.Authorization
	}
	secret := existing.SigningSecret
	if req.ClearSigningSecret {
		secret = ""
	} else if req.SigningSecret != "" {
		secret = req.SigningSecret
	}
	row := store.ExportDestination{
		ID:            id,
		TenantID:      t,
		Name:          req.Name,
		Kind:          existing.Kind,
		Streams:       append([]string(nil), req.Streams...),
		Enabled:       req.Enabled,
		Address:       req.Address,
		CAPEM:         req.CAPEM,
		URL:           req.URL,
		Authorization: auth,
		SigningSecret: secret,
		CreatedAt:     existing.CreatedAt,
		UpdatedAt:     s.now().UTC(),
	}
	if err := s.cfg.Store.UpdateExportDestination(r.Context(), row); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown export destination")
			return
		}
		s.internalErr(w, r, "update export destination", err)
		return
	}
	s.exportShip.reset(id)
	st, err := s.exportStatusWithLag(r.Context(), t, id)
	if err != nil {
		s.internalErr(w, r, "export status", err)
		return
	}
	s.log.InfoContext(r.Context(), "export destination updated", "tenant", t, "id", row.ID, "kind", row.Kind)
	writeJSON(w, http.StatusOK, toAPIExportDestination(row, st))
}

func (s *Server) handleDeleteExport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	if err := s.cfg.Store.DeleteExportDestination(r.Context(), t, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown export destination")
			return
		}
		s.internalErr(w, r, "delete export destination", err)
		return
	}
	s.exportShip.forget(id)
	s.log.InfoContext(r.Context(), "export destination deleted", "tenant", t, "id", id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestExport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	d, err := s.cfg.Store.GetExportDestination(r.Context(), t, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "unknown export destination")
		return
	}
	if err != nil {
		s.internalErr(w, r, "get export destination", err)
		return
	}
	// Extend the HTTP response deadline beyond the 15s outbound timeout so a timed-out test
	// still returns 200 ExportTestResult{OK: false, Error: ...}.
	setDeadline(w, exportSendTimeout+5*time.Second)
	ev := api.ExportEvent{
		Type:   "test",
		Tenant: t,
		ID:     0,
		At:     s.now().UTC(),
		Event:  json.RawMessage(`{"message":"OpenSASE log export test"}`),
	}
	ctx, cancel := context.WithTimeout(r.Context(), exportSendTimeout)
	defer cancel()
	var res api.ExportTestResult
	if err := s.sendExportBatch(ctx, d, []api.ExportEvent{ev}); err != nil {
		res = api.ExportTestResult{OK: false, Error: sanitizeExportError(err)}
	} else {
		res = api.ExportTestResult{OK: true}
	}
	s.log.InfoContext(r.Context(), "export destination tested", "tenant", t, "id", d.ID, "kind", d.Kind, "ok", res.OK)
	writeJSON(w, http.StatusOK, res)
}
