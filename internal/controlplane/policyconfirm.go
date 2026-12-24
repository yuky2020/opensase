package controlplane

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

// A policy change can wait for confirmation, and is undone if nobody confirms it (ADR-0072).

const (
	minConfirmWithin  = 60   // seconds
	maxConfirmWithin  = 3600 // seconds
	policyConfirmTick = 5 * time.Second
)

var errConfirmWithin = errors.New("confirmWithin must be between 60 and 3600 seconds")

// confirmBy is the deadline of a change that waits seconds for confirmation; 0 does not wait.
func (s *Server) confirmBy(seconds int) (time.Time, error) {
	if seconds == 0 {
		return time.Time{}, nil
	}
	if seconds < minConfirmWithin || seconds > maxConfirmWithin {
		return time.Time{}, errConfirmWithin
	}
	return s.now().Add(time.Duration(seconds) * time.Second), nil
}

func (s *Server) handlePolicyPending(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	p, err := s.cfg.Store.GetPolicyPending(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, api.PolicyPending{})
		return
	}
	if err != nil {
		s.internalErr(w, r, "pending policy", err)
		return
	}
	out := api.PolicyPending{Version: p.Version, RevertTo: p.RevertTo, Deadline: p.Deadline.UTC(), Seconds: max(0, int(p.Deadline.Sub(s.now()).Seconds()))}
	vs, err := s.cfg.Store.ListPolicyVersions(r.Context(), t, p.Version+1, 1)
	if err != nil {
		s.internalErr(w, r, "pending policy", err)
		return
	}
	if len(vs) == 1 && vs[0].Version == p.Version {
		out.Actor, out.Note = vs[0].Actor, vs[0].Note
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleConfirmPolicy(w http.ResponseWriter, r *http.Request) {
	t, version, ok := s.policyVersionParam(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Store.ConfirmPolicy(r.Context(), t, version); err != nil {
		s.writePolicyWaitErr(w, r, version, err)
		return
	}
	s.log.InfoContext(r.Context(), "policy change confirmed", "tenant", t, "version", version, "by", adminFrom(r).actor())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevertPolicy(w http.ResponseWriter, r *http.Request) {
	t, version, ok := s.policyVersionParam(w, r)
	if !ok {
		return
	}
	v, tp, err := s.cfg.Store.RevertPolicy(r.Context(), t, version, store.PolicyChange{At: s.now(), Actor: adminFrom(r).actor()})
	if err != nil {
		s.writePolicyWaitErr(w, r, version, err)
		return
	}
	setAuditDetail(r, policyAuditDetail(v))
	s.log.InfoContext(r.Context(), "policy change undone", "tenant", t, "undone", version, "version", v.Version, "by", adminFrom(r).actor())
	if err := s.finishRevert(r.Context(), t, v.Version); err != nil {
		s.internalErr(w, r, "recompile", err) // policyConfirmLoop tries again
		return
	}
	w.Header().Set("ETag", policyETag(tp))
	writeJSON(w, http.StatusOK, toAPIPolicyVersion(v))
}

func (s *Server) policyVersionParam(w http.ResponseWriter, r *http.Request) (string, uint64, bool) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return "", 0, false
	}
	version, ok := parsePolicyVersion(chi.URLParam(r, "v"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "the version must be a number")
	}
	return t, version, ok
}

func (s *Server) writePolicyWaitErr(w http.ResponseWriter, r *http.Request, version uint64, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusConflict, "policy version "+strconv.FormatUint(version, 10)+" does not wait for confirmation: it was already confirmed or undone")
		return
	}
	s.internalErr(w, r, "policy confirmation", err)
}

func (s *Server) finishRevert(ctx context.Context, tenant string, version uint64) error {
	if err := s.applyPolicy(ctx, tenant); err != nil {
		return err
	}
	return s.cfg.Store.PolicyRevertDone(ctx, tenant, version)
}

// policyConfirmLoop undoes the changes nobody confirmed. The deadlines are in the database, so
// a restart or a change of leader only delays it.
func (s *Server) policyConfirmLoop(ctx context.Context) {
	t := time.NewTicker(policyConfirmTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.cfg.Store.IsLeader() {
			if err := s.revertUnconfirmed(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("undoing an unconfirmed policy change failed", "err", err)
			}
		}
	}
}

// revertUnconfirmed undoes the changes past their deadline, then sends every undone policy to
// its devices. A failure in one tenant does not stop the others.
func (s *Server) revertUnconfirmed(ctx context.Context) error {
	due, err := s.cfg.Store.DuePolicyPending(ctx, s.now())
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range due {
		v, _, err := s.cfg.Store.RevertPolicy(ctx, p.TenantID, p.Version, store.PolicyChange{At: s.now(), Actor: "system"})
		if errors.Is(err, store.ErrNotFound) {
			continue // confirmed or undone in the meantime
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.log.WarnContext(ctx, "policy change undone: nobody confirmed it in time", "tenant", p.TenantID, "undone", p.Version, "version", v.Version)
		q := policyAuditDetail(v)
		q.Set("undone", strconv.FormatUint(p.Version, 10))
		if err := s.cfg.Store.AddAudit(ctx, store.AuditEntry{
			At: s.now(), Actor: "system", TenantID: p.TenantID, Method: "policy.revert", Path: "/v1/admin/tenants/" + url.PathEscape(p.TenantID) + "/policy?" + q.Encode(), Status: http.StatusOK,
		}); err != nil {
			errs = append(errs, err)
		}
	}
	reverted, err := s.cfg.Store.RevertedPolicies(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for t, version := range reverted {
		if err := s.finishRevert(ctx, t, version); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
