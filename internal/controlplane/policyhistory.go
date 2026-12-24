package controlplane

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

// Policy history (ADR-0071).

const (
	policyHistoryKeep = 365 * 24 * time.Hour
	policyHistoryMin  = 20 // newest versions of a tenant kept whatever their age
	policyHistoryPage = 50
	maxPolicyNote     = 500 // characters
)

// policyNote cleans the note of a change.
func policyNote(v string) (string, error) {
	v = strings.TrimSpace(v)
	if !utf8.ValidString(v) || utf8.RuneCountInString(v) > maxPolicyNote {
		return "", errors.New("note must be text of at most 500 characters")
	}
	if strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", errors.New("note must be one line of printable text")
	}
	return v, nil
}

func toAPIPolicyVersion(v store.PolicyVersion) api.PolicyVersion {
	return api.PolicyVersion{
		Version: v.Version, At: v.At.UTC(), Actor: v.Actor, Note: v.Note, Origin: v.Origin, RestoredFrom: v.RestoredFrom,
		SHA256: hex.EncodeToString(v.SHA256), Current: v.Current, Erased: v.Erased,
	}
}

// parsePolicyVersion reads a version number (it fits the database's signed column).
func parsePolicyVersion(v string) (uint64, bool) {
	n, err := strconv.ParseUint(v, 10, 63)
	return n, err == nil
}

func (s *Server) handleListPolicyVersions(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var before uint64
	if v := q.Get("before"); v != "" {
		if before, ok = parsePolicyVersion(v); !ok || before == 0 {
			writeErr(w, http.StatusBadRequest, "before must be a version number")
			return
		}
	}
	limit := policyHistoryPage
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeErr(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	vs, err := s.cfg.Store.ListPolicyVersions(r.Context(), t, before, limit+1)
	if err != nil {
		s.internalErr(w, r, "list policy versions", err)
		return
	}
	out := api.PolicyVersions{Versions: []api.PolicyVersion{}}
	if len(vs) > limit {
		vs = vs[:limit]
		out.Next = vs[limit-1].Version
	}
	for _, v := range vs {
		out.Versions = append(out.Versions, toAPIPolicyVersion(v))
	}
	writeJSON(w, http.StatusOK, out)
}

// policyAt returns the policy of a version. For the version in force, the policy itself is
// the answer even if its copy in the history was erased.
func (s *Server) policyAt(ctx context.Context, t string, version uint64) (api.TenantPolicy, error) {
	v, p, err := s.cfg.Store.GetPolicyVersion(ctx, t, version)
	if errors.Is(err, store.ErrPolicyErased) && v.Current {
		return s.cfg.Store.GetTenantPolicy(ctx, t)
	}
	return p, err
}

// writePolicyVersionErr answers for an error of policyAt.
func (s *Server) writePolicyVersionErr(w http.ResponseWriter, r *http.Request, version uint64, err error) {
	n := strconv.FormatUint(version, 10)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "policy version "+n+" does not exist or is no longer kept")
	case errors.Is(err, store.ErrPolicyErased):
		writeErr(w, http.StatusGone, "the content of policy version "+n+" was removed together with a user it named")
	default:
		s.internalErr(w, r, "policy version", err)
	}
}

func (s *Server) handlePolicyDiff(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	from, ok1 := parsePolicyVersion(r.URL.Query().Get("from"))
	to, ok2 := parsePolicyVersion(r.URL.Query().Get("to"))
	if !ok1 || !ok2 {
		writeErr(w, http.StatusBadRequest, "from and to must be version numbers")
		return
	}
	var ps [2]api.TenantPolicy
	for i, v := range []uint64{from, to} {
		p, err := s.policyAt(r.Context(), t, v)
		if err != nil {
			s.writePolicyVersionErr(w, r, v, err)
			return
		}
		ps[i] = p
	}
	d, err := diffPolicies(ps[0], ps[1])
	if err != nil {
		s.internalErr(w, r, "compare policies", err)
		return
	}
	d.From, d.To = from, to
	writeJSON(w, http.StatusOK, d)
}

// handleRestorePolicy saves the policy of an old version as a new version, through the same
// checks as any other save: what was valid then may name a site or a connector deleted since.
func (s *Server) handleRestorePolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	version, ok := parsePolicyVersion(chi.URLParam(r, "v"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "the version must be a number")
		return
	}
	var req api.PolicyRestore
	if !decodeJSON(w, r, &req) {
		return
	}
	note, err := policyNote(req.Note)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	confirmBy, err := s.confirmBy(req.ConfirmWithin)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, tp, err := s.cfg.Store.GetPolicyVersion(r.Context(), t, version)
	if err != nil {
		s.writePolicyVersionErr(w, r, version, err)
		return
	}
	v, ok := s.savePolicy(w, r, t, tp, store.PolicyChange{Note: note, Origin: api.PolicyOriginRestore, RestoredFrom: version, ConfirmBy: confirmBy})
	if !ok {
		return
	}
	s.log.InfoContext(r.Context(), "policy restored", "tenant", t, "from", version, "version", v.Version, "by", adminFrom(r).actor())
	writeJSON(w, http.StatusOK, toAPIPolicyVersion(v))
}
