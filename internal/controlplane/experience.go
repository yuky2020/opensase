package controlplane

import (
	"context"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

func (s *Server) handleExperience(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	now := s.now()
	since := now.Add(-24 * time.Hour)
	minSince := now.Add(-30 * 24 * time.Hour)
	if sStr := r.URL.Query().Get("since"); sStr != "" {
		sec, err := strconv.ParseInt(sStr, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid since parameter")
			return
		}
		since = time.Unix(sec, 0)
	}
	if since.Before(minSince) {
		since = minSince
	}
	deviceID := r.URL.Query().Get("device")
	groups := expGroups{}
	if err := s.cfg.Store.EachExperience(r.Context(), t, since, deviceID, groups.add); err != nil {
		s.internalErr(w, r, "load experience", err)
		return
	}
	writeJSON(w, http.StatusOK, groups.summaries())
}

func (s *Server) validateProbe(ctx context.Context, pr api.ExperienceSample, now time.Time) bool {
	if pr.At.Before(now.Add(-24*time.Hour)) || pr.At.After(now.Add(5*time.Minute)) {
		return false
	}
	if !s.isKnownEdge(ctx, pr.EdgeID) {
		return false
	}
	if !(pr.RTTms >= 0 && pr.RTTms <= 60000) {
		return false
	}
	if !(pr.DNSms >= 0 && pr.DNSms <= 60000) {
		return false
	}
	if !(pr.LossPct >= 0 && pr.LossPct <= 100) {
		return false
	}
	switch policy.NetworkType(pr.Network) {
	case "", policy.NetworkWiFi, policy.NetworkCellular, policy.NetworkRoaming, policy.NetworkEthernet, policy.NetworkUnknown:
	default:
		return false
	}
	return true
}

func (s *Server) isKnownEdge(ctx context.Context, edgeID string) bool {
	if edgeID == "" {
		return false
	}
	for _, e := range s.cfg.Edges {
		if e.ID == edgeID {
			return true
		}
	}
	e, err := s.cfg.Store.GetEdge(ctx, edgeID)
	return err == nil && !e.Revoked
}

func nearestRankPercentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	n := int(math.Ceil((p / 100.0) * float64(len(sorted))))
	if n < 1 {
		n = 1
	}
	if n > len(sorted) {
		n = len(sorted)
	}
	return sorted[n-1]
}

type expGroupKey struct {
	deviceID string
	edgeID   string
}

// expMaxValues bounds the measurements kept per device and Edge for the percentiles.
const expMaxValues = 4096

// expValues keeps evenly spaced values of a series: when it is full it drops every second one
// and from then on takes half as many. Percentiles are exact up to expMaxValues values.
type expValues struct {
	v    []float64
	skip int // values to skip between two kept ones
	seen int
}

func (e *expValues) add(x float64) {
	if e.seen%(e.skip+1) == 0 {
		if len(e.v) == expMaxValues {
			for i := range expMaxValues / 2 {
				e.v[i] = e.v[2*i]
			}
			e.v = e.v[:expMaxValues/2]
			e.skip = 2*e.skip + 1
		}
		e.v = append(e.v, x)
	}
	e.seen++
}

type expGroup struct {
	count   int
	lossSum float64
	last    time.Time
	rtt     expValues
	dns     expValues
}

// expGroups collects samples per device and Edge in bounded memory.
type expGroups map[expGroupKey]*expGroup

func (g expGroups) add(r store.ExperienceRow) {
	k := expGroupKey{deviceID: r.DeviceID, edgeID: r.EdgeID}
	e := g[k]
	if e == nil {
		e = &expGroup{}
		g[k] = e
	}
	e.count++
	e.lossSum += r.LossPct
	if r.At.After(e.last) {
		e.last = r.At
	}
	if r.RTTms > 0 {
		e.rtt.add(r.RTTms)
	}
	if r.DNSms > 0 {
		e.dns.add(r.DNSms)
	}
}

func (g expGroups) summaries() []api.ExperienceSummary {
	summaries := make([]api.ExperienceSummary, 0, len(g))
	for k, group := range g {
		rtts, dnss := group.rtt.v, group.dns.v
		slices.Sort(rtts)
		slices.Sort(dnss)
		var rttP50, rttP95, dnsP50 float64
		if len(rtts) > 0 {
			rttP50 = nearestRankPercentile(rtts, 50)
			rttP95 = nearestRankPercentile(rtts, 95)
		}
		if len(dnss) > 0 {
			dnsP50 = nearestRankPercentile(dnss, 50)
		}
		summaries = append(summaries, api.ExperienceSummary{
			DeviceID: k.deviceID,
			EdgeID:   k.edgeID,
			Samples:  group.count,
			RTTp50:   rttP50,
			RTTp95:   rttP95,
			LossPct:  group.lossSum / float64(group.count),
			DNSp50:   dnsP50,
			Last:     group.last,
		})
	}
	slices.SortFunc(summaries, func(a, b api.ExperienceSummary) int {
		if c := strings.Compare(a.DeviceID, b.DeviceID); c != 0 {
			return c
		}
		return strings.Compare(a.EdgeID, b.EdgeID)
	})
	return summaries
}
