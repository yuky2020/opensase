package edge

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/yuky2020/opensase/pkg/geoip"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Country and ASN firewall criteria (ADR-0044). The Edge computes the union of
// destination countries and ASNs referenced by its devices' compiled policies,
// fetches only those ranges from the Control Plane (GET /v1/edge/geo) with ETag
// revalidation, and keeps the last good subset when a refresh fails. Until a
// subset covering the current wanted set is loaded, fillGeo leaves GeoKnown
// false so the evaluator answers "ask" and the cloud decision path decides.

const (
	geoSyncInterval = 30 * time.Second
	geoRefresh      = 6 * time.Hour
)

type geoWanted struct {
	countries []string // sorted, deduplicated
	asns      []uint32 // sorted, deduplicated
}

type geoSet struct {
	sub       *geoip.Subset
	countries []string // sorted, deduplicated
	asns      []uint32 // sorted, deduplicated
	etag      string
	at        time.Time
}

func (g *geoSet) covers(countries []string, asns []uint32) bool {
	return g != nil && g.sub != nil && isSubsetSorted(countries, g.countries) && isSubsetSorted(asns, g.asns)
}

func isSubsetSorted[T cmp.Ordered](want, have []T) bool {
	i, j := 0, 0
	for i < len(want) && j < len(have) {
		switch cmp.Compare(want[i], have[j]) {
		case 0:
			i++
			j++
		case 1:
			j++
		default:
			return false
		}
	}
	return i == len(want)
}

// wantedGeo returns the sorted, deduplicated union of destination countries and
// ASNs across the tenant and user rules of all registered devices' policies.
func (e *Edge) wantedGeo() (countries []string, asns []uint32) {
	e.reg.mu.Lock()
	defer e.reg.mu.Unlock()
	for _, d := range e.reg.devices {
		if c := d.compiled.Load(); c != nil {
			cc, as := c.GeoSets()
			countries = append(countries, cc...)
			asns = append(asns, as...)
		}
	}
	slices.Sort(countries)
	slices.Sort(asns)
	return slices.Compact(countries), slices.Compact(asns)
}

// updateWantedGeo recomputes the wanted sets and caches them for lock-free
// reads on the packet filter hot path.
func (e *Edge) updateWantedGeo() (countries []string, asns []uint32) {
	countries, asns = e.wantedGeo()
	e.geoWant.Store(&geoWanted{countries: countries, asns: asns})
	return countries, asns
}

// fillGeo populates f.DstCountry and f.DstASN from the loaded Edge subset when
// the wanted set is empty or covered by the loaded subset, setting f.GeoKnown
// to true. Otherwise f.GeoKnown stays false so the evaluator answers "ask" and
// defers to the Control Plane.
func (e *Edge) fillGeo(f *policy.Flow) {
	f.DstCountry = ""
	f.DstASN = 0
	f.GeoKnown = false
	w := e.geoWant.Load()
	if w == nil || (len(w.countries) == 0 && len(w.asns) == 0) {
		if cur := e.geo.Load(); cur != nil && cur.sub != nil && f.DstIP != "" {
			if ip, err := netip.ParseAddr(f.DstIP); err == nil {
				f.DstCountry, f.DstASN = cur.sub.Lookup(ip)
			}
		}
		f.GeoKnown = true
		return
	}
	cur := e.geo.Load()
	if !cur.covers(w.countries, w.asns) {
		return
	}
	f.GeoKnown = true
	if f.DstIP == "" {
		return
	}
	if ip, err := netip.ParseAddr(f.DstIP); err == nil {
		f.DstCountry, f.DstASN = cur.sub.Lookup(ip)
	}
}

// syncGeo fetches the geo/ASN subset when the wanted set changed or is due for
// its periodic refresh. On error, the previous subset stays in service.
func (e *Edge) syncGeo(ctx context.Context, now time.Time) error {
	countries, asns := e.updateWantedGeo()
	cur := e.geo.Load()
	if len(countries) == 0 && len(asns) == 0 {
		if cur != nil {
			e.geo.Store(nil)
		}
		return nil
	}
	same := cur != nil && slices.Equal(cur.countries, countries) && slices.Equal(cur.asns, asns)
	if same && now.Sub(cur.at) < geoRefresh {
		return nil
	}
	gc, ok := e.cp.(geoClient)
	if !ok {
		return errors.New("edge: control plane client does not support geo sync")
	}
	etag := ""
	if same {
		etag = cur.etag
	}
	fctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	body, newTag, notModified, err := gc.Geo(fctx, countries, asns, etag)
	if err != nil {
		return err
	}
	if notModified {
		if cur != nil {
			e.geo.Store(&geoSet{sub: cur.sub, countries: cur.countries, asns: cur.asns, etag: cur.etag, at: now})
		}
		return nil
	}
	sub, err := geoip.ParseSubset(bytes.NewReader(body))
	if err != nil {
		return err
	}
	if newTag == "" && sub.Version != "" {
		newTag = `"` + sub.Version + `"`
	}
	e.geo.Store(&geoSet{sub: sub, countries: countries, asns: asns, etag: newTag, at: now})
	e.log.Info("geo data updated", "countries", len(countries), "asns", len(asns), "ranges", sub.Ranges(), "bytes", len(body))
	return nil
}

func (e *Edge) geoLoop(ctx context.Context) {
	t := time.NewTicker(geoSyncInterval)
	defer t.Stop()
	for {
		if err := e.syncGeo(ctx, time.Now()); err != nil && ctx.Err() == nil {
			e.log.Warn("geo sync failed; keeping the current subset", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
