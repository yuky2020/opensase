package controlplane

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/geoip"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Country and ASN geolocation data (ADR-0044). Each Control Plane replica downloads the
// configured DB-IP Lite country and/or ASN CSV files weekly, parses them into sorted range
// tables in memory, uses them to evaluate /v1/decide and /v1/admin/.../policy-test and to
// tag FlowRecord.Country, and serves filtered JSON subsets to Edges at GET /v1/edge/geo.

// Geolocation defaults and Edge query bounds.
const (
	DefaultGeoRefresh   = 7 * 24 * time.Hour
	geoRetryDelay       = time.Hour
	geoDownloadTimeout  = 2 * time.Minute
	maxEdgeGeoCountries = 300
	maxEdgeGeoASNs      = 1000
)

type geoState struct {
	country  *geoip.DB
	asn      *geoip.DB
	db       *geoip.DB
	oldestAt time.Time
}

func (s *Server) geoDB() *geoip.DB {
	if st := s.geo.Load(); st != nil {
		return st.db
	}
	return nil
}

func (s *Server) setGeo(country, asn *geoip.DB) {
	merged := geoip.Merge(country, asn)
	if merged == nil {
		s.geo.Store(nil)
		return
	}
	s.geo.Store(&geoState{
		country:  country,
		asn:      asn,
		db:       merged,
		oldestAt: merged.LoadedAt,
	})
}

func (s *Server) geoAgeSeconds(now time.Time) float64 {
	st := s.geo.Load()
	if st == nil || st.oldestAt.IsZero() {
		return -1
	}
	return now.Sub(st.oldestAt).Seconds()
}

// geoLoop downloads the configured country and ASN databases at startup and weekly
// thereafter. When a refresh fails, the previous data stays in service.
func (s *Server) geoLoop(ctx context.Context) {
	if s.cfg.GeoCountryURL == "" && s.cfg.GeoASNURL == "" {
		return
	}
	refresh := s.cfg.GeoRefresh
	if refresh <= 0 {
		refresh = DefaultGeoRefresh
	}
	for {
		err := s.refreshGeo(ctx)
		wait := refresh
		if err != nil {
			wait = min(refresh, geoRetryDelay)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// refreshGeo fetches any configured country and ASN files and atomically swaps the loaded
// tables. Each file is optional and refreshed independently; failures keep prior data.
func (s *Server) refreshGeo(ctx context.Context) error {
	var curCountry, curASN *geoip.DB
	if st := s.geo.Load(); st != nil {
		curCountry, curASN = st.country, st.asn
	}
	nextCountry, nextASN := curCountry, curASN
	var errs []error
	if s.cfg.GeoCountryURL != "" {
		db, err := s.downloadGeo(ctx, s.cfg.GeoCountryURL, geoip.ParseCountry)
		if err != nil {
			s.log.WarnContext(ctx, "geo country download failed; keeping current data", "url", s.cfg.GeoCountryURL, "err", err)
			errs = append(errs, fmt.Errorf("country: %w", err))
		} else {
			nextCountry = db
			s.log.InfoContext(ctx, "geo country data loaded", "ranges", db.Ranges())
		}
	}
	if s.cfg.GeoASNURL != "" {
		db, err := s.downloadGeo(ctx, s.cfg.GeoASNURL, geoip.ParseASN)
		if err != nil {
			s.log.WarnContext(ctx, "geo asn download failed; keeping current data", "url", s.cfg.GeoASNURL, "err", err)
			errs = append(errs, fmt.Errorf("asn: %w", err))
		} else {
			nextASN = db
			s.log.InfoContext(ctx, "geo asn data loaded", "ranges", db.Ranges())
		}
	}
	if nextCountry != curCountry || nextASN != curASN {
		s.setGeo(nextCountry, nextASN)
	}
	return errors.Join(errs...)
}

func (s *Server) geoURLs(rawURL string) []string {
	if !strings.Contains(rawURL, "{month}") {
		return []string{rawURL}
	}
	now := s.now().UTC()
	cur := now.Format("2006-01")
	prev := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0).Format("2006-01")
	return []string{
		strings.ReplaceAll(rawURL, "{month}", cur),
		strings.ReplaceAll(rawURL, "{month}", prev),
	}
}

func (s *Server) downloadGeo(ctx context.Context, rawURL string, parse func(io.Reader) (*geoip.DB, error)) (*geoip.DB, error) {
	urls := s.geoURLs(rawURL)
	for i, target := range urls {
		db, status, err := s.fetchGeoOnce(ctx, target, parse)
		if err == nil {
			return db, nil
		}
		if status == http.StatusNotFound && i+1 < len(urls) {
			continue
		}
		return nil, err
	}
	return nil, errors.New("no geo URL to download")
}

func (s *Server) fetchGeoOnce(ctx context.Context, target string, parse func(io.Reader) (*geoip.DB, error)) (*geoip.DB, int, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (s.cfg.ListClient == nil && u.Scheme != "https") {
		return nil, 0, fmt.Errorf("invalid geo URL %q", target)
	}
	dctx, cancel := context.WithTimeout(ctx, geoDownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "OpenSASE-ControlPlane")
	resp, err := s.listClient.Do(req) //nolint:gosec // G704: operator-configured URL fetched via publicListClient
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("GET %s: %s", target, resp.Status)
	}
	db, err := parse(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if db.Ranges() == 0 {
		return nil, resp.StatusCode, errors.New("geo file contained no valid ranges")
	}
	db.LoadedAt = s.now().UTC()
	return db, resp.StatusCode, nil
}

// fillGeo populates f.DstCountry and f.DstASN from the loaded geo data and marks f.GeoKnown
// true, always overwriting any values supplied by the caller (ADR-0044). When no data is
// loaded or f.DstIP is invalid, both fields are cleared (fail open).
func (s *Server) fillGeo(f *policy.Flow) {
	f.DstCountry = ""
	f.DstASN = 0
	f.GeoKnown = true
	db := s.geoDB()
	if db == nil || f.DstIP == "" {
		return
	}
	ip, err := netip.ParseAddr(f.DstIP)
	if err != nil {
		return
	}
	f.DstCountry, f.DstASN = db.Lookup(ip)
}

// handleEdgeGeo serves a filtered JSON subset of country and ASN ranges to an Edge
// (ADR-0044). Returns 404 when no geo data is loaded.
func (s *Server) handleEdgeGeo(w http.ResponseWriter, r *http.Request) {
	db := s.geoDB()
	if db == nil {
		writeErr(w, http.StatusNotFound, "no geo data loaded")
		return
	}
	countries, err := parseGeoCountriesQuery(r.URL.Query().Get("countries"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	asns, err := parseGeoASNsQuery(r.URL.Query().Get("asns"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(countries) == 0 && len(asns) == 0 {
		writeErr(w, http.StatusBadRequest, "countries or asns is required")
		return
	}
	sub := db.Subset(countries, asns)
	tag := `"` + sub.Version + `"`
	w.Header().Set("ETag", tag)
	w.Header().Add("Vary", "Accept-Encoding")
	if matchGeoETag(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	setDeadline(w, time.Minute)
	body, err := json.Marshal(sub)
	if err != nil {
		s.internalErr(w, r, "marshal geo subset", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if acceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		if _, err := gz.Write(body); err != nil {
			s.log.WarnContext(r.Context(), "send geo subset", "err", err)
			return
		}
		if err := gz.Close(); err != nil {
			s.log.WarnContext(r.Context(), "close geo gzip", "err", err)
		}
		return
	}
	if _, err := w.Write(body); err != nil {
		s.log.WarnContext(r.Context(), "send geo subset", "err", err)
	}
}

func parseGeoCountriesQuery(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxEdgeGeoCountries {
		return nil, fmt.Errorf("at most %d countries allowed", maxEdgeGeoCountries)
	}
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		cc := strings.TrimSpace(part)
		if !geoip.ValidCountryCode(cc) {
			return nil, fmt.Errorf("invalid country code %q", cc)
		}
		if !seen[cc] {
			seen[cc] = true
			out = append(out, cc)
		}
	}
	slices.Sort(out)
	return out, nil
}

func parseGeoASNsQuery(raw string) ([]uint32, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxEdgeGeoASNs {
		return nil, fmt.Errorf("at most %d ASNs allowed", maxEdgeGeoASNs)
	}
	out := make([]uint32, 0, len(parts))
	seen := make(map[uint32]bool, len(parts))
	for _, part := range parts {
		s := strings.TrimSpace(part)
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid ASN %q", s)
		}
		a := uint32(n)
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out, nil
}

func matchGeoETag(hdr, tag string) bool {
	for _, part := range strings.Split(hdr, ",") {
		p := strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if p == tag || `"`+p+`"` == tag {
			return true
		}
	}
	return false
}

func acceptsGzip(hdr string) bool {
	for _, part := range strings.Split(hdr, ",") {
		enc, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
			continue
		}
		p := strings.TrimSpace(params)
		if p == "q=0" || p == "q=0.0" {
			return false
		}
		return true
	}
	return false
}
