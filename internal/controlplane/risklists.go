package controlplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/store"
)

// Risk categories: newly-registered (domains registered in the last 30 days, from daily
// lists) and unknown (domains in no category, not popular and not infrastructure). The
// leader downloads the lists into the Store; every replica builds the categories from the
// Store, so all replicas serve the same data. OpenSASE ships no list data: the operator
// chooses the URLs and accepts their terms.

// Defaults for the list URLs. In NRDURL, "{file}" is replaced with base64("YYYY-MM-DD.zip").
const (
	DefaultNRDURL     = "https://www.whoisds.com//whois-database/newly-registered-domains/{file}/nrd"
	DefaultPopularURL = "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz"
)

const (
	riskNRD         = "nrd"
	riskPopular     = "popular"
	nrdWindowDays   = 30
	nrdFreeDays     = 4 // days the free NRD source offers
	popularRefresh  = 7 * 24 * time.Hour
	riskReload      = 10 * time.Minute
	riskDownload    = 5 * time.Minute
	catNewlyRegistd = categories.NewlyRegisteredName
	catUnknown      = categories.UnknownName
)

// maxRiskBytes bounds one downloaded list (a variable for tests).
var maxRiskBytes int64 = 64 << 20

// riskState is what this replica last loaded from the Store.
type riskState struct {
	mu      sync.Mutex
	version string               // of the Store rows; "" before the first load
	nrd     *categories.Category // nil without NRD data
	newest  string               // newest NRD day loaded
	popular []uint64             // nil without the popular list
	known   *categories.Category // cached "unknown" category
	knownOf string               // the input key of known
	infra   func() []uint64      // built-in infrastructure hashes
}

func newRiskState() *riskState {
	return &riskState{infra: sync.OnceValue(func() []uint64 { return categories.HashDomains(categories.InfraDomains()) })}
}

// nrdFile is the path element of the NRD list of day (YYYY-MM-DD).
func nrdFile(day string) string {
	return base64.StdEncoding.EncodeToString([]byte(day + ".zip"))
}

// riskLoop downloads the lists on the leader and reloads them from the Store on every
// replica, every riskReload. It returns when ctx is done.
func (s *Server) riskLoop(ctx context.Context) {
	if s.cfg.NRDURL == "" && s.cfg.PopularURL == "" {
		return
	}
	t := time.NewTicker(riskReload)
	defer t.Stop()
	for {
		if s.cfg.Store.IsLeader() {
			if err := s.downloadRiskLists(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("risk list download failed", "err", err)
			}
		}
		if _, err := s.reloadRisk(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("risk list reload failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// downloadRiskLists fetches the NRD days of the free window that the Store lacks, prunes days
// older than the NRD window, and fetches the popular list when it is older than a week.
func (s *Server) downloadRiskLists(ctx context.Context) error {
	st := s.cfg.Store
	now := s.now().UTC()
	var errs []error
	if s.cfg.NRDURL != "" {
		have, err := st.RiskListDays(ctx, riskNRD)
		if err != nil {
			return err
		}
		for i := 1; i <= nrdFreeDays; i++ {
			day := now.AddDate(0, 0, -i).Format(time.DateOnly)
			if slices.Contains(have, day) {
				continue
			}
			u := strings.ReplaceAll(s.cfg.NRDURL, "{file}", nrdFile(day))
			body, err := s.fetchRisk(ctx, u)
			if errors.Is(err, errNotPublished) {
				continue
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("newly registered %s: %w", day, err))
				continue
			}
			domains, err := categories.ParseNRD(bytes.NewReader(body), int64(len(body)))
			if err != nil {
				errs = append(errs, fmt.Errorf("newly registered %s: %w", day, err))
				continue
			}
			if err := st.PutRiskList(ctx, store.RiskList{Name: riskNRD, Day: day, Hashes: categories.HashDomains(domains), FetchedAt: now}); err != nil {
				return err
			}
			s.log.Info("newly registered domains stored", "day", day, "domains", len(domains))
		}
		if err := st.PruneRiskLists(ctx, riskNRD, nrdSince(now)); err != nil {
			return err
		}
	}
	if s.cfg.PopularURL != "" {
		lists, err := st.RiskLists(ctx, riskPopular, "")
		if err != nil {
			return err
		}
		if len(lists) == 0 || now.Sub(lists[len(lists)-1].FetchedAt) >= popularRefresh {
			if err := s.downloadPopular(ctx, now); err != nil {
				errs = append(errs, fmt.Errorf("popular sites: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Server) downloadPopular(ctx context.Context, now time.Time) error {
	body, err := s.fetchRisk(ctx, s.cfg.PopularURL)
	if err != nil {
		return err
	}
	domains, err := categories.ParseCrUX(bytes.NewReader(body))
	if err != nil {
		return err
	}
	day := now.Format(time.DateOnly)
	if err := s.cfg.Store.PutRiskList(ctx, store.RiskList{Name: riskPopular, Day: day, Hashes: categories.HashDomains(domains), FetchedAt: now}); err != nil {
		return err
	}
	s.log.Info("popular sites stored", "domains", len(domains))
	return s.cfg.Store.PruneRiskLists(ctx, riskPopular, day)
}

// nrdSince is the first day inside the NRD window.
func nrdSince(now time.Time) string {
	return now.UTC().AddDate(0, 0, -nrdWindowDays).Format(time.DateOnly)
}

var errNotPublished = errors.New("not published")

// fetchRisk downloads one list with the public-only list client, bounded by maxRiskBytes.
func (s *Server) fetchRisk(ctx context.Context, u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, riskDownload)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "OpenSASE-ControlPlane")
	resp, err := s.listClient.Do(req) //nolint:gosec // G704: operator-configured URL fetched via publicListClient
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errNotPublished
	default:
		return nil, fmt.Errorf("GET: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRiskBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxRiskBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxRiskBytes)
	}
	return b, nil
}

// reloadRisk reads the lists from the Store when they changed and publishes the categories.
// It reports whether anything changed.
func (s *Server) reloadRisk(ctx context.Context) (bool, error) {
	st := s.cfg.Store
	since := nrdSince(s.now())
	nrdDays, err := st.RiskListDays(ctx, riskNRD)
	if err != nil {
		return false, err
	}
	nrdDays = slices.DeleteFunc(nrdDays, func(d string) bool { return d < since })
	popDays, err := st.RiskListDays(ctx, riskPopular)
	if err != nil {
		return false, err
	}
	h := sha256.Sum256([]byte(strings.Join(nrdDays, ",") + "|" + strings.Join(popDays, ",")))
	version := hex.EncodeToString(h[:4])
	r := s.risk
	r.mu.Lock()
	same := r.version == version
	r.mu.Unlock()
	if same {
		return false, nil
	}
	var nrd *categories.Category
	if len(nrdDays) > 0 {
		lists, err := st.RiskLists(ctx, riskNRD, since)
		if err != nil {
			return false, err
		}
		hs := make([][]uint64, 0, len(lists))
		for _, l := range lists {
			hs = append(hs, l.Hashes)
		}
		if nrd, err = categories.NewCategoryFromHashes(catNewlyRegistd, "Newly registered domains", "black", hs...); err != nil {
			return false, err
		}
		nrd.Description = "Domains registered in the last 30 days"
	}
	var popular []uint64
	if len(popDays) > 0 {
		lists, err := st.RiskLists(ctx, riskPopular, popDays[len(popDays)-1])
		if err != nil {
			return false, err
		}
		if len(lists) > 0 {
			popular = lists[len(lists)-1].Hashes
		}
	}
	newest := ""
	if len(nrdDays) > 0 {
		newest = nrdDays[len(nrdDays)-1]
	}
	r.mu.Lock()
	r.version, r.nrd, r.newest, r.popular = version, nrd, newest, popular
	r.mu.Unlock()
	s.publishCategories()
	return true, nil
}

// riskCategories returns the risk categories to serve with base (the category list) and the
// built-in lists: newly-registered when there is NRD data, and unknown when base and the
// popular list are both loaded. It also returns the version element for the served data.
func (s *Server) riskCategories(base *catState, builtins []*categories.Category) ([]*categories.Category, string) {
	r := s.risk
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*categories.Category
	if r.nrd != nil {
		out = append(out, r.nrd)
	}
	if base == nil || r.popular == nil {
		return out, "r" + r.version
	}
	names := make([]string, 0, len(builtins))
	for _, b := range builtins {
		names = append(names, b.Name+"/"+strconv.Itoa(b.Len()))
	}
	slices.Sort(names)
	key := base.version + "|" + r.version + "|" + strings.Join(names, ",")
	if r.knownOf != key {
		db := base.db.With(builtins...)
		if r.nrd != nil {
			db = db.With(r.nrd)
		}
		r.known = categories.BuildKnown(db, r.popular, r.infra())
		r.knownOf = key
	}
	return append(out, r.known), "r" + r.version
}

// riskCatalog describes the two risk categories for the admin catalogue, with whether their
// data is loaded: a category without data matches nothing.
func (s *Server) riskCatalog() []api.WebCategory {
	r := s.risk
	r.mu.Lock()
	defer r.mu.Unlock()
	nrd := api.WebCategory{Name: catNewlyRegistd, Title: "Newly registered domains", Type: "black", Aliases: []string{}}
	if r.nrd != nil {
		nrd.Domains = r.nrd.Len()
		nrd.Description = fmt.Sprintf("Domains registered in the last %d days. Newest list: %s.", nrdWindowDays, r.newest)
	} else {
		nrd.Description = fmt.Sprintf("Domains registered in the last %d days. The lists are not downloaded yet: the category matches nothing.", nrdWindowDays)
	}
	unk := api.WebCategory{Name: catUnknown, Title: "Unknown", Type: categories.TypeKnown, Aliases: []string{}}
	if r.known != nil {
		unk.Domains = r.known.Len()
		unk.Description = "Domains in no category, not among the popular sites and not infrastructure, and web traffic that carries no name. The count is of known domains."
	} else {
		unk.Description = "Domains in no category, not among the popular sites and not infrastructure. The popular-site list or the category list is not downloaded yet: the category matches nothing."
	}
	return []api.WebCategory{nrd, unk}
}

// usesUnknown reports whether a tenant policy names the unknown category.
func usesUnknown(tp api.TenantPolicy) bool {
	if slices.Contains(tp.Categories, catUnknown) {
		return true
	}
	for _, r := range tp.Web.CategoryRules {
		if r.Category == catUnknown {
			return true
		}
	}
	return false
}

// unknownExemptHosts returns the names a tenant needs that must never be "unknown": the
// Control Plane, the Edges and the tenant's identity provider hosts. Addresses and names
// without a dot are left out.
func (s *Server) unknownExemptHosts(ctx context.Context, tenantID string) ([]string, error) {
	var urls []string
	urls = append(urls, s.cfg.ControlURL)
	for _, e := range s.cfg.Edges {
		urls = append(urls, e.SessionURL, "//"+e.WGEndpoint, "//"+e.BrokerAddr)
	}
	o, err := s.cfg.Store.GetTenantOIDC(ctx, tenantID)
	switch {
	case err == nil:
		urls = append(urls, o.Issuer)
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	sm, err := s.cfg.Store.GetTenantSAML(ctx, tenantID)
	switch {
	case err == nil:
		urls = append(urls, sm.IDPMetadataURL)
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	var out []string
	for _, raw := range urls {
		if raw == "" || raw == "//" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if h == "" {
			if host, _, err := net.SplitHostPort(strings.TrimPrefix(raw, "//")); err == nil {
				h = strings.ToLower(host)
			}
		}
		if h == "" || !strings.Contains(h, ".") {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out, nil
}
