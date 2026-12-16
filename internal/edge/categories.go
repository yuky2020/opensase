package edge

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Web categories (ADR-0022). The Edge fetches from the Control Plane only the categories that
// the tenants of its devices block, and refreshes them when that set changes or hourly. Until
// a list arrives, categories are not enforced (fail open): a category list is a coarse
// filter, and blocking all web traffic while it loads would be worse.

const (
	catSyncInterval = 30 * time.Second
	catRefresh      = time.Hour
)

// catSet is the category data in force.
type catSet struct {
	db    *categories.DB
	names []string // sorted
	etag  string
	at    time.Time
}

// category reports the first category of the device's policy that name belongs to.
// DNS AllowDomains of the tenant override categories.
func (e *Edge) category(c *policy.Compiled, name string) (string, bool) {
	want := c.Categories()
	if len(want) == 0 {
		return "", false
	}
	cs := e.cats.Load()
	if cs == nil || c.DNSAllows(name) {
		return "", false
	}
	return cs.db.Lookup(name, want)
}

// categoryFor is category for the Edge resolver and flows of device d: the unknown category
// is skipped for names the tenant defines (private app names, conditional forwarder zones)
// and for CNAME targets (viaCNAME), which are often CDN hosts no list knows. Other
// categories, newly-registered included, still apply to them. d may be nil.
func (e *Edge) categoryFor(c *policy.Compiled, d *device, name string, viaCNAME bool) (string, bool) {
	want := c.Categories()
	if len(want) == 0 {
		return "", false
	}
	cs := e.cats.Load()
	if cs == nil || c.DNSAllows(name) {
		return "", false
	}
	if slices.Contains(want, categories.UnknownName) && (viaCNAME || tenantName(c, d, name)) {
		want = slices.DeleteFunc(slices.Clone(want), func(n string) bool { return n == categories.UnknownName })
		if len(want) == 0 {
			return "", false
		}
	}
	return cs.db.Lookup(name, want)
}

// tenantName reports whether name is one the tenant defines: a name in its internal zone, an
// admin DNS record, a private app name or a name in a conditional forwarder zone.
func tenantName(c *policy.Compiled, d *device, name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if z := c.Zone(); z != "" && (name == z || strings.HasSuffix(name, "."+z)) {
		return true
	}
	if len(c.Records(name)) > 0 {
		return true
	}
	if _, ok := c.Forwarder(name); ok {
		return true
	}
	if d == nil {
		return false
	}
	if v := d.ztna.Load(); v != nil {
		if _, ok := v.app(name); ok {
			return true
		}
	}
	return false
}

// categoryURL reports the first category of the device's policy with a URL entry matching
// the request (inspected path only, ADR-0022).
func (e *Edge) categoryURL(c *policy.Compiled, host, path, query string) (string, bool) {
	want := c.Categories()
	if len(want) == 0 {
		return "", false
	}
	cs := e.cats.Load()
	if cs == nil || c.DNSAllows(host) {
		return "", false
	}
	return cs.db.LookupURL(host, path, query, want)
}

// readOnlyHost reports whether name is read-only at host level (ADR-0057) and the rule that
// makes it so: a readonly URL rule for the host ("readonly:url:<id>", whatever its paths), or
// a read-only category ("readonly:cat:<category>") unless a URL rule for the whole host decides
// first. DNS AllowDomains do not exempt a host (they lift blocks, not read-only mode).
func (e *Edge) readOnlyHost(c *policy.Compiled, name string) (string, bool) {
	if name == "" {
		return "", false
	}
	if id, ok := c.ReadOnlyRule(name); ok {
		return "readonly:url:" + id, true
	}
	if _, _, ok := c.HostRule(name); ok {
		return "", false
	}
	return e.readOnlyCategory(c, name)
}

// readOnlyCategory reports the first read-only category of the policy that name is in.
func (e *Edge) readOnlyCategory(c *policy.Compiled, name string) (string, bool) {
	want := c.ReadOnlyCategories()
	if name == "" || len(want) == 0 {
		return "", false
	}
	cs := e.cats.Load()
	if cs == nil {
		return "", false
	}
	// Read-only unknown keeps the exemptions of unknown: DNS allow domains (where the Control
	// Plane puts its own, the Edge and the identity provider hosts) and the tenant's names.
	if slices.Contains(want, categories.UnknownName) && (c.DNSAllows(name) || tenantName(c, nil, name)) {
		want = slices.DeleteFunc(slices.Clone(want), func(n string) bool { return n == categories.UnknownName })
	}
	if cat, ok := cs.db.Lookup(name, want); ok {
		return "readonly:cat:" + cat, true
	}
	return "", false
}

// wantedCategories is the sorted union of the categories in the devices' policies, blocked
// and read-only.
func (e *Edge) wantedCategories() []string {
	e.reg.mu.Lock()
	defer e.reg.mu.Unlock()
	var out []string
	for _, d := range e.reg.devices {
		if c := d.compiled.Load(); c != nil {
			for _, n := range slices.Concat(c.Categories(), c.ReadOnlyCategories()) {
				if !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// syncCategories fetches the wanted categories when they changed or are due for a refresh.
func (e *Edge) syncCategories(ctx context.Context, now time.Time) error {
	want := e.wantedCategories()
	cur := e.cats.Load()
	if len(want) == 0 {
		if cur != nil {
			e.cats.Store(nil)
		}
		return nil
	}
	same := cur != nil && slices.Equal(cur.names, want)
	if same && now.Sub(cur.at) < catRefresh {
		return nil
	}
	etag := ""
	if same {
		etag = cur.etag
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	body, newTag, notModified, err := e.cp.Categories(ctx, want, etag)
	if err != nil {
		return err
	}
	if notModified {
		e.cats.Store(&catSet{db: cur.db, names: cur.names, etag: cur.etag, at: now})
		return nil
	}
	db, err := categories.Decode(bytes.NewReader(body))
	if err != nil {
		return err
	}
	e.cats.Store(&catSet{db: db, names: want, etag: newTag, at: now})
	e.saveCategories(want, newTag, body) // offline start (issue #23)
	e.log.Info("web categories updated", "categories", strings.Join(want, ","), "bytes", len(body))
	return nil
}

func (e *Edge) categoryLoop(ctx context.Context) {
	t := time.NewTicker(catSyncInterval)
	defer t.Stop()
	for {
		if err := e.syncCategories(ctx, time.Now()); err != nil && ctx.Err() == nil {
			e.log.Warn("web category sync failed; keeping the current list", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
