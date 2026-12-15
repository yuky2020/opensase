package policy

import (
	"fmt"
	"slices"
)

// Read-only browsing (ADR-0057, option D): hosts browsed with GET, HEAD and OPTIONS only on
// the inspected path. It is not browser isolation: page code still runs on the device.

// Limits of a ReadOnlyPolicy.
const (
	maxReadOnlyDomains    = 1000
	maxReadOnlyCategories = 256
)

type compiledReadOnly struct {
	domains    domainSet // value: the pattern as written, for the rule ID
	except     domainSet
	categories []string
	failOpen   bool
}

// compileReadOnly validates r. bypass is the compiled WebPolicy.Bypass: a pattern in both lists
// would be read-only but never inspected, so it is rejected.
func compileReadOnly(r *ReadOnlyPolicy, inspect bool, bypass []string) (compiledReadOnly, error) {
	var cr compiledReadOnly
	if (len(r.Domains) > 0 || len(r.Categories) > 0) && !inspect {
		return cr, verr("web.readOnly", "requires inspect")
	}
	if len(r.Domains) > maxReadOnlyDomains {
		return cr, verr("web.readOnly.domains", "more than %d domains", maxReadOnlyDomains)
	}
	if len(r.Except) > maxReadOnlyDomains {
		return cr, verr("web.readOnly.except", "more than %d domains", maxReadOnlyDomains)
	}
	if len(r.Categories) > maxReadOnlyCategories {
		return cr, verr("web.readOnly.categories", "more than %d categories", maxReadOnlyCategories)
	}
	bypassed := map[string]bool{}
	for _, b := range bypass {
		if name, wild, err := normalizePattern(b); err == nil {
			bypassed[fmt.Sprint(wild, name)] = true
		}
	}
	cr.domains = domainSet{exact: map[string]string{}, suffix: map[string]string{}}
	for i, d := range r.Domains {
		field := fmt.Sprintf("web.readOnly.domains[%d]", i)
		if err := cr.domains.add(d, d, field); err != nil {
			return cr, err
		}
		if name, wild, _ := normalizePattern(d); bypassed[fmt.Sprint(wild, name)] {
			return cr, verr(field, "%q is also in web.bypass: it could never be inspected", d)
		}
	}
	var err error
	if cr.except, err = buildSet(r.Except, "", "web.readOnly.except"); err != nil {
		return cr, err
	}
	for i, n := range r.Categories {
		if !categoryName.MatchString(n) {
			return cr, verr(fmt.Sprintf("web.readOnly.categories[%d]", i), "invalid category name %q", n)
		}
	}
	cr.categories = slices.Clone(r.Categories)
	cr.failOpen = r.FailOpen
	return cr, nil
}

func (r *compiledReadOnly) active() bool {
	return len(r.domains.exact)+len(r.domains.suffix) > 0 || len(r.categories) > 0
}

// ReadOnlyDomain reports the ReadOnly.Domains pattern that host matches. A host in
// ReadOnly.Except never matches. Categories are looked up by the Edge (ReadOnlyCategories).
func (c *Compiled) ReadOnlyDomain(host string) (string, bool) {
	if c == nil || c.web == nil || c.ReadOnlyExcept(host) {
		return "", false
	}
	var nb nameBuf
	if !nb.load(host) {
		return "", false
	}
	return c.web.readOnly.domains.lookup(&nb)
}

// ReadOnlyExcept reports whether host is in ReadOnly.Except.
func (c *Compiled) ReadOnlyExcept(host string) bool {
	return c != nil && c.web != nil && c.web.readOnly.except.has(host)
}

// ReadOnlyCategories returns the web categories browsed read-only (ADR-0022 names).
func (c *Compiled) ReadOnlyCategories() []string {
	if c == nil || c.web == nil {
		return nil
	}
	return slices.Clone(c.web.readOnly.categories)
}

// ReadOnlyFailOpen reports whether a read-only host the Edge cannot inspect passes unrestricted.
func (c *Compiled) ReadOnlyFailOpen() bool {
	return c != nil && c.web != nil && c.web.readOnly.failOpen
}
