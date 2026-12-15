package policy

import (
	"fmt"
	"slices"
)

// Read-only browsing (ADR-0057) is an outcome of web rules and category rules: hosts browsed
// with GET, HEAD and OPTIONS only on the inspected path. It is not browser isolation: page code
// still runs on the device.

// maxCategoryRules bounds WebPolicy.CategoryRules (the same bound as Snapshot.Categories).
const maxCategoryRules = 256

// reservedCategories are category names kept for remote browser isolation; not accepted yet.
var reservedCategories = map[string]bool{"unknown": true, "newly-registered": true}

type compiledCategoryRules struct {
	readOnly []string // categories with the readonly outcome, in policy order
	failOpen bool
}

// compileCategoryRules validates the category rules of w.
func compileCategoryRules(w *WebPolicy) (compiledCategoryRules, error) {
	var cc compiledCategoryRules
	if len(w.CategoryRules) > 0 && !w.Inspect {
		return cc, verr("web.categoryRules", "requires inspect")
	}
	if len(w.CategoryRules) > maxCategoryRules {
		return cc, verr("web.categoryRules", "more than %d rules", maxCategoryRules)
	}
	seen := map[string]bool{}
	for i, r := range w.CategoryRules {
		field := fmt.Sprintf("web.categoryRules[%d]", i)
		switch {
		case !categoryName.MatchString(r.Category):
			return cc, verr(field+".category", "invalid category name %q", r.Category)
		case reservedCategories[r.Category]:
			return cc, verr(field+".category", "%q is not supported yet", r.Category)
		case seen[r.Category]:
			return cc, verr(field+".category", "duplicate %q", r.Category)
		case r.Action == ActionIsolate:
			return cc, verr(field+".action", "isolate is not supported yet")
		case r.Action != ActionReadOnly:
			return cc, verr(field+".action", "must be readonly, got %q (blocked categories go in categories)", r.Action)
		}
		seen[r.Category] = true
		cc.readOnly = append(cc.readOnly, r.Category)
	}
	cc.failOpen = w.FailOpenUninspected
	return cc, nil
}

// checkReadOnlyRule validates the read-only parts of web rule r (index i): it needs inspection,
// and a domain that is also a Bypass pattern could never be inspected.
func checkReadOnlyRule(r *WebRule, i int, w *WebPolicy) error {
	if !w.Inspect {
		return verr(fmt.Sprintf("web.rules[%d].action", i), "readonly requires inspect")
	}
	bypassed := map[string]bool{}
	for _, b := range w.Bypass {
		if name, wild, err := normalizePattern(b); err == nil {
			bypassed[fmt.Sprint(wild, name)] = true
		}
	}
	for j, d := range r.Domains {
		if name, wild, err := normalizePattern(d); err == nil && bypassed[fmt.Sprint(wild, name)] {
			return verr(fmt.Sprintf("web.rules[%d].domains[%d]", i, j), "%q is also in web.bypass: it could never be inspected", d)
		}
	}
	return nil
}

// ReadOnlyRule reports the first readonly web rule whose domains match host, whatever its paths
// and methods: such a host must be inspected.
func (c *Compiled) ReadOnlyRule(host string) (string, bool) {
	if c == nil || c.web == nil {
		return "", false
	}
	for i := range c.web.rules {
		if r := &c.web.rules[i]; r.action == ActionReadOnly && r.hosts.has(host) {
			return r.id, true
		}
	}
	return "", false
}

// HostRule reports the first web rule for the whole host (no paths, no methods) that matches
// host: its action decides every request to host.
func (c *Compiled) HostRule(host string) (Action, string, bool) {
	if c == nil || c.web == nil {
		return "", "", false
	}
	for i := range c.web.rules {
		if r := &c.web.rules[i]; len(r.prefixes) == 0 && len(r.methods) == 0 && r.hosts.has(host) {
			return r.action, r.id, true
		}
	}
	return "", "", false
}

// ReadOnlyCategories returns the web categories with the readonly outcome (ADR-0022 names).
func (c *Compiled) ReadOnlyCategories() []string {
	if c == nil || c.web == nil {
		return nil
	}
	return slices.Clone(c.web.categoryRules.readOnly)
}

// FailOpenUninspected reports whether a host whose outcome needs inspection passes,
// unrestricted and logged, when the Edge cannot inspect it.
func (c *Compiled) FailOpenUninspected() bool {
	return c != nil && c.web != nil && c.web.categoryRules.failOpen
}
