package controlplane

import (
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
)

// The comparison of two policies (ADR-0071) works on their JSON form, so a field added to
// api.TenantPolicy later is compared without changes here.

const (
	maxPolicyDiff     = 1000 // changes in one answer
	maxPolicyDiffList = 100  // values listed in one change
)

// secretValue stands for a secret in the compared documents: equal secrets are equal values,
// and nothing of the secret is left. It is rendered as null.
type secretValue struct{ n int }

func (secretValue) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

// policyDiffer collects the changes between two documents.
type policyDiffer struct {
	secrets map[string]int
	out     api.PolicyDiff
}

func diffPolicies(from, to api.TenantPolicy) (api.PolicyDiff, error) {
	d := policyDiffer{secrets: map[string]int{}}
	a, err := d.document(from)
	if err != nil {
		return api.PolicyDiff{}, err
	}
	b, err := d.document(to)
	if err != nil {
		return api.PolicyDiff{}, err
	}
	d.out.Changes = []api.PolicyDiffEntry{}
	d.object(api.PolicyDiffEntry{}, a, b, true)
	return d.out, nil
}

// document is the JSON form of p without its secrets: the values of web headers, and the
// parts of a blocklist URL that can carry a token.
func (d *policyDiffer) document(p api.TenantPolicy) (map[string]any, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if web, ok := doc["web"].(map[string]any); ok {
		for _, h := range objects(web["headers"]) {
			h["value"] = d.hide(fmt.Sprint(h["value"]))
		}
	}
	for _, l := range objects(doc["customLists"]) {
		raw := fmt.Sprint(l["url"])
		if shown := publicURL(raw); shown != raw {
			l["url"], l["urlSecret"] = shown, d.hide(raw)
		}
	}
	return doc, nil
}

func (d *policyDiffer) hide(v string) secretValue {
	n, ok := d.secrets[v]
	if !ok {
		n = len(d.secrets) + 1
		d.secrets[v] = n
	}
	return secretValue{n}
}

// publicURL is raw without credentials, query and fragment.
func publicURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

func objects(v any) []map[string]any {
	list, _ := v.([]any)
	var out []map[string]any
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (d *policyDiffer) add(e api.PolicyDiffEntry) {
	if len(d.out.Changes) >= maxPolicyDiff {
		d.out.Omitted++
		return
	}
	d.out.Changes = append(d.out.Changes, e)
}

// at extends the path of e: sections name the parts of the policy, fields the parts of one
// element of a list.
func at(e api.PolicyDiffEntry, key string, section bool) api.PolicyDiffEntry {
	p := &e.Field
	if section {
		p = &e.Section
	}
	if *p != "" {
		*p += "."
	}
	*p += key
	return e
}

func (d *policyDiffer) object(e api.PolicyDiffEntry, a, b map[string]any, section bool) {
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		if section && e.Section == "" && k == "apps" { // the only map with free keys at the top
			d.apps(a[k], b[k])
			continue
		}
		d.value(at(e, k, section), a[k], b[k], section)
	}
}

func (d *policyDiffer) apps(a, b any) {
	am, _ := a.(map[string]any)
	bm, _ := b.(map[string]any)
	ids := make([]string, 0, len(am)+len(bm))
	for k := range am {
		ids = append(ids, k)
	}
	for k := range bm {
		if _, ok := am[k]; !ok {
			ids = append(ids, k)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		av, inA := am[id]
		bv, inB := bm[id]
		d.element(api.PolicyDiffEntry{Section: "apps", ID: id}, av, bv, inA, inB)
	}
}

func (d *policyDiffer) value(e api.PolicyDiffEntry, a, b any, section bool) {
	if emptyJSON(a) && emptyJSON(b) || reflect.DeepEqual(a, b) {
		return
	}
	am, aObj := a.(map[string]any)
	bm, bObj := b.(map[string]any)
	if (aObj || a == nil) && (bObj || b == nil) {
		d.object(e, am, bm, section)
		return
	}
	al, aList := a.([]any)
	bl, bList := b.([]any)
	if (aList || a == nil) && (bList || b == nil) {
		if section {
			if ak, ok := listKeys(al); ok {
				if bk, ok := listKeys(bl); ok {
					d.elements(e, al, bl, ak, bk)
					return
				}
			}
		}
		if as, ok := plainValues(al); ok {
			if bs, ok := plainValues(bl); ok {
				d.plainList(e, as, bs)
				return
			}
		}
	}
	d.change(e, a, b, api.PolicyDiffChanged)
}

// emptyJSON reports a value that means "not set" in a policy, whether or not it is written.
func emptyJSON(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case float64:
		return v == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// change reports two values as they are, without their secrets.
func (d *policyDiffer) change(e api.PolicyDiffEntry, a, b any, kind string) {
	e.Kind = kind
	e.Hidden = hasSecret(a) || hasSecret(b)
	if !emptyJSON(a) {
		e.Old = rendered(a)
	}
	if !emptyJSON(b) {
		e.New = rendered(b)
	}
	d.add(e)
}

func rendered(v any) json.RawMessage {
	if _, ok := v.(secretValue); ok {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil // not possible: v comes from JSON
	}
	return b
}

func hasSecret(v any) bool {
	switch v := v.(type) {
	case secretValue:
		return true
	case []any:
		return slices.ContainsFunc(v, hasSecret)
	case map[string]any:
		for _, e := range v {
			if hasSecret(e) {
				return true
			}
		}
	}
	return false
}

// listKeys returns what identifies each element of a list of objects: its ID, or the field
// that takes its place. It fails if an element has none or two share one.
func listKeys(list []any) ([]string, bool) {
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, false
		}
		k := elementKey(m)
		if k == "" || seen[k] {
			return nil, false
		}
		seen[k] = true
		out = append(out, k)
	}
	return out, true
}

func elementKey(m map[string]any) string {
	if id, _ := m["id"].(string); id != "" {
		return id
	}
	if _, isHeader := m["value"].(secretValue); isHeader {
		ds, _ := plainValues(asList(m["domains"]))
		return fmt.Sprintf("%v (%s)", m["name"], strings.Join(ds, ", "))
	}
	for _, k := range []string{"category", "zone", "name"} {
		if v, _ := m[k].(string); v != "" {
			if t, _ := m["type"].(string); t != "" { // DNS records
				v += " " + t
			}
			return v
		}
	}
	return ""
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// elements compares two lists element by element, by key.
func (d *policyDiffer) elements(e api.PolicyDiffEntry, a, b []any, ak, bk []string) {
	inB := make(map[string]int, len(bk))
	for i, k := range bk {
		inB[k] = i
	}
	inA := make(map[string]bool, len(ak))
	var common []string
	for i, k := range ak {
		inA[k] = true
		el := e
		el.ID = k
		j, ok := inB[k]
		if !ok {
			d.element(el, a[i], nil, true, false)
			continue
		}
		common = append(common, k)
		d.element(el, a[i], b[j], true, true)
	}
	var order []string
	for j, k := range bk {
		if inA[k] {
			order = append(order, k)
			continue
		}
		el := e
		el.ID = k
		d.element(el, nil, b[j], false, true)
	}
	if !slices.Equal(common, order) {
		d.change(e, toAny(common), toAny(order), api.PolicyDiffReordered)
	}
}

func toAny(v []string) []any {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return out
}

func (d *policyDiffer) element(e api.PolicyDiffEntry, a, b any, inA, inB bool) {
	switch {
	case !inA:
		d.change(e, nil, b, api.PolicyDiffAdded)
	case !inB:
		d.change(e, a, nil, api.PolicyDiffRemoved)
	default:
		d.value(e, a, b, false)
	}
}

// plainValues returns the values of a list of texts and numbers.
func plainValues(list []any) ([]string, bool) {
	out := make([]string, 0, len(list))
	for _, e := range list {
		switch e := e.(type) {
		case string:
			out = append(out, e)
		case float64:
			b, err := json.Marshal(e)
			if err != nil {
				return nil, false
			}
			out = append(out, string(b))
		default:
			return nil, false
		}
	}
	return out, true
}

func (d *policyDiffer) plainList(e api.PolicyDiffEntry, a, b []string) {
	missing := func(from, in []string) (out []string, n int) {
		set := make(map[string]bool, len(in))
		for _, v := range in {
			set[v] = true
		}
		for _, v := range from {
			if !set[v] {
				if n++; n <= maxPolicyDiffList {
					out = append(out, v)
				}
			}
		}
		return out, n
	}
	e.Kind = api.PolicyDiffChanged
	e.Added, e.AddedCount = missing(b, a)
	e.Removed, e.RemovedCount = missing(a, b)
	if e.AddedCount == 0 && e.RemovedCount == 0 {
		e.Kind = api.PolicyDiffReordered // or a value written twice: nothing to list
	}
	d.add(e)
}
