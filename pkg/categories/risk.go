package categories

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	_ "embed"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"
)

// Risk categories (newly-registered, unknown): built by the Control Plane from daily lists and
// served to the Edges like the other categories.

// TypeKnown marks the "unknown" category: its set holds every known domain, and Lookup
// matches a host that is NOT in it (nor any of its parents).
const TypeKnown = "known"

// Names of the two risk categories.
const (
	UnknownName         = "unknown"
	NewlyRegisteredName = "newly-registered"
)

// knownFlag is the high bit of the wire name length that marks a TypeKnown category.
const knownFlag = 0x80

//go:embed infra.txt
var infraTxt string

// InfraDomains returns the built-in infrastructure domains (operating systems, browsers,
// common apps and CDNs) that are never "unknown".
func InfraDomains() []string {
	var out []string
	for line := range strings.Lines(infraTxt) {
		if n := normalizeEntry(line); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// knownHashes is the part of hs (the hashes of host and its parents, host first) that the
// known set is matched on: host up to its registrable domain. A known public suffix
// (blogspot.com, github.io) must not make every site under it known.
func knownHashes(host string, hs []uint64) []uint64 {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ps, icann := publicsuffix.PublicSuffix(host); !icann && infraSet()[ps] {
		// A private suffix in the infrastructure list (googleapis.com, akamai.net): its
		// subdomains are infrastructure too.
		return hs
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil { // host is a public suffix itself
		return hs[:min(1, len(hs))]
	}
	keep := strings.Count(host, ".") - strings.Count(reg, ".") + 1
	return hs[:min(keep, len(hs))]
}

// infraSet is the infrastructure list as a set; built once from the embedded list, never
// changed.
var infraSet = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, d := range InfraDomains() {
		m[d] = true
	}
	return m
})

// knownCandidate reports whether host can be "unknown": a name with a dot, not an address.
func knownCandidate(host string) bool {
	if !strings.Contains(host, ".") || isIPv4(host) {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return false
	}
	return normalizeEntry(host) != ""
}

// NewCategory builds a category from domain names; entries that are not names are skipped.
func NewCategory(name, title, typ string, domains []string) (*Category, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("categories: invalid name %q", name)
	}
	c := &Category{Name: name, Title: title, Type: typ}
	for _, d := range domains {
		if n := normalizeEntry(d); n != "" {
			c.hashes = append(c.hashes, Hash(n))
		}
	}
	if len(c.hashes) > maxPerCategory {
		return nil, fmt.Errorf("categories: %s has too many entries", name)
	}
	slices.Sort(c.hashes)
	c.hashes = slices.Compact(c.hashes)
	return c, nil
}

// LookupIP returns the first category of names (in that order) with an entry equal to the
// address (exact match; IPv4-mapped addresses are unmapped). Known-set categories never match.
func (db *DB) LookupIP(a netip.Addr, names []string) (string, bool) {
	if db == nil || !a.IsValid() {
		return "", false
	}
	h := Hash(a.Unmap().String())
	for _, n := range names {
		if c, ok := db.Get(n); ok && c.Type != TypeKnown && c.has(h) {
			return n, true
		}
	}
	return "", false
}

// HashDomains returns the hashes of the domain names (entries that are not names are
// skipped), sorted and unique: the form risk lists are stored in.
func HashDomains(domains []string) []uint64 {
	out := make([]uint64, 0, len(domains))
	for _, d := range domains {
		if n := normalizeEntry(d); n != "" {
			out = append(out, Hash(n))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// NewCategoryFromHashes builds a category from domain hashes (any order, duplicates allowed).
func NewCategoryFromHashes(name, title, typ string, hashes ...[]uint64) (*Category, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("categories: invalid name %q", name)
	}
	n := 0
	for _, h := range hashes {
		n += len(h)
	}
	c := &Category{Name: name, Title: title, Type: typ, hashes: make([]uint64, 0, n)}
	for _, h := range hashes {
		c.hashes = append(c.hashes, h...)
	}
	slices.Sort(c.hashes)
	c.hashes = slices.Compact(c.hashes)
	if len(c.hashes) > maxPerCategory {
		return nil, fmt.Errorf("categories: %s has too many entries", name)
	}
	return c, nil
}

// BuildKnown returns the "unknown" category: every domain of every category of db (known-set
// categories excluded) plus the extra hash lists (see HashDomains).
func BuildKnown(db *DB, extra ...[]uint64) *Category {
	c := &Category{Name: UnknownName, Title: "Unknown", Type: TypeKnown}
	n := 0
	if db != nil {
		for _, cat := range db.cats {
			if cat.Type != TypeKnown {
				n += len(cat.hashes)
			}
		}
	}
	for _, h := range extra {
		n += len(h)
	}
	c.hashes = make([]uint64, 0, n)
	if db != nil {
		for _, cat := range db.cats {
			if cat.Type != TypeKnown {
				c.hashes = append(c.hashes, cat.hashes...)
			}
		}
	}
	for _, h := range extra {
		c.hashes = append(c.hashes, h...)
	}
	slices.Sort(c.hashes)
	c.hashes = slices.Compact(c.hashes)
	return c
}

// ParseNRD reads one WhoisDS daily zip of newly registered domains (text files, one domain
// per line) and returns the normalized names.
func ParseNRD(r io.ReaderAt, size int64) ([]string, error) {
	if size > maxListBytes {
		return nil, errors.New("categories: NRD archive too large")
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("categories: NRD archive: %w", err)
	}
	var out []string
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("categories: NRD archive: %w", err)
		}
		lr := &io.LimitedReader{R: rc, N: maxListBytes - total + 1}
		sc := bufio.NewScanner(lr)
		sc.Buffer(make([]byte, 0, 4096), maxLine)
		for sc.Scan() {
			if n := normalizeEntry(sc.Text()); n != "" {
				out = append(out, n)
			}
		}
		total += maxListBytes - total + 1 - lr.N
		err = sc.Err()
		_ = rc.Close()
		if err != nil && !errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("categories: NRD archive: %w", err)
		}
		if total > maxListBytes {
			return nil, errors.New("categories: NRD archive too large")
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, errors.New("categories: NRD archive has no domain")
	}
	return out, nil
}

// ParseCrUX reads a gzipped CrUX top list (CSV "origin,rank") and returns the registrable
// domains of its origins (public suffix list), unique. Addresses and bad rows are skipped.
func ParseCrUX(r io.Reader) ([]string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("categories: CrUX list: %w", err)
	}
	lr := &io.LimitedReader{R: zr, N: maxListBytes + 1}
	cr := csv.NewReader(lr)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	var out []string
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				continue
			}
			return nil, fmt.Errorf("categories: CrUX list: %w", err)
		}
		if lr.N <= 0 {
			return nil, errors.New("categories: CrUX list too large")
		}
		if len(rec) == 0 {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(rec[0]))
		if err != nil || u.Host == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		d, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil {
			continue
		}
		if n := normalizeEntry(d); n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, errors.New("categories: CrUX list has no origin")
	}
	return out, nil
}
