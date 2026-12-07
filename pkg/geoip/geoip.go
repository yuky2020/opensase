// Package geoip parses DB-IP Lite country and ASN CSV databases and serves
// in-memory range lookups and filtered subsets for Edges (ADR-0044).
//
// Attribution (CC BY 4.0): IP geolocation by DB-IP (https://db-ip.com).
package geoip

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Source attribution for DB-IP Lite databases (CC BY 4.0, ADR-0044).
const (
	SourceAttribution = "IP geolocation by DB-IP"
	SourceLicence     = "CC BY 4.0"
	SourceURL         = "https://db-ip.com"
)

// Parsing limits for CSV and subset inputs.
const (
	MaxUncompressedBytes int64 = 512 << 20 // 512 MiB uncompressed
	MaxRows                    = 5_000_000
)

// Parsing errors returned when an input exceeds safety bounds.
var (
	ErrTooLarge    = errors.New("geoip: input exceeds uncompressed size limit")
	ErrTooManyRows = errors.New("geoip: input exceeds maximum row count")
)

var ccStrings [26][26]string

func init() {
	for i := range 26 {
		for j := range 26 {
			ccStrings[i][j] = string([]byte{byte('A' + i), byte('A' + j)})
		}
	}
}

// ValidCountryCode reports whether s is a two-letter upper-case ASCII country code.
func ValidCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

func countryString(cc [2]byte) string {
	if cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
		return ccStrings[cc[0]-'A'][cc[1]-'A']
	}
	return ""
}

type range4[V comparable] struct {
	start uint32
	end   uint32
	val   V
}

type range6[V comparable] struct {
	start netip.Addr
	end   netip.Addr
	val   V
}

// DB holds sorted, non-overlapping IPv4 and IPv6 ranges mapping addresses to
// ISO 3166-1 alpha-2 country codes and autonomous system numbers.
// A nil *DB is safe for Lookup, Ranges, and Subset.
type DB struct {
	LoadedAt time.Time

	cc4  []range4[[2]byte]
	cc6  []range6[[2]byte]
	asn4 []range4[uint32]
	asn6 []range6[uint32]
}

// Ranges returns the total number of IPv4 and IPv6 ranges held in db.
func (db *DB) Ranges() int {
	if db == nil {
		return 0
	}
	return len(db.cc4) + len(db.cc6) + len(db.asn4) + len(db.asn6)
}

// Lookup returns the country code and ASN for address a, or "" / 0 when unknown.
// IPv4-mapped IPv6 addresses are unmapped before lookup.
func (db *DB) Lookup(a netip.Addr) (country string, asn uint32) {
	if db == nil || !a.IsValid() {
		return "", 0
	}
	a = a.Unmap()
	if a.Zone() != "" {
		a = a.WithZone("")
	}
	if a.Is4() {
		v := ipv4Uint32(a)
		if cc, ok := lookup4(db.cc4, v); ok {
			country = countryString(cc)
		}
		asn, _ = lookup4(db.asn4, v)
		return country, asn
	}
	if cc, ok := lookup6(db.cc6, a); ok {
		country = countryString(cc)
	}
	asn, _ = lookup6(db.asn6, a)
	return country, asn
}

// Merge combines the country ranges from country and the ASN ranges from asn
// into a single DB. Either argument may be nil. When both are nil, Merge
// returns nil. LoadedAt is set to the older non-zero timestamp of the inputs.
func Merge(country, asn *DB) *DB {
	if country == nil && asn == nil {
		return nil
	}
	out := &DB{}
	if country != nil {
		out.cc4 = country.cc4
		out.cc6 = country.cc6
		out.LoadedAt = country.LoadedAt
	}
	if asn != nil {
		out.asn4 = asn.asn4
		out.asn6 = asn.asn6
		if out.LoadedAt.IsZero() || (!asn.LoadedAt.IsZero() && asn.LoadedAt.Before(out.LoadedAt)) {
			out.LoadedAt = asn.LoadedAt
		}
	}
	return out
}

// ParseCountry parses a DB-IP Lite country CSV (rows: start,end,CC), optionally
// gzip-compressed. Rows with invalid addresses, start > end, invalid country
// codes, or unknown country "ZZ" are skipped.
func ParseCountry(r io.Reader) (*DB, error) {
	return parseCountry(r, MaxUncompressedBytes, MaxRows)
}

func parseCountry(r io.Reader, maxBytes int64, maxRows int) (*DB, error) {
	src, closer, err := openMaybeGzip(r)
	if err != nil {
		return nil, err
	}
	if closer != nil {
		defer closer.Close()
	}
	lr := &limitReader{r: src, rem: maxBytes}
	cr := newCSVReader(lr)

	db := &DB{LoadedAt: time.Now().UTC()}
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, ErrTooLarge) || lr.exceeded {
				return nil, ErrTooLarge
			}
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				rows++
				if rows > maxRows {
					return nil, ErrTooManyRows
				}
				continue
			}
			return nil, fmt.Errorf("geoip: read country csv: %w", err)
		}
		rows++
		if rows > maxRows {
			return nil, ErrTooManyRows
		}
		if len(rec) < 3 {
			continue
		}
		cc := strings.TrimSpace(rec[2])
		if !ValidCountryCode(cc) || cc == "ZZ" {
			continue
		}
		start, end, ok := parseRange(rec[0], rec[1])
		if !ok {
			continue
		}
		val := [2]byte{cc[0], cc[1]}
		if start.Is4() {
			db.cc4 = append(db.cc4, range4[[2]byte]{start: ipv4Uint32(start), end: ipv4Uint32(end), val: val})
		} else {
			db.cc6 = append(db.cc6, range6[[2]byte]{start: start, end: end, val: val})
		}
	}
	db.cc4 = normalize4(db.cc4)
	db.cc6 = normalize6(db.cc6)
	return db, nil
}

// ParseASN parses a DB-IP Lite ASN CSV (rows: start,end,asn,name), optionally
// gzip-compressed. The organization name column is ignored. Rows with invalid
// addresses, start > end, invalid ASNs, or ASN 0 are skipped.
func ParseASN(r io.Reader) (*DB, error) {
	return parseASN(r, MaxUncompressedBytes, MaxRows)
}

func parseASN(r io.Reader, maxBytes int64, maxRows int) (*DB, error) {
	src, closer, err := openMaybeGzip(r)
	if err != nil {
		return nil, err
	}
	if closer != nil {
		defer closer.Close()
	}
	lr := &limitReader{r: src, rem: maxBytes}
	cr := newCSVReader(lr)

	db := &DB{LoadedAt: time.Now().UTC()}
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, ErrTooLarge) || lr.exceeded {
				return nil, ErrTooLarge
			}
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				rows++
				if rows > maxRows {
					return nil, ErrTooManyRows
				}
				continue
			}
			return nil, fmt.Errorf("geoip: read asn csv: %w", err)
		}
		rows++
		if rows > maxRows {
			return nil, ErrTooManyRows
		}
		if len(rec) < 3 {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(rec[2]), 10, 32)
		if err != nil || n == 0 {
			continue
		}
		start, end, ok := parseRange(rec[0], rec[1])
		if !ok {
			continue
		}
		val := uint32(n)
		if start.Is4() {
			db.asn4 = append(db.asn4, range4[uint32]{start: ipv4Uint32(start), end: ipv4Uint32(end), val: val})
		} else {
			db.asn6 = append(db.asn6, range6[uint32]{start: start, end: end, val: val})
		}
	}
	db.asn4 = normalize4(db.asn4)
	db.asn6 = normalize6(db.asn6)
	return db, nil
}

// Subset holds the filtered country and ASN ranges served to an Edge, together
// with a deterministic content hash (Version).
type Subset struct {
	Version string
	db      DB
}

// Lookup returns the country code and ASN for address a from the subset, or
// "" / 0 for addresses outside the subset.
func (s *Subset) Lookup(a netip.Addr) (country string, asn uint32) {
	if s == nil {
		return "", 0
	}
	return s.db.Lookup(a)
}

// Ranges returns the total number of IPv4 and IPv6 ranges in s.
func (s *Subset) Ranges() int {
	if s == nil {
		return 0
	}
	return s.db.Ranges()
}

// Subset returns a Subset containing only the ranges from db whose country code
// is in countries or whose ASN is in asns.
func (db *DB) Subset(countries []string, asns []uint32) *Subset {
	ccWant := make(map[[2]byte]bool, len(countries))
	for _, cc := range countries {
		if ValidCountryCode(cc) {
			ccWant[[2]byte{cc[0], cc[1]}] = true
		}
	}
	asnWant := make(map[uint32]bool, len(asns))
	for _, a := range asns {
		if a > 0 {
			asnWant[a] = true
		}
	}
	sub := &Subset{}
	if db != nil {
		if len(ccWant) > 0 {
			for _, r := range db.cc4 {
				if ccWant[r.val] {
					sub.db.cc4 = append(sub.db.cc4, r)
				}
			}
			for _, r := range db.cc6 {
				if ccWant[r.val] {
					sub.db.cc6 = append(sub.db.cc6, r)
				}
			}
		}
		if len(asnWant) > 0 {
			for _, r := range db.asn4 {
				if asnWant[r.val] {
					sub.db.asn4 = append(sub.db.asn4, r)
				}
			}
			for _, r := range db.asn6 {
				if asnWant[r.val] {
					sub.db.asn6 = append(sub.db.asn6, r)
				}
			}
		}
	}
	sub.Version = subsetVersion(&sub.db)
	return sub
}

type subsetJSON struct {
	Version   string              `json:"version"`
	Countries []countrySubsetJSON `json:"countries"`
	ASNs      []asnSubsetJSON     `json:"asns"`
}

type countrySubsetJSON struct {
	CC string      `json:"cc"`
	V4 [][2]string `json:"v4"`
	V6 [][2]string `json:"v6"`
}

type asnSubsetJSON struct {
	ASN uint32      `json:"asn"`
	V4  [][2]string `json:"v4"`
	V6  [][2]string `json:"v6"`
}

// MarshalJSON encodes s in the Control Plane -> Edge JSON wire format.
func (s *Subset) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	ccByCode := map[[2]byte]*countrySubsetJSON{}
	for _, r := range s.db.cc4 {
		entry := ccByCode[r.val]
		if entry == nil {
			entry = &countrySubsetJSON{CC: countryString(r.val), V4: [][2]string{}, V6: [][2]string{}}
			ccByCode[r.val] = entry
		}
		entry.V4 = append(entry.V4, [2]string{uint32IPv4(r.start).String(), uint32IPv4(r.end).String()})
	}
	for _, r := range s.db.cc6 {
		entry := ccByCode[r.val]
		if entry == nil {
			entry = &countrySubsetJSON{CC: countryString(r.val), V4: [][2]string{}, V6: [][2]string{}}
			ccByCode[r.val] = entry
		}
		entry.V6 = append(entry.V6, [2]string{r.start.String(), r.end.String()})
	}
	countries := make([]countrySubsetJSON, 0, len(ccByCode))
	for _, entry := range ccByCode {
		countries = append(countries, *entry)
	}
	slices.SortFunc(countries, func(a, b countrySubsetJSON) int { return cmp.Compare(a.CC, b.CC) })

	asnByNum := map[uint32]*asnSubsetJSON{}
	for _, r := range s.db.asn4 {
		entry := asnByNum[r.val]
		if entry == nil {
			entry = &asnSubsetJSON{ASN: r.val, V4: [][2]string{}, V6: [][2]string{}}
			asnByNum[r.val] = entry
		}
		entry.V4 = append(entry.V4, [2]string{uint32IPv4(r.start).String(), uint32IPv4(r.end).String()})
	}
	for _, r := range s.db.asn6 {
		entry := asnByNum[r.val]
		if entry == nil {
			entry = &asnSubsetJSON{ASN: r.val, V4: [][2]string{}, V6: [][2]string{}}
			asnByNum[r.val] = entry
		}
		entry.V6 = append(entry.V6, [2]string{r.start.String(), r.end.String()})
	}
	asns := make([]asnSubsetJSON, 0, len(asnByNum))
	for _, entry := range asnByNum {
		asns = append(asns, *entry)
	}
	slices.SortFunc(asns, func(a, b asnSubsetJSON) int { return cmp.Compare(a.ASN, b.ASN) })

	return json.Marshal(subsetJSON{
		Version:   s.Version,
		Countries: countries,
		ASNs:      asns,
	})
}

// ParseSubset decodes a JSON subset produced by Subset.MarshalJSON and builds
// its sorted in-memory lookup tables.
func ParseSubset(r io.Reader) (*Subset, error) {
	return parseSubset(r, MaxUncompressedBytes, MaxRows)
}

func parseSubset(r io.Reader, maxBytes int64, maxRows int) (*Subset, error) {
	lr := &limitReader{r: r, rem: maxBytes}
	var raw subsetJSON
	dec := json.NewDecoder(lr)
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, ErrTooLarge) || lr.exceeded {
			return nil, ErrTooLarge
		}
		return nil, fmt.Errorf("geoip: decode subset: %w", err)
	}
	sub := &Subset{Version: raw.Version}
	rows := 0
	for _, c := range raw.Countries {
		if !ValidCountryCode(c.CC) || c.CC == "ZZ" {
			return nil, fmt.Errorf("geoip: invalid country code %q", c.CC)
		}
		val := [2]byte{c.CC[0], c.CC[1]}
		for _, pair := range c.V4 {
			rows++
			if rows > maxRows {
				return nil, ErrTooManyRows
			}
			start, end, ok := parseRange(pair[0], pair[1])
			if !ok || !start.Is4() {
				return nil, fmt.Errorf("geoip: invalid v4 range %v for %s", pair, c.CC)
			}
			sub.db.cc4 = append(sub.db.cc4, range4[[2]byte]{start: ipv4Uint32(start), end: ipv4Uint32(end), val: val})
		}
		for _, pair := range c.V6 {
			rows++
			if rows > maxRows {
				return nil, ErrTooManyRows
			}
			start, end, ok := parseRange(pair[0], pair[1])
			if !ok || !start.Is6() {
				return nil, fmt.Errorf("geoip: invalid v6 range %v for %s", pair, c.CC)
			}
			sub.db.cc6 = append(sub.db.cc6, range6[[2]byte]{start: start, end: end, val: val})
		}
	}
	for _, a := range raw.ASNs {
		if a.ASN == 0 {
			return nil, errors.New("geoip: ASN 0 is reserved")
		}
		for _, pair := range a.V4 {
			rows++
			if rows > maxRows {
				return nil, ErrTooManyRows
			}
			start, end, ok := parseRange(pair[0], pair[1])
			if !ok || !start.Is4() {
				return nil, fmt.Errorf("geoip: invalid v4 range %v for AS%d", pair, a.ASN)
			}
			sub.db.asn4 = append(sub.db.asn4, range4[uint32]{start: ipv4Uint32(start), end: ipv4Uint32(end), val: a.ASN})
		}
		for _, pair := range a.V6 {
			rows++
			if rows > maxRows {
				return nil, ErrTooManyRows
			}
			start, end, ok := parseRange(pair[0], pair[1])
			if !ok || !start.Is6() {
				return nil, fmt.Errorf("geoip: invalid v6 range %v for AS%d", pair, a.ASN)
			}
			sub.db.asn6 = append(sub.db.asn6, range6[uint32]{start: start, end: end, val: a.ASN})
		}
	}
	sub.db.cc4 = normalize4(sub.db.cc4)
	sub.db.cc6 = normalize6(sub.db.cc6)
	sub.db.asn4 = normalize4(sub.db.asn4)
	sub.db.asn6 = normalize6(sub.db.asn6)
	if sub.Version == "" {
		sub.Version = subsetVersion(&sub.db)
	}
	return sub, nil
}

func subsetVersion(db *DB) string {
	h := sha256.New()
	var buf [36]byte
	_, _ = h.Write([]byte("cc4:"))
	for _, r := range db.cc4 {
		binary.BigEndian.PutUint32(buf[0:4], r.start)
		binary.BigEndian.PutUint32(buf[4:8], r.end)
		buf[8], buf[9] = r.val[0], r.val[1]
		_, _ = h.Write(buf[:10])
	}
	_, _ = h.Write([]byte("cc6:"))
	for _, r := range db.cc6 {
		s, e := r.start.As16(), r.end.As16()
		copy(buf[0:16], s[:])
		copy(buf[16:32], e[:])
		buf[32], buf[33] = r.val[0], r.val[1]
		_, _ = h.Write(buf[:34])
	}
	_, _ = h.Write([]byte("asn4:"))
	for _, r := range db.asn4 {
		binary.BigEndian.PutUint32(buf[0:4], r.start)
		binary.BigEndian.PutUint32(buf[4:8], r.end)
		binary.BigEndian.PutUint32(buf[8:12], r.val)
		_, _ = h.Write(buf[:12])
	}
	_, _ = h.Write([]byte("asn6:"))
	for _, r := range db.asn6 {
		s, e := r.start.As16(), r.end.As16()
		copy(buf[0:16], s[:])
		copy(buf[16:32], e[:])
		binary.BigEndian.PutUint32(buf[32:36], r.val)
		_, _ = h.Write(buf[:36])
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

func openMaybeGzip(r io.Reader) (io.Reader, io.Closer, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, err := br.Peek(2)
	if err == nil && head[0] == 0x1f && head[1] == 0x8b {
		gz, gerr := gzip.NewReader(br)
		if gerr != nil {
			return nil, nil, fmt.Errorf("geoip: open gzip: %w", gerr)
		}
		return gz, gz, nil
	}
	return br, nil, nil
}

func newCSVReader(r io.Reader) *csv.Reader {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	return cr
}

type limitReader struct {
	r        io.Reader
	rem      int64
	exceeded bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > l.rem+1 {
		p = p[:l.rem+1]
	}
	n, err := l.r.Read(p)
	l.rem -= int64(n)
	if l.rem < 0 {
		l.exceeded = true
		return 0, ErrTooLarge
	}
	return n, err
}

func parseRange(startStr, endStr string) (start, end netip.Addr, ok bool) {
	s, err := netip.ParseAddr(strings.TrimSpace(startStr))
	if err != nil || s.Zone() != "" {
		return netip.Addr{}, netip.Addr{}, false
	}
	e, err := netip.ParseAddr(strings.TrimSpace(endStr))
	if err != nil || e.Zone() != "" {
		return netip.Addr{}, netip.Addr{}, false
	}
	s, e = s.Unmap(), e.Unmap()
	if s.Is4() != e.Is4() || s.Compare(e) > 0 {
		return netip.Addr{}, netip.Addr{}, false
	}
	return s, e, true
}

func ipv4Uint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32IPv4(u uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], u)
	return netip.AddrFrom4(b)
}

func normalize4[V comparable](rs []range4[V]) []range4[V] {
	if len(rs) <= 1 {
		return rs
	}
	slices.SortFunc(rs, func(a, b range4[V]) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		return cmp.Compare(a.end, b.end)
	})
	out := rs[:1]
	for _, r := range rs[1:] {
		prev := &out[len(out)-1]
		if r.start > prev.end {
			out = append(out, r)
			continue
		}
		if r.end <= prev.end {
			continue
		}
		if r.val == prev.val {
			prev.end = r.end
			continue
		}
		r.start = prev.end + 1
		out = append(out, r)
	}
	return out
}

func normalize6[V comparable](rs []range6[V]) []range6[V] {
	if len(rs) <= 1 {
		return rs
	}
	slices.SortFunc(rs, func(a, b range6[V]) int {
		if c := a.start.Compare(b.start); c != 0 {
			return c
		}
		return a.end.Compare(b.end)
	})
	out := rs[:1]
	for _, r := range rs[1:] {
		prev := &out[len(out)-1]
		if r.start.Compare(prev.end) > 0 {
			out = append(out, r)
			continue
		}
		if r.end.Compare(prev.end) <= 0 {
			continue
		}
		if r.val == prev.val {
			prev.end = r.end
			continue
		}
		r.start = prev.end.Next()
		out = append(out, r)
	}
	return out
}

func lookup4[V comparable](rs []range4[V], x uint32) (V, bool) {
	var zero V
	i := sort.Search(len(rs), func(i int) bool { return rs[i].end >= x })
	if i < len(rs) && rs[i].start <= x {
		return rs[i].val, true
	}
	return zero, false
}

func lookup6[V comparable](rs []range6[V], a netip.Addr) (V, bool) {
	var zero V
	i := sort.Search(len(rs), func(i int) bool { return rs[i].end.Compare(a) >= 0 })
	if i < len(rs) && rs[i].start.Compare(a) <= 0 {
		return rs[i].val, true
	}
	return zero, false
}
