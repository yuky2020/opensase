package netset

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

func mustParse(t *testing.T, cidrs ...string) []netip.Prefix {
	t.Helper()
	ps, err := Parse(cidrs)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestSubtract(t *testing.T) {
	tests := []struct {
		name         string
		base, remove []string
		want         []string
	}{
		{"disjoint", []string{"10.0.0.0/8"}, []string{"192.168.0.0/16"}, []string{"10.0.0.0/8"}},
		{"contained removes all", []string{"10.1.0.0/16"}, []string{"10.0.0.0/8"}, []string{}},
		{"hole", []string{"10.0.0.0/8"}, []string{"10.30.0.0/24"}, []string{
			"10.0.0.0/12", "10.16.0.0/13", "10.24.0.0/14", "10.28.0.0/15", "10.30.1.0/24",
			"10.30.2.0/23", "10.30.4.0/22", "10.30.8.0/21", "10.30.16.0/20", "10.30.32.0/19",
			"10.30.64.0/18", "10.30.128.0/17", "10.31.0.0/16",
			"10.32.0.0/11", "10.64.0.0/10", "10.128.0.0/9",
		}},
		{"families stay apart", []string{"0.0.0.0/0"}, []string{"::/0"}, []string{"0.0.0.0/0"}},
		{"merge siblings", []string{"10.0.0.0/9", "10.128.0.0/9"}, nil, []string{"10.0.0.0/8"}},
		{"duplicates and containment", []string{"10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/8"}, nil, []string{"10.0.0.0/8"}},
		{"v6", []string{"fe80::/10"}, []string{"fe80::/11"}, []string{"fea0::/11"}},
		{"unmasked input", []string{"10.1.2.3/8"}, nil, []string{"10.0.0.0/8"}},
		// Regression (FuzzSubtract): Normalize unmapped ::ffff:a.b.c.d/n into an invalid IPv4
		// prefix and dropped it, from base and from remove alike.
		{"v4-mapped base stays v6", []string{"::ffff:0:0/96"}, []string{"0.0.0.0/0"}, []string{"::ffff:0.0.0.0/96"}},
		{"v4-mapped remove", []string{"::ffff:0:0/96"}, []string{"::ffff:0:0/97"}, []string{"::ffff:128.0.0.0/97"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Strings(Subtract(mustParse(t, tt.base...), mustParse(t, tt.remove...)))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestComplement(t *testing.T) {
	got := Strings(Complement(mustParse(t, "128.0.0.0/1", "::/1")))
	want := []string{"0.0.0.0/1", "8000::/1"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := Strings(Complement(nil)); !slices.Equal(got, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("empty: got %v", got)
	}
}

func TestBypass(t *testing.T) {
	got := Strings(Bypass(DefaultExcluded(), []string{"10.0.0.0/9", "10.128.0.0/9", "bad", "192.168.1.0/24"}))
	want := []string{"172.16.0.0/12", "192.168.0.0/24", "192.168.2.0/23", "192.168.4.0/22", "192.168.8.0/21",
		"192.168.16.0/20", "192.168.32.0/19", "192.168.64.0/18", "192.168.128.0/17", "fe80::/10"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if Bypass(nil, []string{"10.0.0.0/8"}) != nil {
		t.Fatal("no excluded networks must give nil")
	}
}

func TestIsLinkLocal(t *testing.T) {
	for c, want := range map[string]bool{"fe80::/10": true, "fe80::/64": true, "fe00::/8": false, "169.254.1.0/24": true, "10.0.0.0/8": false} {
		if got := IsLinkLocal(netip.MustParsePrefix(c)); got != want {
			t.Errorf("%s: got %v", c, got)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, c := range []string{"10.0.0.0", "nope", "fe80::%eth0/64"} {
		if _, err := Parse([]string{c}); err == nil {
			t.Errorf("%q: want error", c)
		}
	}
}

// TestSubtractProperty checks membership on random addresses against a brute-force model.
func TestSubtractProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	randPrefix := func() netip.Prefix {
		var b [4]byte
		for i := range b {
			b[i] = byte(r.IntN(4)) << 6 // few distinct values so prefixes overlap often
		}
		return netip.PrefixFrom(netip.AddrFrom4(b), r.IntN(33)).Masked()
	}
	in := func(ps []netip.Prefix, a netip.Addr) bool {
		return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	for range 300 {
		var base, remove []netip.Prefix
		for range 1 + r.IntN(4) {
			base = append(base, randPrefix())
		}
		for range r.IntN(4) {
			remove = append(remove, randPrefix())
		}
		got := Subtract(base, remove)
		for i := 0; i+1 < len(got); i++ {
			if got[i].Overlaps(got[i+1]) {
				t.Fatalf("overlap in %v", got)
			}
		}
		for range 200 {
			var b [4]byte
			for i := range b {
				b[i] = byte(r.IntN(4))<<6 | byte(r.IntN(2))
			}
			a := netip.AddrFrom4(b)
			if want := in(base, a) && !in(remove, a); in(got, a) != want {
				t.Fatalf("%v minus %v = %v: %v want %v", base, remove, got, a, want)
			}
		}
	}
}

// decodePrefixes reads fuzz records: a flags byte (bit 0 = IPv6), a prefix-length byte
// (taken modulo bitLen+1) and 4 or 16 address bytes. It stops at a short record or after 16.
func decodePrefixes(b []byte) []netip.Prefix {
	var out []netip.Prefix
	for len(b) >= 2 && len(out) < 16 {
		v6, bits := b[0]&1 == 1, int(b[1])
		b = b[2:]
		var a netip.Addr
		if v6 {
			if len(b) < 16 {
				break
			}
			a = netip.AddrFrom16([16]byte(b[:16]))
			b = b[16:]
		} else {
			if len(b) < 4 {
				break
			}
			a = netip.AddrFrom4([4]byte(b[:4]))
			b = b[4:]
		}
		out = append(out, netip.PrefixFrom(a, bits%(a.BitLen()+1)).Masked())
	}
	return out
}

// encodePrefixes is the inverse of decodePrefixes, for the seed corpus.
func encodePrefixes(tb testing.TB, cidrs ...string) []byte {
	tb.Helper()
	var out []byte
	for _, c := range cidrs {
		p := netip.MustParsePrefix(c)
		if p.Addr().Is4() {
			a := p.Addr().As4()
			out = append(append(out, 0, byte(p.Bits())), a[:]...)
		} else {
			a := p.Addr().As16()
			out = append(append(out, 1, byte(p.Bits())), a[:]...)
		}
	}
	return out
}

// span is an inclusive address range, the reference model for prefix arithmetic.
type span struct{ lo, hi netip.Addr }

func prefixSpan(p netip.Prefix) span {
	lo := p.Masked().Addr()
	b := lo.AsSlice()
	for i := p.Bits(); i < lo.BitLen(); i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	hi, _ := netip.AddrFromSlice(b)
	return span{lo, hi}
}

// mergeSpans sorts spans and joins overlapping or adjacent ones of the same family.
func mergeSpans(in []span) []span {
	s := slices.Clone(in)
	slices.SortFunc(s, func(a, b span) int { return a.lo.Compare(b.lo) })
	var out []span
	for _, x := range s {
		if n := len(out); n > 0 {
			last := &out[n-1]
			next := last.hi.Next() // invalid at the end of the family
			if last.hi.Is4() == x.lo.Is4() && (x.lo.Compare(last.hi) <= 0 || (next.IsValid() && next == x.lo)) {
				if x.hi.Compare(last.hi) > 0 {
					last.hi = x.hi
				}
				continue
			}
		}
		out = append(out, x)
	}
	return out
}

func spans(ps []netip.Prefix) []span {
	s := make([]span, len(ps))
	for i, p := range ps {
		s[i] = prefixSpan(p)
	}
	return mergeSpans(s)
}

// subtractSpans removes every remove span from every base span of the same family.
func subtractSpans(base, remove []span) []span {
	cur := slices.Clone(base)
	for _, r := range remove {
		var next []span
		for _, b := range cur {
			if b.lo.Is4() != r.lo.Is4() || r.hi.Compare(b.lo) < 0 || r.lo.Compare(b.hi) > 0 {
				next = append(next, b)
				continue
			}
			if r.lo.Compare(b.lo) > 0 {
				next = append(next, span{b.lo, r.lo.Prev()})
			}
			if r.hi.Compare(b.hi) < 0 {
				next = append(next, span{r.hi.Next(), b.hi})
			}
		}
		cur = next
	}
	return mergeSpans(cur)
}

var allSpans = []span{
	{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")},
	{netip.MustParseAddr("::"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
}

func inPrefixes(ps []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// checkComplement fails unless Complement(x) and x are disjoint and together cover both families.
func checkComplement(t *testing.T, x []netip.Prefix) {
	t.Helper()
	c := Complement(x)
	for _, p := range c {
		for _, q := range x {
			if p.Overlaps(q) {
				t.Fatalf("Complement(%v) = %v: %v overlaps %v", Strings(x), Strings(c), p, q)
			}
		}
	}
	if u := spans(append(slices.Clone(c), x...)); !slices.Equal(u, allSpans) {
		t.Fatalf("Complement(%v) = %v: union %v does not cover everything", Strings(x), Strings(c), u)
	}
}

func FuzzSubtract(f *testing.F) {
	seeds := [][2][]string{
		{{"10.0.0.0/8"}, {"192.168.0.0/16"}},
		{{"10.1.0.0/16"}, {"10.0.0.0/8"}},
		{{"10.0.0.0/8"}, {"10.30.0.0/24"}},
		{{"0.0.0.0/0"}, {"::/0"}},
		{{"10.0.0.0/9", "10.128.0.0/9"}, nil},
		{{"10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/8"}, nil},
		{{"fe80::/10"}, {"fe80::/11"}},
		{{"0.0.0.0/0", "::/0"}, {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fe80::/10"}},
		{{"0.0.0.0/0"}, {"255.255.255.255/32", "0.0.0.0/32"}},
		{{"::/0"}, {"::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "2001:db8::1/128"}},
		{{"192.168.1.1/32", "2001:db8::/32"}, {"192.168.1.1/32", "2001:db8::/33"}},
		{{"::ffff:0:0/96"}, {"0.0.0.0/0"}},
	}
	for _, s := range seeds {
		f.Add(encodePrefixes(f, s[0]...), encodePrefixes(f, s[1]...))
	}
	f.Fuzz(func(t *testing.T, baseB, removeB []byte) {
		base, remove := decodePrefixes(baseB), decodePrefixes(removeB)
		got := Subtract(base, remove)
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("%v minus %v = %v: "+format, append([]any{Strings(base), Strings(remove), Strings(got)}, args...)...)
		}
		for i, p := range got {
			if p != p.Masked() {
				fail("%v not masked", p)
			}
			if i > 0 && comparePrefix(got[i-1], p) >= 0 {
				fail("not sorted at %d", i)
			}
			for _, q := range got[i+1:] {
				if p.Overlaps(q) {
					fail("%v overlaps %v", p, q)
				}
			}
		}
		if n := Normalize(got); !slices.Equal(n, got) {
			fail("Normalize gives %v", Strings(n))
		}
		if want, have := subtractSpans(spans(base), spans(remove)), spans(got); !slices.Equal(have, want) {
			fail("covers %v, reference %v", have, want)
		}
		for _, p := range append(slices.Clone(base), remove...) {
			s := prefixSpan(p)
			for _, a := range []netip.Addr{s.lo, s.hi, s.lo.Prev(), s.hi.Next()} {
				if !a.IsValid() {
					continue
				}
				if want := inPrefixes(base, a) && !inPrefixes(remove, a); inPrefixes(got, a) != want {
					fail("%v: in result %v, want %v", a, !want, want)
				}
			}
		}
		checkComplement(t, got)
		checkComplement(t, Normalize(base))
	})
}
