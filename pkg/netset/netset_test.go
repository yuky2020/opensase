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
