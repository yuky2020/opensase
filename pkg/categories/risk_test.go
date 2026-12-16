package categories

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"net/netip"
	"slices"
	"testing"
)

func mustCategory(t *testing.T, name, typ string, domains ...string) *Category {
	t.Helper()
	c, err := NewCategory(name, name, typ, domains)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKnownLookup(t *testing.T) {
	db := (*DB)(nil).With(
		mustCategory(t, "adult", "black", "porn.example"),
		mustCategory(t, "unknown", TypeKnown, "example.com", "shop.example.org", "blogspot.com", "googleapis.com"),
	)
	for _, tc := range []struct {
		host string
		want bool // matches "unknown"
	}{
		{"example.com", false},
		{"www.example.com", false},        // parent known
		{"api.v2.example.com", false},     // grandparent known
		{"shop.example.org", false},       // exact
		{"other.example.org", true},       // sibling of a known name
		{"random-name.test", true},        // nowhere
		{"RANDOM-NAME.TEST.", true},       // normalized
		{"porn.example", true},            // only the known set counts, not other categories
		{"1.2.3.4", false},                // IP literal
		{"localhost", false},              // no dot
		{"", false},                       // empty
		{"[2001:db8::1]", false},          // not a name
		{"blogspot.com", false},           // a known public suffix itself
		{"evil-login.blogspot.com", true}, // known only above its registrable domain
		{"www.evil-login.blogspot.com", true},
		{"fonts.googleapis.com", false}, // a public suffix in the built-in infrastructure list
	} {
		got, ok := db.Lookup(tc.host, []string{"unknown"})
		if ok != tc.want || (ok && got != "unknown") {
			t.Errorf("Lookup(%q) = %q %v, want %v", tc.host, got, ok, tc.want)
		}
	}
	// Order is kept: a blocking category listed first wins.
	if got, ok := db.Lookup("porn.example", []string{"adult", "unknown"}); !ok || got != "adult" {
		t.Errorf("adult first: %q %v", got, ok)
	}
}

func TestLookupIP(t *testing.T) {
	db := (*DB)(nil).With(mustCategory(t, "malware", "black", "1.2.3.4", "evil.example"))
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"1.2.3.4", true},
		{"::ffff:1.2.3.4", true},
		{"2.3.4.5", false},
		{"9.1.2.3", false},
		{"2001:db8::1", false},
	} {
		got, ok := db.LookupIP(netip.MustParseAddr(tc.addr), []string{"malware"})
		if ok != tc.want || (ok && got != "malware") {
			t.Errorf("LookupIP(%s) = %q %v, want %v", tc.addr, got, ok, tc.want)
		}
	}
	// A domain lookup of a parent of the address never matches an IP entry partially.
	if _, ok := db.Lookup("9.1.2.3.4", []string{"malware"}); ok {
		t.Error("partial address matched")
	}
	// The known set never matches IP addresses.
	known := (*DB)(nil).With(mustCategory(t, "unknown", TypeKnown, "example.com"))
	if _, ok := known.LookupIP(netip.MustParseAddr("192.0.2.1"), []string{"unknown"}); ok {
		t.Error("known set matched an address")
	}
}

func nrdZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestParseNRD(t *testing.T) {
	z := nrdZip(t, map[string]string{"domain-names.txt": "new-shop.com\r\nPHISH-Bank.net\n\n# comment\nnew-shop.com\nbad domain\nno-dot\nx.co.uk.\n"})
	got, err := ParseNRD(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"new-shop.com", "phish-bank.net", "x.co.uk"}
	if !slices.Equal(got, want) {
		t.Errorf("ParseNRD = %v, want %v", got, want)
	}
	if _, err := ParseNRD(bytes.NewReader([]byte("not a zip")), 9); err == nil {
		t.Error("garbage accepted")
	}
	empty := nrdZip(t, map[string]string{"domain-names.txt": "\n"})
	if _, err := ParseNRD(bytes.NewReader(empty), int64(len(empty))); err == nil {
		t.Error("empty list accepted")
	}
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestParseCrUX(t *testing.T) {
	csv := "origin,rank\n" +
		"https://www.example.com,1000\n" +
		"https://example.com,1000\n" +
		"https://api.example.com:8443,10000\n" +
		"https://foo.github.io,100000\n" +
		"http://shop.example.co.uk,1000000\n" +
		"https://192.0.2.1,1000\n" +
		"not a url,1000\n" +
		"https://com,1000\n" +
		",\n"
	got, err := ParseCrUX(bytes.NewReader(gz(t, csv)))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"example.co.uk", "example.com", "foo.github.io"}
	if !slices.Equal(got, want) {
		t.Errorf("ParseCrUX = %v, want %v", got, want)
	}
	if _, err := ParseCrUX(bytes.NewReader([]byte("plain"))); err == nil {
		t.Error("non-gzip accepted")
	}
}

func TestBuildKnown(t *testing.T) {
	db := (*DB)(nil).With(
		mustCategory(t, "adult", "black", "porn.example"),
		mustCategory(t, "bank", "white", "bank.example"),
	)
	known := BuildKnown(db, HashDomains([]string{"popular.example"}), HashDomains([]string{"Infra.Example", "not a name"}))
	if known.Name != "unknown" || known.Type != TypeKnown {
		t.Fatalf("BuildKnown = %s/%s", known.Name, known.Type)
	}
	all := (*DB)(nil).With(known)
	for host, want := range map[string]bool{
		"porn.example": false, "x.bank.example": false, "www.popular.example": false,
		"infra.example": false, "fresh.example": true,
	} {
		if _, ok := all.Lookup(host, []string{"unknown"}); ok != want {
			t.Errorf("%s unknown=%v, want %v", host, ok, want)
		}
	}
}

func TestEncodeKnown(t *testing.T) {
	db := (*DB)(nil).With(
		mustCategory(t, "unknown", TypeKnown, "example.com"),
		mustCategory(t, "adult", "black", "porn.example"),
	)
	var b bytes.Buffer
	if err := db.Encode(&b, []string{"unknown", "adult"}); err != nil {
		t.Fatal(err)
	}
	got, err := Decode(&b)
	if err != nil {
		t.Fatal(err)
	}
	u, ok := got.Get("unknown")
	if !ok || u.Type != TypeKnown {
		t.Fatalf("unknown after decode: %+v %v", u, ok)
	}
	a, _ := got.Get("adult")
	if a.Type != "black" {
		t.Errorf("adult type %q", a.Type)
	}
	if _, ok := got.Lookup("fresh.test", []string{"unknown"}); !ok {
		t.Error("decoded known set does not invert")
	}
}

func TestInfraDomains(t *testing.T) {
	d := InfraDomains()
	if len(d) < 100 {
		t.Fatalf("only %d infrastructure domains", len(d))
	}
	for _, n := range d {
		if normalizeEntry(n) != n {
			t.Errorf("infra entry %q is not normalized", n)
		}
	}
}

func TestNewCategoryFromHashes(t *testing.T) {
	c, err := NewCategoryFromHashes("newly-registered", "Newly registered", "black",
		HashDomains([]string{"b.example", "a.example"}), HashDomains([]string{"a.example"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Len() != 2 {
		t.Fatalf("Len = %d", c.Len())
	}
	db := (*DB)(nil).With(c)
	if _, ok := db.Lookup("www.a.example", []string{"newly-registered"}); !ok {
		t.Error("subdomain not matched")
	}
	if _, err := NewCategoryFromHashes("Bad Name", "", "black"); err == nil {
		t.Error("bad name accepted")
	}
}
