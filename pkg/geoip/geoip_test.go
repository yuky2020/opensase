package geoip

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseCountryAndASN(t *testing.T) {
	ccRaw, err := os.ReadFile("testdata/country.csv")
	if err != nil {
		t.Fatal(err)
	}
	asnRaw, err := os.ReadFile("testdata/asn.csv")
	if err != nil {
		t.Fatal(err)
	}

	variants := []struct {
		name string
		cc   []byte
		asn  []byte
	}{
		{"plain csv", ccRaw, asnRaw},
		{"gzip csv", gzipBytes(t, ccRaw), gzipBytes(t, asnRaw)},
	}

	lookupTests := []struct {
		name    string
		addr    netip.Addr
		wantCC  string
		wantASN uint32
	}{
		{"zz skipped", netip.MustParseAddr("0.0.0.1"), "", 0},
		{"before au start", netip.MustParseAddr("0.255.255.255"), "", 0},
		{"au start border", netip.MustParseAddr("1.0.0.0"), "AU", 13335},
		{"au middle", netip.MustParseAddr("1.0.0.128"), "AU", 13335},
		{"au end border", netip.MustParseAddr("1.0.0.255"), "AU", 13335},
		{"after au end", netip.MustParseAddr("1.0.1.0"), "", 0},
		{"it start border", netip.MustParseAddr("198.51.100.0"), "IT", 3269},
		{"it end border", netip.MustParseAddr("198.51.100.127"), "IT", 3269},
		{"ru start border", netip.MustParseAddr("198.51.100.128"), "RU", 4134},
		{"ru end border", netip.MustParseAddr("198.51.100.255"), "RU", 4134},
		{"after ru end", netip.MustParseAddr("198.51.101.0"), "", 0},
		{"reversed row skipped", netip.MustParseAddr("203.0.113.7"), "", 0},
		{"bad cc and asn skipped", netip.MustParseAddr("192.0.2.1"), "", 0},
		{"v4-in-v6 unmapped", netip.MustParseAddr("::ffff:1.0.0.42"), "AU", 13335},
		{"v4-in-v6 unmapped ru", netip.MustParseAddr("::ffff:198.51.100.200"), "RU", 4134},
		{"v6 before jp", netip.MustParseAddr("2001:db8:0:ffff:ffff:ffff:ffff:ffff"), "", 0},
		{"v6 jp start", netip.MustParseAddr("2001:db8:1::"), "JP", 2497},
		{"v6 jp middle", netip.MustParseAddr("2001:db8:1::42"), "JP", 2497},
		{"v6 jp end", netip.MustParseAddr("2001:db8:1::ffff"), "JP", 2497},
		{"v6 after jp", netip.MustParseAddr("2001:db8:1::1:0"), "", 0},
		{"v6 ru start", netip.MustParseAddr("2001:db8:2::"), "RU", 4134},
		{"v6 ru end", netip.MustParseAddr("2001:db8:2::ff"), "RU", 4134},
		{"v6 after ru", netip.MustParseAddr("2001:db8:2::100"), "", 0},
		{"v6 zz skipped", netip.MustParseAddr("2001:db8:3::1"), "", 0},
		{"invalid addr", netip.Addr{}, "", 0},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			ccDB, err := ParseCountry(bytes.NewReader(v.cc))
			if err != nil {
				t.Fatalf("ParseCountry: %v", err)
			}
			if ccDB.Ranges() != 5 {
				t.Fatalf("ccDB.Ranges() = %d, want 5", ccDB.Ranges())
			}
			if ccDB.LoadedAt.IsZero() {
				t.Fatal("ccDB.LoadedAt is zero")
			}

			asnDB, err := ParseASN(bytes.NewReader(v.asn))
			if err != nil {
				t.Fatalf("ParseASN: %v", err)
			}
			if asnDB.Ranges() != 5 {
				t.Fatalf("asnDB.Ranges() = %d, want 5", asnDB.Ranges())
			}

			db := Merge(ccDB, asnDB)
			if db.Ranges() != 10 {
				t.Fatalf("merged Ranges() = %d, want 10", db.Ranges())
			}

			for _, tc := range lookupTests {
				t.Run(tc.name, func(t *testing.T) {
					cc, asn := db.Lookup(tc.addr)
					if cc != tc.wantCC || asn != tc.wantASN {
						t.Errorf("Lookup(%v) = (%q, %d), want (%q, %d)", tc.addr, cc, asn, tc.wantCC, tc.wantASN)
					}
				})
			}
		})
	}
}

func TestNilDBAndSubset(t *testing.T) {
	var db *DB
	if db.Ranges() != 0 {
		t.Fatalf("nil DB Ranges = %d", db.Ranges())
	}
	if cc, asn := db.Lookup(netip.MustParseAddr("1.0.0.1")); cc != "" || asn != 0 {
		t.Fatalf("nil DB Lookup = (%q, %d)", cc, asn)
	}
	var sub *Subset
	if sub.Ranges() != 0 {
		t.Fatalf("nil Subset Ranges = %d", sub.Ranges())
	}
	if cc, asn := sub.Lookup(netip.MustParseAddr("1.0.0.1")); cc != "" || asn != 0 {
		t.Fatalf("nil Subset Lookup = (%q, %d)", cc, asn)
	}
}

func TestUnsortedOverlappingAndQuotedASN(t *testing.T) {
	ccCSV := strings.Join([]string{
		"10.0.0.20,10.0.0.30,DE",
		"10.0.0.10,10.0.0.25,FR",
		"10.0.0.12,10.0.0.15,ES", // completely inside FR
		"short-row",
		"fe80::1%eth0,fe80::2%eth0,IT",
		"2001:db8::20,2001:db8::30,DE",
		"2001:db8::10,2001:db8::25,FR",
	}, "\n")
	ccDB, err := ParseCountry(strings.NewReader(ccCSV))
	if err != nil {
		t.Fatalf("ParseCountry: %v", err)
	}
	tests := []struct {
		ip   string
		want string
	}{
		{"10.0.0.10", "FR"},
		{"10.0.0.13", "FR"},
		{"10.0.0.25", "FR"},
		{"10.0.0.26", "DE"},
		{"10.0.0.30", "DE"},
		{"10.0.0.31", ""},
		{"2001:db8::10", "FR"},
		{"2001:db8::25", "FR"},
		{"2001:db8::26", "DE"},
		{"2001:db8::30", "DE"},
	}
	for _, tc := range tests {
		if got, _ := ccDB.Lookup(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("Lookup(%s) = %q, want %q", tc.ip, got, tc.want)
		}
	}

	asnCSV := strings.Join([]string{
		`198.51.100.0,198.51.100.10,64512,"Example, ""Quoted"", Corp."`,
		`198.51.100.11,198.51.100.20,4294967295,"Max uint32 ASN"`,
		`198.51.100.21,198.51.100.30,4294967296,"Overflow ASN"`,
	}, "\n")
	asnDB, err := ParseASN(strings.NewReader(asnCSV))
	if err != nil {
		t.Fatalf("ParseASN: %v", err)
	}
	if _, got := asnDB.Lookup(netip.MustParseAddr("198.51.100.5")); got != 64512 {
		t.Errorf("quoted ASN = %d, want 64512", got)
	}
	if _, got := asnDB.Lookup(netip.MustParseAddr("198.51.100.15")); got != 4294967295 {
		t.Errorf("max uint32 ASN = %d, want 4294967295", got)
	}
	if _, got := asnDB.Lookup(netip.MustParseAddr("198.51.100.25")); got != 0 {
		t.Errorf("overflow ASN = %d, want 0", got)
	}
}

func TestParseLimits(t *testing.T) {
	line := "1.0.0.0,1.0.0.255,AU\n"
	twoLines := line + "1.0.1.0,1.0.1.255,US\n"

	t.Run("exact byte limit succeeds", func(t *testing.T) {
		db, err := parseCountry(strings.NewReader(line), int64(len(line)), 10)
		if err != nil || db.Ranges() != 1 {
			t.Fatalf("got (%v, %v), want 1 range", db, err)
		}
	})

	t.Run("plain byte limit exceeded", func(t *testing.T) {
		_, err := parseCountry(strings.NewReader(twoLines), int64(len(line)), 10)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v, want ErrTooLarge", err)
		}
	})

	t.Run("gzip uncompressed byte limit exceeded", func(t *testing.T) {
		gz := gzipBytes(t, []byte(strings.Repeat(line, 20)))
		_, err := parseCountry(bytes.NewReader(gz), int64(len(line)*5), 100)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v, want ErrTooLarge", err)
		}
	})

	t.Run("row limit exceeded", func(t *testing.T) {
		asnLines := "1.0.0.0,1.0.0.1,100,A\n1.0.0.2,1.0.0.3,200,B\n1.0.0.4,1.0.0.5,300,C\n"
		if _, err := parseASN(strings.NewReader(asnLines), 1024, 3); err != nil {
			t.Fatalf("exact row limit failed: %v", err)
		}
		if _, err := parseASN(strings.NewReader(asnLines), 1024, 2); !errors.Is(err, ErrTooManyRows) {
			t.Fatalf("err = %v, want ErrTooManyRows", err)
		}
	})

	t.Run("corrupt gzip fails", func(t *testing.T) {
		if _, err := ParseCountry(bytes.NewReader([]byte{0x1f, 0x8b, 0x08, 0x00, 0xff})); err == nil {
			t.Fatal("corrupt gzip accepted")
		}
	})
}

func TestMergeLoadedAt(t *testing.T) {
	if Merge(nil, nil) != nil {
		t.Fatal("Merge(nil, nil) != nil")
	}
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	c := &DB{LoadedAt: t2}
	a := &DB{LoadedAt: t1}
	if m := Merge(c, nil); !m.LoadedAt.Equal(t2) {
		t.Errorf("country only LoadedAt = %v, want %v", m.LoadedAt, t2)
	}
	if m := Merge(nil, a); !m.LoadedAt.Equal(t1) {
		t.Errorf("asn only LoadedAt = %v, want %v", m.LoadedAt, t1)
	}
	if m := Merge(c, a); !m.LoadedAt.Equal(t1) {
		t.Errorf("both LoadedAt = %v, want older %v", m.LoadedAt, t1)
	}
}

func TestSubsetRoundTrip(t *testing.T) {
	ccRaw, err := os.ReadFile("testdata/country.csv")
	if err != nil {
		t.Fatal(err)
	}
	asnRaw, err := os.ReadFile("testdata/asn.csv")
	if err != nil {
		t.Fatal(err)
	}
	ccDB, err := ParseCountry(bytes.NewReader(ccRaw))
	if err != nil {
		t.Fatal(err)
	}
	asnDB, err := ParseASN(bytes.NewReader(asnRaw))
	if err != nil {
		t.Fatal(err)
	}
	db := Merge(ccDB, asnDB)

	sub := db.Subset([]string{"RU", "KP"}, []uint32{4134})
	if sub.Version == "" {
		t.Fatal("empty subset version")
	}
	if sub.Ranges() != 4 { // RU v4+v6, AS4134 v4+v6
		t.Fatalf("sub.Ranges() = %d, want 4", sub.Ranges())
	}

	raw, err := json.Marshal(sub)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	// Verify wire JSON shape matches specification.
	var wire struct {
		Version   string `json:"version"`
		Countries []struct {
			CC string      `json:"cc"`
			V4 [][2]string `json:"v4"`
			V6 [][2]string `json:"v6"`
		} `json:"countries"`
		ASNs []struct {
			ASN uint32      `json:"asn"`
			V4  [][2]string `json:"v4"`
			V6  [][2]string `json:"v6"`
		} `json:"asns"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("unmarshal wire: %v", err)
	}
	if wire.Version != sub.Version || len(wire.Countries) != 1 || wire.Countries[0].CC != "RU" ||
		len(wire.Countries[0].V4) != 1 || wire.Countries[0].V4[0] != [2]string{"198.51.100.128", "198.51.100.255"} ||
		len(wire.Countries[0].V6) != 1 || wire.Countries[0].V6[0] != [2]string{"2001:db8:2::", "2001:db8:2::ff"} ||
		len(wire.ASNs) != 1 || wire.ASNs[0].ASN != 4134 {
		t.Fatalf("unexpected wire JSON: %s", raw)
	}

	back, err := ParseSubset(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseSubset: %v", err)
	}
	if back.Version != sub.Version || back.Ranges() != sub.Ranges() {
		t.Fatalf("round trip mismatch: got version=%q ranges=%d, want %q %d", back.Version, back.Ranges(), sub.Version, sub.Ranges())
	}

	tests := []struct {
		ip      string
		wantCC  string
		wantASN uint32
	}{
		{"198.51.100.200", "RU", 4134},
		{"::ffff:198.51.100.128", "RU", 4134},
		{"2001:db8:2::5", "RU", 4134},
		{"1.0.0.1", "", 0},       // AU / 13335 excluded
		{"198.51.100.1", "", 0},  // IT / 3269 excluded
		{"2001:db8:1::1", "", 0}, // JP / 2497 excluded
		{"203.0.113.1", "", 0},   // unknown
	}
	for _, tc := range tests {
		cc, asn := back.Lookup(netip.MustParseAddr(tc.ip))
		if cc != tc.wantCC || asn != tc.wantASN {
			t.Errorf("Lookup(%s) = (%q, %d), want (%q, %d)", tc.ip, cc, asn, tc.wantCC, tc.wantASN)
		}
	}

	// Deterministic version for same subset; different for different subset.
	subSame := db.Subset([]string{"KP", "RU"}, []uint32{4134})
	if subSame.Version != sub.Version {
		t.Errorf("version not deterministic: %q != %q", subSame.Version, sub.Version)
	}
	subOther := db.Subset([]string{"IT"}, nil)
	if subOther.Version == sub.Version {
		t.Errorf("different subsets share version %q", subOther.Version)
	}

	// Invalid subsets rejected.
	for _, bad := range []string{
		`{not json`,
		`{"version":"v","countries":[{"cc":"bad","v4":[]}]}`,
		`{"version":"v","countries":[{"cc":"RU","v4":[["2001:db8::1","2001:db8::2"]]}]}`,
		`{"version":"v","countries":[{"cc":"RU","v6":[["1.0.0.0","1.0.0.1"]]}]}`,
		`{"version":"v","countries":[{"cc":"RU","v4":[["1.0.0.5","1.0.0.1"]]}]}`,
		`{"version":"v","asns":[{"asn":0,"v4":[["1.0.0.0","1.0.0.1"]]}]}`,
	} {
		if _, err := ParseSubset(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseSubset accepted invalid input: %s", bad)
		}
	}
}
