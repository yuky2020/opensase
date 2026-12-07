package edge

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/geoip"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

type fakeGeoCP struct {
	*fakeCP
	geoMu   sync.Mutex
	geoDB   *geoip.DB
	geoErr  error
	geoGets []string
}

func (f *fakeGeoCP) Geo(_ context.Context, countries []string, asns []uint32, etag string) ([]byte, string, bool, error) {
	f.geoMu.Lock()
	defer f.geoMu.Unlock()
	if f.geoErr != nil {
		return nil, "", false, f.geoErr
	}
	if f.geoDB == nil {
		return nil, "", false, errors.New("404 no geo data loaded")
	}
	asnStrs := make([]string, len(asns))
	for i, a := range asns {
		asnStrs[i] = strconv.FormatUint(uint64(a), 10)
	}
	f.geoGets = append(f.geoGets, strings.Join(countries, ",")+";"+strings.Join(asnStrs, ","))
	sub := f.geoDB.Subset(countries, asns)
	tag := `"` + sub.Version + `"`
	if etag == tag {
		return nil, tag, true, nil
	}
	b, err := json.Marshal(sub)
	if err != nil {
		return nil, "", false, err
	}
	return b, tag, false, nil
}

func testGeoDB(t *testing.T) *geoip.DB {
	t.Helper()
	cc, err := geoip.ParseCountry(strings.NewReader(
		"198.51.100.0,198.51.100.255,RU\n" +
			"192.0.2.0,192.0.2.255,IT\n" +
			"2001:db8:2::,2001:db8:2::ff,RU\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	asn, err := geoip.ParseASN(strings.NewReader(
		"198.51.100.0,198.51.100.255,4134,\"Chinanet\"\n" +
			"192.0.2.0,192.0.2.255,3269,\"Telecom Italia\"\n",
	))
	if err != nil {
		t.Fatal(err)
	}
	return geoip.Merge(cc, asn)
}

func setDeviceGeoRules(t *testing.T, fx *fixture, id string, v uint64, allowUser bool, rules []policy.Rule) {
	t.Helper()
	snap := &policy.Snapshot{
		SchemaVersion: 1,
		Version:       v,
		TenantID:      "acme",
		UserID:        "u1",
		DeviceID:      id,
		IssuedAt:      time.Now(),
		ExpiresAt:     time.Now().Add(time.Hour),
		Firewall: policy.FirewallPolicy{
			DefaultAction:  policy.ActionAllow,
			AllowUserRules: allowUser,
			Rules:          rules,
		},
		DNS: policy.DNSPolicy{BlockResponse: "nxdomain"},
	}
	env, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	defer fx.cp.mu.Unlock()
	for i := range fx.cp.peers.Devices {
		if fx.cp.peers.Devices[i].DeviceID == id {
			fx.cp.peers.Devices[i].Snapshot = *env
			return
		}
	}
	fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{DeviceID: id, TenantID: "acme", Snapshot: *env})
}

func TestWantedGeoAndSync(t *testing.T) {
	fx := newFixture(t)
	gcp := &fakeGeoCP{fakeCP: fx.cp}
	fx.e.cp = gcp

	// Two devices with tenant and user rules referencing overlapping countries and ASNs.
	setDeviceGeoRules(t, fx, "d1", 1, true, []policy.Rule{
		{ID: "t1", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionBlock, Match: policy.Match{Countries: []string{"RU", "KP"}, ASNs: []uint32{4134}}},
		{ID: "u1", Source: policy.SourceUser, Priority: 2, Action: policy.ActionBlock, Match: policy.Match{Countries: []string{"CN"}, ASNs: []uint32{64500}}},
	})
	setDeviceGeoRules(t, fx, "d2", 1, false, []policy.Rule{
		{ID: "t2", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionBlock, Match: policy.Match{Countries: []string{"RU"}, ASNs: []uint32{3269, 4134}}},
		// User rules disallowed for d2, so "US" must not be included.
		{ID: "u2", Source: policy.SourceUser, Priority: 2, Action: policy.ActionBlock, Match: policy.Match{Countries: []string{"US"}}},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}

	cc, asns := fx.e.wantedGeo()
	if !slices.Equal(cc, []string{"CN", "KP", "RU"}) || !slices.Equal(asns, []uint32{3269, 4134, 64500}) {
		t.Fatalf("wantedGeo = (%v, %v), want ([CN KP RU], [3269 4134 64500])", cc, asns)
	}

	// Sync fails when CP has no geo data.
	now := time.Now()
	if err := fx.e.syncGeo(context.Background(), now); err == nil {
		t.Fatal("syncGeo succeeded without CP geo data")
	}

	// Provide DB on CP: first sync fetches, within 6h skips, after 6h revalidates with ETag (304).
	gcp.geoMu.Lock()
	gcp.geoDB = testGeoDB(t)
	gcp.geoMu.Unlock()
	if err := fx.e.syncGeo(context.Background(), now); err != nil {
		t.Fatalf("first syncGeo: %v", err)
	}
	if err := fx.e.syncGeo(context.Background(), now.Add(time.Hour)); err != nil {
		t.Fatalf("fresh syncGeo: %v", err)
	}
	if err := fx.e.syncGeo(context.Background(), now.Add(7*time.Hour)); err != nil {
		t.Fatalf("revalidation syncGeo: %v", err)
	}
	gcp.geoMu.Lock()
	gets := append([]string(nil), gcp.geoGets...)
	gcp.geoMu.Unlock()
	if len(gets) != 2 || gets[0] != "CN,KP,RU;3269,4134,64500" {
		t.Fatalf("geo fetches = %v, want 2 fetches", gets)
	}
	if fx.e.geo.Load() == nil {
		t.Fatal("subset dropped after 304")
	}

	// Sync error keeps the last good subset.
	gcp.geoMu.Lock()
	gcp.geoErr = errors.New("upstream error")
	gcp.geoMu.Unlock()
	if err := fx.e.syncGeo(context.Background(), now.Add(14*time.Hour)); err == nil {
		t.Fatal("expected syncGeo error")
	}
	if fx.e.geo.Load() == nil {
		t.Fatal("last good subset lost on sync error")
	}

	// Removing all geo rules drops the subset.
	gcp.geoMu.Lock()
	gcp.geoErr = nil
	gcp.geoMu.Unlock()
	setDeviceGeoRules(t, fx, "d1", 2, false, nil)
	setDeviceGeoRules(t, fx, "d2", 2, false, nil)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := fx.e.syncGeo(context.Background(), now.Add(15*time.Hour)); err != nil {
		t.Fatalf("empty syncGeo: %v", err)
	}
	if fx.e.geo.Load() != nil {
		t.Fatal("subset kept when wanted set became empty")
	}
}

func TestEdgeFillGeo(t *testing.T) {
	fx := newFixture(t)
	gcp := &fakeGeoCP{fakeCP: fx.cp, geoDB: testGeoDB(t)}
	fx.e.cp = gcp

	// Empty wanted set: GeoKnown is true with empty country/ASN.
	setDeviceGeoRules(t, fx, "d1", 1, false, nil)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fl := policy.Flow{DstIP: "198.51.100.10", DstCountry: "XX", DstASN: 99}
	fx.e.fillGeo(&fl)
	if !fl.GeoKnown || fl.DstCountry != "" || fl.DstASN != 0 {
		t.Fatalf("empty wanted fillGeo = %+v, want GeoKnown=true empty", fl)
	}

	// Wanted set non-empty before subset is loaded: GeoKnown stays false.
	setDeviceGeoRules(t, fx, "d1", 2, false, []policy.Rule{
		{ID: "block-ru", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionBlock, Match: policy.Match{Countries: []string{"RU"}, ASNs: []uint32{4134}}},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fl = policy.Flow{DstIP: "198.51.100.10"}
	fx.e.fillGeo(&fl)
	if fl.GeoKnown || fl.DstCountry != "" || fl.DstASN != 0 {
		t.Fatalf("without subset fillGeo = %+v, want GeoKnown=false", fl)
	}

	// After subset loads: GeoKnown is true and matching IPs are populated; unwanted IPs stay empty.
	if err := fx.e.syncGeo(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		ip      string
		wantCC  string
		wantASN uint32
	}{
		{"wanted v4", "198.51.100.10", "RU", 4134},
		{"wanted v6", "2001:db8:2::10", "RU", 0},
		{"unwanted country/asn", "192.0.2.10", "", 0},
		{"unknown ip", "203.0.113.10", "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := policy.Flow{DstIP: tc.ip}
			fx.e.fillGeo(&f)
			if !f.GeoKnown || f.DstCountry != tc.wantCC || f.DstASN != tc.wantASN {
				t.Errorf("fillGeo(%s) = %+v, want GeoKnown=true cc=%q asn=%d", tc.ip, f, tc.wantCC, tc.wantASN)
			}
		})
	}

	// Expanding the wanted set beyond the loaded subset leaves GeoKnown false until synced again.
	setDeviceGeoRules(t, fx, "d1", 3, false, []policy.Rule{
		{ID: "block-ru-it", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionBlock, Match: policy.Match{Countries: []string{"RU", "IT"}, ASNs: []uint32{4134}}},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fl = policy.Flow{DstIP: "192.0.2.10"}
	fx.e.fillGeo(&fl)
	if fl.GeoKnown {
		t.Fatalf("stale subset marked GeoKnown=true: %+v", fl)
	}
}

func TestFilterGeoBlockAndAskPath(t *testing.T) {
	fx := newFixture(t)
	gcp := &fakeGeoCP{fakeCP: fx.cp, geoDB: testGeoDB(t)}
	fx.e.cp = gcp

	setDeviceGeoRules(t, fx, "d1", 1, false, []policy.Rule{
		{ID: "block-ru", Source: policy.SourceTenant, Priority: 1, Action: policy.ActionBlock, Log: true, Match: policy.Match{Countries: []string{"RU"}}},
		{ID: "block-evil-ru", Source: policy.SourceTenant, Priority: 2, Action: policy.ActionBlock, Log: true, Match: policy.Match{Domains: []string{"evil.example"}, Countries: []string{"RU"}}},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	if err := fx.e.reg.allocateLocked(d); err != nil {
		fx.e.reg.mu.Unlock()
		t.Fatal(err)
	}
	me := d.ip4.String()
	me6 := d.ip6.String()
	fx.e.reg.mu.Unlock()

	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	defer f.Close()
	rd := startReader(f)
	write := func(pkt []byte) bool {
		t.Helper()
		before := ft.nWrites()
		if _, err := f.Write([][]byte{pkt}, 0); err != nil {
			t.Fatal(err)
		}
		return ft.nWrites() > before
	}

	// Before the subset is loaded, country rules use the cloud ask path.
	fx.cp.mu.Lock()
	fx.cp.decide = func(_ string, fl policy.Flow) (api.DecideResponse, error) {
		act := policy.ActionAllow
		if fl.DstIP == "198.51.100.10" {
			act = policy.ActionBlock
		}
		return api.DecideResponse{
			Decision: policy.Decision{Action: act, Layer: policy.LayerCloud, RuleID: "cloud:geo", Log: true},
			TTL:      300,
		}, nil
	}
	fx.cp.mu.Unlock()

	synAsk := ipv4(me, "198.51.100.10", packet.ProtoTCP, tcpSeg(45000, 443, packet.FlagSYN))
	if write(synAsk) {
		t.Fatal("undecided packet passed before geo subset loaded")
	}
	waitFor(t, func() bool {
		_, ok := fx.e.dec.lookup("d1", policy.Flow{Protocol: "tcp", DstIP: "198.51.100.10", DstPort: 443}, time.Now())
		return ok
	})
	if write(synAsk) {
		t.Fatal("cloud-blocked retransmission passed")
	}
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("expected RST for cloud-blocked flow")
	}
	fx.cp.mu.Lock()
	decidesBefore := fx.cp.decides
	fx.cp.mu.Unlock()
	if decidesBefore == 0 {
		t.Fatal("cloud ask path was not invoked before subset loaded")
	}

	// Sync the geo subset: the Edge now enforces the country rule locally without cloud calls.
	if err := fx.e.syncGeo(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}

	// RU IPv4 flow blocked locally by block-ru.
	if write(ipv4(me, "198.51.100.20", packet.ProtoTCP, tcpSeg(45001, 443, packet.FlagSYN))) {
		t.Fatal("RU IPv4 flow passed after geo subset loaded")
	}
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("expected RST for locally blocked RU flow")
	}

	// RU IPv6 flow blocked locally by block-ru.
	if write(ipv6(me6, "2001:db8:2::20", packet.ProtoTCP, tcpSeg(45002, 443, packet.FlagSYN))) {
		t.Fatal("RU IPv6 flow passed after geo subset loaded")
	}
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("expected RST for locally blocked RU IPv6 flow")
	}

	// Non-RU IPv4 flow allowed locally.
	if !write(ipv4(me, "192.0.2.20", packet.ProtoTCP, tcpSeg(45003, 443, packet.FlagSYN))) {
		t.Fatal("non-RU IPv4 flow blocked")
	}

	fx.e.flows.mu.Lock()
	var sawLocalRU4, sawLocalRU6 bool
	for _, r := range fx.e.flows.recs {
		if r.Decision.Action == policy.ActionBlock && r.Decision.Layer == policy.LayerTenant && r.Decision.RuleID == "block-ru" {
			switch r.Flow.DstIP {
			case "198.51.100.20":
				sawLocalRU4 = true
			case "2001:db8:2::20":
				sawLocalRU6 = true
			}
		}
	}
	fx.e.flows.mu.Unlock()
	if !sawLocalRU4 || !sawLocalRU6 {
		t.Fatalf("missing local block-ru records: v4=%v v6=%v", sawLocalRU4, sawLocalRU6)
	}

	fx.cp.mu.Lock()
	decidesAfter := fx.cp.decides
	fx.cp.mu.Unlock()
	if decidesAfter != decidesBefore {
		t.Fatalf("unexpected cloud decide calls after subset loaded: before=%d after=%d", decidesBefore, decidesAfter)
	}

	// Verify hostDecision in web.go also fills geo before Evaluate.
	c := d.compiled.Load()
	if dec, blocked := f.hostDecision(c, policy.Flow{Protocol: "tcp", DstPort: 443, Domain: "evil.example"}, netip.MustParseAddr("198.51.100.20")); !blocked || dec.RuleID != "tenant:block-ru" {
		t.Fatalf("hostDecision RU = (%+v, %v), want blocked by tenant:block-ru", dec, blocked)
	}
	if dec, blocked := f.hostDecision(c, policy.Flow{Protocol: "tcp", DstPort: 443, Domain: "evil.example"}, netip.MustParseAddr("192.0.2.20")); blocked {
		t.Fatalf("hostDecision non-RU = (%+v, %v), want allowed", dec, blocked)
	}
}
