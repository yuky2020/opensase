package edge

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// egressFakeCP wraps fakeCP so tests in egress_test.go can serve EdgePeers.Egress and
// capture EdgeSessions.EgressMissing without modifying edge_test.go.
type egressFakeCP struct {
	*fakeCP
	emu     sync.Mutex
	egress  map[string][]string
	missing chan []string
}

func (c *egressFakeCP) Peers(ctx context.Context) (api.EdgePeers, error) {
	p, err := c.fakeCP.Peers(ctx)
	if err != nil {
		return p, err
	}
	c.emu.Lock()
	defer c.emu.Unlock()
	if len(c.egress) > 0 {
		p.Egress = make(map[string][]string, len(c.egress))
		for k, v := range c.egress {
			p.Egress[k] = append([]string(nil), v...)
		}
	}
	return p, nil
}

func (c *egressFakeCP) ReportSessions(ctx context.Context, s api.EdgeSessions) error {
	if err := c.fakeCP.ReportSessions(ctx, s); err != nil {
		return err
	}
	if c.missing != nil {
		cp := append([]string(nil), s.EgressMissing...)
		select {
		case c.missing <- cp:
		default:
		}
	}
	return nil
}

func (c *egressFakeCP) setEgress(m map[string][]string) {
	c.emu.Lock()
	defer c.emu.Unlock()
	c.egress = maps.Clone(m)
}

func addPeerWithTenant(t *testing.T, fx *fixture, tenant, deviceID string, offset uint32) {
	t.Helper()
	snap := &policy.Snapshot{
		SchemaVersion: 1,
		Version:       1,
		TenantID:      tenant,
		UserID:        "u-" + tenant,
		DeviceID:      deviceID,
		IssuedAt:      time.Now(),
		ExpiresAt:     time.Now().Add(time.Hour),
		Firewall:      policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
	}
	env, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	defer fx.cp.mu.Unlock()
	fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{
		DeviceID:     deviceID,
		TenantID:     tenant,
		Snapshot:     *env,
		TunnelOffset: offset,
	})
}

// host returns the prefix of a single address.
func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

func TestEgressRuleComputation(t *testing.T) {
	st := newEgressState()
	st.update(
		map[string][]string{
			"acme":  {"198.51.100.10", "2001:db8::10"},
			"gamma": {"198.51.100.99"}, // absent from host
		},
		[]netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("2001:db8::10"),
		},
	)

	d1v4, d1v6 := addrAt(2)
	d2v4, d2v6 := addrAt(5)
	b1v4, b1v6 := addrAt(3)
	g1v4, g1v6 := addrAt(4)

	devices := []egressDevice{
		{tenantID: "acme", ip4: d2v4, ip6: d2v6},
		{tenantID: "beta", ip4: b1v4, ip6: b1v6},  // no egress assignment -> shared
		{tenantID: "gamma", ip4: g1v4, ip6: g1v6}, // missing on host -> skipped
		{tenantID: "acme", ip4: d1v4, ip6: d1v6},
	}

	r4, r6 := st.computeRules(devices, false)
	want4 := []egressRule{
		{src: host(d1v4), dst: netip.MustParseAddr("198.51.100.10")},
		{src: host(d2v4), dst: netip.MustParseAddr("198.51.100.10")},
	}
	if !reflect.DeepEqual(r4, want4) {
		t.Fatalf("rules4 (ipv6=false) = %+v, want %+v", r4, want4)
	}
	if len(r6) != 0 {
		t.Fatalf("rules6 (ipv6=false) = %+v, want empty", r6)
	}

	r4, r6 = st.computeRules(devices, true)
	want6 := []egressRule{
		{src: host(d1v6), dst: netip.MustParseAddr("2001:db8::10")},
		{src: host(d2v6), dst: netip.MustParseAddr("2001:db8::10")},
	}
	if !reflect.DeepEqual(r4, want4) {
		t.Fatalf("rules4 (ipv6=true) = %+v, want %+v", r4, want4)
	}
	if !reflect.DeepEqual(r6, want6) {
		t.Fatalf("rules6 (ipv6=true) = %+v, want %+v", r6, want6)
	}
}

func TestEgressReconcileOnlyOnChange(t *testing.T) {
	fx := newFixture(t)
	wcp := &egressFakeCP{fakeCP: fx.cp}
	fx.e.cp = wcp
	fx.e.ipv6 = true

	var mu sync.Mutex
	var cmds []string
	jumpInstalled := map[string]bool{}
	fx.e.natCmd = func(_ context.Context, bin string, args ...string) error {
		mu.Lock()
		defer mu.Unlock()
		line := bin + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if len(args) >= 6 && args[4] == "-C" && args[5] == "POSTROUTING" {
			if !jumpInstalled[bin] {
				return errors.New("rule does not exist")
			}
		}
		if len(args) >= 7 && args[4] == "-I" && args[5] == "POSTROUTING" {
			jumpInstalled[bin] = true
		}
		return nil
	}
	takeCmds := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), cmds...)
		cmds = nil
		return out
	}

	hostIPs := []netip.Addr{
		netip.MustParseAddr("198.51.100.10"),
		netip.MustParseAddr("198.51.100.20"),
		netip.MustParseAddr("2001:db8::10"),
	}
	fx.e.hostAddrsFn = func() []netip.Addr { return hostIPs }

	addPeerWithTenant(t, fx, "acme", "d1", 2)
	addPeerWithTenant(t, fx, "beta", "d2", 3)

	// No egress assignments yet: syncPeers must not invoke iptables/ip6tables.
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := takeCmds(); len(got) != 0 {
		t.Fatalf("commands with no egress = %v, want none", got)
	}

	// Assign dual-stack egress to acme: chain created, jump inserted at pos 1, flushed, rules added.
	wcp.setEgress(map[string][]string{
		"acme": {"198.51.100.10", "2001:db8::10"},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d1v4, d1v6 := addrAt(2)
	wantFirst := []string{
		"iptables -w 5 -t nat -N OPENSASE-EGRESS",
		"iptables -w 5 -t nat -C POSTROUTING -j OPENSASE-EGRESS",
		"iptables -w 5 -t nat -I POSTROUTING 1 -j OPENSASE-EGRESS",
		"iptables -w 5 -t nat -F OPENSASE-EGRESS",
		"iptables -w 5 -t nat -N OPENSASE-EGRESS-A",
		"iptables -w 5 -t nat -F OPENSASE-EGRESS-A",
		"iptables -w 5 -t nat -A OPENSASE-EGRESS-A -s " + d1v4.String() + "/32 -j SNAT --to-source 198.51.100.10",
		"iptables -w 5 -t nat -A OPENSASE-EGRESS -j OPENSASE-EGRESS-A",
		"ip6tables -w 5 -t nat -N OPENSASE-EGRESS",
		"ip6tables -w 5 -t nat -C POSTROUTING -j OPENSASE-EGRESS",
		"ip6tables -w 5 -t nat -I POSTROUTING 1 -j OPENSASE-EGRESS",
		"ip6tables -w 5 -t nat -F OPENSASE-EGRESS",
		"ip6tables -w 5 -t nat -N OPENSASE-EGRESS-A",
		"ip6tables -w 5 -t nat -F OPENSASE-EGRESS-A",
		"ip6tables -w 5 -t nat -A OPENSASE-EGRESS-A -s " + d1v6.String() + "/128 -j SNAT --to-source 2001:db8::10",
		"ip6tables -w 5 -t nat -A OPENSASE-EGRESS -j OPENSASE-EGRESS-A",
	}
	if got := takeCmds(); !reflect.DeepEqual(got, wantFirst) {
		t.Fatalf("first reconcile commands:\n got: %v\nwant: %v", got, wantFirst)
	}

	// Unchanged peer sync runs zero commands.
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := takeCmds(); len(got) != 0 {
		t.Fatalf("unchanged sync ran commands: %v", got)
	}

	// Adding a second acme device fills the spare chains and switches to them.
	addPeerWithTenant(t, fx, "acme", "d3", 4)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d3v4, d3v6 := addrAt(4)
	wantAdded := []string{
		"iptables -w 5 -t nat -N OPENSASE-EGRESS-B",
		"iptables -w 5 -t nat -F OPENSASE-EGRESS-B",
		"iptables -w 5 -t nat -A OPENSASE-EGRESS-B -s " + d1v4.String() + "/32 -j SNAT --to-source 198.51.100.10",
		"iptables -w 5 -t nat -A OPENSASE-EGRESS-B -s " + d3v4.String() + "/32 -j SNAT --to-source 198.51.100.10",
		"iptables -w 5 -t nat -R OPENSASE-EGRESS 1 -j OPENSASE-EGRESS-B",
		"ip6tables -w 5 -t nat -N OPENSASE-EGRESS-B",
		"ip6tables -w 5 -t nat -F OPENSASE-EGRESS-B",
		"ip6tables -w 5 -t nat -A OPENSASE-EGRESS-B -s " + d1v6.String() + "/128 -j SNAT --to-source 2001:db8::10",
		"ip6tables -w 5 -t nat -A OPENSASE-EGRESS-B -s " + d3v6.String() + "/128 -j SNAT --to-source 2001:db8::10",
		"ip6tables -w 5 -t nat -R OPENSASE-EGRESS 1 -j OPENSASE-EGRESS-B",
	}
	if got := takeCmds(); !reflect.DeepEqual(got, wantAdded) {
		t.Fatalf("device-added reconcile commands:\n got: %v\nwant: %v", got, wantAdded)
	}

	// Changing only the IPv4 address rebuilds iptables only, leaving ip6tables untouched.
	wcp.setEgress(map[string][]string{
		"acme": {"198.51.100.20", "2001:db8::10"},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantV4Only := []string{
		"iptables -w 5 -t nat -N OPENSASE-EGRESS-A",
		"iptables -w 5 -t nat -F OPENSASE-EGRESS-A",
		"iptables -w 5 -t nat -A OPENSASE-EGRESS-A -s " + d1v4.String() + "/32 -j SNAT --to-source 198.51.100.20",
		"iptables -w 5 -t nat -A OPENSASE-EGRESS-A -s " + d3v4.String() + "/32 -j SNAT --to-source 198.51.100.20",
		"iptables -w 5 -t nat -R OPENSASE-EGRESS 1 -j OPENSASE-EGRESS-A",
	}
	if got := takeCmds(); !reflect.DeepEqual(got, wantV4Only) {
		t.Fatalf("v4-only change commands:\n got: %v\nwant: %v", got, wantV4Only)
	}

	// Clearing egress switches both families to an empty chain once, then subsequent syncs are silent.
	wcp.setEgress(nil)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantClear := []string{
		"iptables -w 5 -t nat -N OPENSASE-EGRESS-B",
		"iptables -w 5 -t nat -F OPENSASE-EGRESS-B",
		"iptables -w 5 -t nat -R OPENSASE-EGRESS 1 -j OPENSASE-EGRESS-B",
		"ip6tables -w 5 -t nat -N OPENSASE-EGRESS-A",
		"ip6tables -w 5 -t nat -F OPENSASE-EGRESS-A",
		"ip6tables -w 5 -t nat -R OPENSASE-EGRESS 1 -j OPENSASE-EGRESS-A",
	}
	if got := takeCmds(); !reflect.DeepEqual(got, wantClear) {
		t.Fatalf("clear commands:\n got: %v\nwant: %v", got, wantClear)
	}
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := takeCmds(); len(got) != 0 {
		t.Fatalf("post-clear unchanged sync ran commands: %v", got)
	}
}

func TestEgressReconcileWithoutNetAdminLogsOnce(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	st := newEgressState()
	st.update(
		map[string][]string{"acme": {"198.51.100.10"}},
		[]netip.Addr{netip.MustParseAddr("198.51.100.10")},
	)
	d1v4, d1v6 := addrAt(2)
	devs := []egressDevice{{tenantID: "acme", ip4: d1v4, ip6: d1v6}}
	failNAT := func(_ context.Context, _ string, _ ...string) error {
		return errors.New("permission denied")
	}

	st.reconcile(context.Background(), failNAT, log, devs, false)
	st.reconcile(context.Background(), failNAT, log, devs, false)
	st.reconcile(context.Background(), failNAT, log, devs, false)

	if n := strings.Count(buf.String(), "egress nat not configured"); n != 1 {
		t.Fatalf("warning logged %d times, want 1:\n%s", n, buf.String())
	}
}

func TestEgressMissingReported(t *testing.T) {
	fx := newFixture(t)
	wcp := &egressFakeCP{
		fakeCP:  fx.cp,
		missing: make(chan []string, 4),
	}
	fx.e.cp = wcp
	fx.e.natCmd = func(_ context.Context, _ string, _ ...string) error { return nil }

	var hostMu sync.Mutex
	host := []netip.Addr{netip.MustParseAddr("198.51.100.10")}
	fx.e.hostAddrsFn = func() []netip.Addr {
		hostMu.Lock()
		defer hostMu.Unlock()
		return append([]netip.Addr(nil), host...)
	}

	wcp.setEgress(map[string][]string{
		"acme": {"198.51.100.10", "2001:db8::99"},
		"beta": {"198.51.100.99"},
	})
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Present address is usable; absent addresses are not used and listed in missing().
	if ip, ok := fx.e.egress.addrFor("acme", false); !ok || ip != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("acme v4 = (%v, %v), want 198.51.100.10", ip, ok)
	}
	if ip, ok := fx.e.egress.addrFor("acme", true); ok {
		t.Fatalf("acme missing v6 was used: %v", ip)
	}
	if ip, ok := fx.e.egress.addrFor("beta", false); ok {
		t.Fatalf("beta missing v4 was used: %v", ip)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go fx.e.reportLoop(ctx)

	fx.e.triggerReport()
	select {
	case got := <-wcp.missing:
		want := []string{"198.51.100.99", "2001:db8::99"}
		if !slices.Equal(got, want) {
			t.Fatalf("reported EgressMissing = %v, want %v", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for session report")
	}

	// Once 2001:db8::99 appears on the host, the next sync activates it and removes it from missing.
	hostMu.Lock()
	host = append(host, netip.MustParseAddr("2001:db8::99"))
	hostMu.Unlock()
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ip, ok := fx.e.egress.addrFor("acme", true); !ok || ip != netip.MustParseAddr("2001:db8::99") {
		t.Fatalf("acme v6 after host add = (%v, %v), want 2001:db8::99", ip, ok)
	}
	fx.e.triggerReport()
	select {
	case got := <-wcp.missing:
		want := []string{"198.51.100.99"}
		if !slices.Equal(got, want) {
			t.Fatalf("reported EgressMissing after host add = %v, want %v", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second session report")
	}
}

func TestEgressDialerLocalAddr(t *testing.T) {
	fx := newFixture(t)
	fx.e.egress.update(
		map[string][]string{
			"dual":    {"198.51.100.10", "2001:db8::10"},
			"v4only":  {"198.51.100.20"},
			"missing": {"198.51.100.99"},
		},
		[]netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("2001:db8::10"),
			netip.MustParseAddr("198.51.100.20"),
		},
	)
	rs := newResolver(fx.e, "1.1.1.1:53")

	cases := []struct {
		name   string
		tenant string
		dst    netip.Addr
		server string
		wantIP string // "" means nil LocalAddr
	}{
		{"dual v4", "dual", netip.MustParseAddr("93.184.216.34"), "1.1.1.1:53", "198.51.100.10"},
		{"dual v6", "dual", netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"), "[2606:4700:4700::1111]:53", "2001:db8::10"},
		{"v4only v4", "v4only", netip.MustParseAddr("93.184.216.34"), "1.1.1.1:53", "198.51.100.20"},
		{"v4only v6 falls back", "v4only", netip.MustParseAddr("2606:2800:220:1::1"), "[2606:4700:4700::1111]:53", ""},
		{"shared tenant", "shared", netip.MustParseAddr("93.184.216.34"), "1.1.1.1:53", ""},
		{"missing on host", "missing", netip.MustParseAddr("93.184.216.34"), "1.1.1.1:53", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Inspection / proxied TCP dialer.
			d := fx.e.egressTCPDialer(tc.tenant, tc.dst, time.Second)
			if tc.wantIP == "" {
				if d.LocalAddr != nil {
					t.Fatalf("TCP LocalAddr = %v, want nil", d.LocalAddr)
				}
			} else {
				ta, ok := d.LocalAddr.(*net.TCPAddr)
				if !ok || ta == nil || ta.IP.String() != tc.wantIP || ta.Port != 0 {
					t.Fatalf("TCP LocalAddr = %#v, want IP %s port 0", d.LocalAddr, tc.wantIP)
				}
			}

			// DNS upstream UDP and TCP clients.
			udp, tcp := rs.clientsFor(tc.tenant, tc.server)
			if tc.wantIP == "" {
				if udp != rs.udp || tcp != rs.tcp {
					t.Fatalf("expected default DNS clients for %s", tc.name)
				}
				return
			}
			if udp.Dialer == nil || tcp.Dialer == nil {
				t.Fatalf("expected bound Dialer on DNS clients for %s", tc.name)
			}
			ua, ok := udp.Dialer.LocalAddr.(*net.UDPAddr)
			if !ok || ua == nil || ua.IP.String() != tc.wantIP || ua.Port != 0 {
				t.Fatalf("DNS UDP LocalAddr = %#v, want IP %s port 0", udp.Dialer.LocalAddr, tc.wantIP)
			}
			ta, ok := tcp.Dialer.LocalAddr.(*net.TCPAddr)
			if !ok || ta == nil || ta.IP.String() != tc.wantIP || ta.Port != 0 {
				t.Fatalf("DNS TCP LocalAddr = %#v, want IP %s port 0", tcp.Dialer.LocalAddr, tc.wantIP)
			}
		})
	}
}
