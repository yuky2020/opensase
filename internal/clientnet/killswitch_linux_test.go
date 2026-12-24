package clientnet

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestKillSwitchScript(t *testing.T) {
	s := killSwitchScript("osase0", []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")}, nil, 0, localNameRules{})
	for _, want := range []string{
		"delete table inet opensase_killswitch",
		"policy drop;",
		`oifname "lo" accept`,
		`oifname "osase0" accept`,
		"ip daddr { 198.51.100.1, 203.0.113.9 } accept",
		"ip6 daddr { 2001:db8::1 } accept",
		"udp sport 68 udp dport 67 accept",
		"nd-neighbor-solicit",
		"reject",
		"chain forward {",
		"type filter hook forward priority 0; policy drop;",
		`iifname "osase0" accept`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(killSwitchScript("osase0", nil, nil, 0, localNameRules{}), "daddr") {
		t.Error("empty allow list must not produce an empty set")
	}
}

func TestKillSwitchForwardChain(t *testing.T) {
	tests := []struct {
		name      string
		tunDev    string
		allow     []netip.Addr
		wantFwd   []string
		wantOut   []string
		forbidFwd []string
	}{
		{
			name:   "default tun includes forward drop chain for tunnel only",
			tunDev: "osase0",
			allow:  []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")},
			wantFwd: []string{
				"type filter hook forward priority 0; policy drop;",
				`oifname "osase0" accept`,
				`iifname "osase0" accept`,
			},
			wantOut: []string{
				"ip daddr { 198.51.100.1 } accept",
				"ip6 daddr { 2001:db8::1 } accept",
			},
			forbidFwd: []string{"daddr", `oifname "lo"`},
		},
		{
			name:   "custom tun and duplicate/mapped/zoned allow entries normalized",
			tunDev: "tun1",
			allow: []netip.Addr{
				netip.MustParseAddr("198.51.100.1"),
				netip.MustParseAddr("::ffff:198.51.100.1"),
				netip.MustParseAddr("2001:db8::1"),
				netip.MustParseAddr("2001:db8::1"),
				netip.MustParseAddr("fe80::1%eth0"),
			},
			wantFwd: []string{
				"type filter hook forward priority 0; policy drop;",
				`oifname "tun1" accept`,
				`iifname "tun1" accept`,
			},
			wantOut: []string{
				"ip daddr { 198.51.100.1 } accept",
				"ip6 daddr { 2001:db8::1, fe80::1 } accept",
			},
			forbidFwd: []string{"daddr", "%eth0"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := killSwitchScript(tc.tunDev, tc.allow, nil, 0, localNameRules{})
			outPart, fwdPart, ok := strings.Cut(s, "\tchain forward {\n")
			if !ok {
				t.Fatalf("script missing forward chain:\n%s", s)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(outPart, want) {
					t.Errorf("output chain lacks %q:\n%s", want, outPart)
				}
			}
			for _, want := range tc.wantFwd {
				if !strings.Contains(fwdPart, want) {
					t.Errorf("forward chain lacks %q:\n%s", want, fwdPart)
				}
			}
			for _, forbid := range tc.forbidFwd {
				if strings.Contains(fwdPart, forbid) {
					t.Errorf("forward chain unexpectedly contains %q:\n%s", forbid, fwdPart)
				}
			}
		})
	}
}

func TestEnableKillSwitch(t *testing.T) {
	var scripts []string
	orig, origLook := nft, lookNft
	nft = func(_ context.Context, script string, _ ...string) error {
		scripts = append(scripts, script)
		return nil
	}
	lookNft = func() error { return nil }
	defer func() { nft, lookNft = orig, origLook }()
	undo, err := enableKillSwitch(context.Background(), "osase0", []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, MeshMark, localNameRules{}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	undo()
	if len(scripts) != 2 || !strings.Contains(scripts[0], "policy drop") || !strings.Contains(scripts[0], "meta mark 0x6f73 accept") || strings.Contains(scripts[1], "policy drop") || !strings.Contains(scripts[1], "delete table inet opensase_killswitch") {
		t.Fatalf("scripts %q", scripts)
	}
	if got := resolveAllow(context.Background(), []string{"192.0.2.7", "::ffff:192.0.2.8"}); len(got) != 2 || !got[1].Is4() {
		t.Fatalf("resolveAllow %v", got)
	}
}

func TestKillSwitchMeshMark(t *testing.T) {
	tests := []struct {
		name     string
		meshMark uint32
		wantRule string
	}{
		{
			name:     "zero mark omits meta mark rule",
			meshMark: 0,
			wantRule: "",
		},
		{
			name:     "MeshMark adds meta mark 0x6f73 accept right after loopback and before reject",
			meshMark: MeshMark,
			wantRule: "\t\tmeta mark 0x6f73 accept\n",
		},
		{
			name:     "custom mark formatted in lowercase hex",
			meshMark: 0x1234,
			wantRule: "\t\tmeta mark 0x1234 accept\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := killSwitchScript("osase0", []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil, tc.meshMark, localNameRules{})
			outPart, fwdPart, ok := strings.Cut(s, "\tchain forward {\n")
			if !ok {
				t.Fatalf("script missing forward chain:\n%s", s)
			}
			if strings.Contains(fwdPart, "meta mark") {
				t.Errorf("forward chain must not contain meta mark:\n%s", fwdPart)
			}
			if tc.wantRule == "" {
				if strings.Contains(outPart, "meta mark") {
					t.Errorf("output chain unexpectedly contains meta mark:\n%s", outPart)
				}
				return
			}
			loRule := "\t\toifname \"lo\" accept\n"
			if !strings.Contains(outPart, loRule+tc.wantRule) {
				t.Errorf("output chain must place %q right after loopback accept:\n%s", strings.TrimSpace(tc.wantRule), outPart)
			}
			markIdx := strings.Index(outPart, tc.wantRule)
			rejectIdx := strings.Index(outPart, "\t\treject\n")
			if markIdx < 0 || rejectIdx < 0 || markIdx >= rejectIdx {
				t.Errorf("expected %q before reject (markIdx=%d, rejectIdx=%d):\n%s", strings.TrimSpace(tc.wantRule), markIdx, rejectIdx, outPart)
			}
		})
	}
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestKillSwitchScriptLocalNetworks(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fe80::/10")}
	s := killSwitchScript("osase0", []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nets, 0, localNameRules{})
	for _, want := range []string{
		"ip daddr { 10.0.0.0/8, 192.168.0.0/16 } accept",
		"ip6 daddr { fe80::/10 } accept",
		"meta l4proto { tcp, udp } th dport 53 reject",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// DNS must be rejected before the local networks are accepted; the Edge stays first.
	edge := strings.Index(s, "198.51.100.1")
	dns := strings.Index(s, "th dport 53 reject")
	lan := strings.Index(s, "10.0.0.0/8")
	if edge >= dns || dns >= lan {
		t.Errorf("rule order: edge %d, dns %d, lan %d\n%s", edge, dns, lan, s)
	}
	if strings.Contains(killSwitchScript("osase0", nil, nil, 0, localNameRules{}), "dport 53") {
		t.Error("no local networks: no DNS rule expected")
	}
}

func TestKillSwitchScriptLocalNames(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/8")}
	ln := localNameRules{
		DNS:         []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("fd00::1")},
		ResolverUID: 977,
		MDNS:        true,
	}
	tests := []struct {
		name     string
		nets     []netip.Prefix
		ln       localNameRules
		want     []string
		dontWant []string
	}{
		{
			name: "resolver and mDNS",
			nets: nets,
			ln:   ln,
			want: []string{
				"meta skuid 977 ip daddr { 192.168.1.1 } meta l4proto { tcp, udp } th dport 53 accept",
				"meta skuid 977 ip6 daddr { fd00::1 } meta l4proto { tcp, udp } th dport 53 accept",
				"ip daddr 224.0.0.251 udp dport 5353 accept",
				"ip6 daddr ff02::fb udp dport 5353 accept",
			},
		},
		{
			name:     "no resolver user: DNS stays closed",
			nets:     nets,
			ln:       localNameRules{DNS: ln.DNS},
			dontWant: []string{"skuid", "dport 53 accept"},
		},
		{
			name:     "no local networks: nothing",
			ln:       ln,
			dontWant: []string{"skuid", "5353"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := killSwitchScript("osase0", nil, tc.nets, 0, tc.ln)
			for _, w := range tc.want {
				if !strings.Contains(s, w) {
					t.Errorf("script lacks %q:\n%s", w, s)
				}
			}
			for _, w := range tc.dontWant {
				if strings.Contains(s, w) {
					t.Errorf("script has %q:\n%s", w, s)
				}
			}
			// The resolver exception must come before the DNS reject.
			if acc, rej := strings.Index(s, "dport 53 accept"), strings.Index(s, "dport 53 reject"); acc >= 0 && acc > rej {
				t.Errorf("accept after reject:\n%s", s)
			}
		})
	}
}

// Reapply on Linux: a table with the drop policy exists at every moment.
func TestReapplyKeepsBlocking(t *testing.T) {
	tables := map[string]bool{}
	var trace []string
	orig, origLook := nft, lookNft
	nft = func(_ context.Context, script string, _ ...string) error {
		for _, tb := range []string{ksTable, ksHoldTable} {
			if strings.Contains(script, "delete table inet "+tb+"\n") {
				delete(tables, tb)
			}
			if strings.Contains(script, "table inet "+tb+" {\n") && strings.Contains(script, "policy drop") {
				tables[tb] = true
			}
		}
		trace = append(trace, script)
		if len(tables) == 0 {
			t.Errorf("nothing blocks after:\n%s", script)
		}
		return nil
	}
	lookNft = func() error { return nil }
	defer func() { nft, lookNft = orig, origLook }()

	ctx := context.Background()
	install := func(ctx context.Context, c Config) (func(), error) {
		return enableKillSwitch(ctx, c.Dev, nil, c.LocalNetworks, c.MeshMark, localNameRules{}, discardLog())
	}
	hold := func(ctx context.Context, c Config) (func(), error) { return HoldKillSwitch(ctx, c, discardLog()) }
	old := Config{Dev: "osase0", KillSwitch: true}
	next := old
	next.LocalNetworks = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	undo, err := install(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	if undo, err = Reapply(ctx, old, next, undo, install, hold); err != nil {
		t.Fatal(err)
	}
	if !tables[ksTable] || tables[ksHoldTable] || len(trace) != 5 {
		t.Fatalf("tables %v after %d scripts", tables, len(trace))
	}

	// Neither configuration installs: the copy blocks until undo.
	broken := func(context.Context, Config) (func(), error) { return nil, errors.New("boom") }
	undo, err = Reapply(ctx, next, old, undo, broken, hold)
	if err == nil || errors.Is(err, ErrKeptOld) || undo == nil || tables[ksTable] || !tables[ksHoldTable] {
		t.Fatalf("err %v, tables %v", err, tables)
	}

	// Without the kill switch in the new settings nothing stays behind.
	off := old
	off.KillSwitch = false
	released := false
	undo, err = Reapply(ctx, old, off, func() {}, broken, func(context.Context, Config) (func(), error) {
		return func() { released = true }, nil
	})
	if err == nil || undo != nil || !released {
		t.Fatalf("err %v, released %v", err, released)
	}
}

func TestUpdateHoldScript(t *testing.T) {
	s := killSwitchTable(ksUpdateTable, "osase0", []netip.Addr{netip.MustParseAddr("203.0.113.9")},
		[]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, 0, localNameRules{ResolverUID: 193}, 2*time.Minute)
	out, fwd, ok := strings.Cut(s, "\tchain forward {\n")
	if !ok {
		t.Fatalf("no forward chain:\n%s", s)
	}
	for _, want := range []string{
		"table inet opensase_killswitch_update {",
		"elements = { ipv4 timeout 120s, ipv6 timeout 120s }",
		"meta skuid { 0, 193 } meta l4proto { tcp, udp } th dport { 53, 853 } accept",
		"ip daddr { 203.0.113.9 } accept",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// The first rule of both chains, so nothing is blocked once the set is empty.
	const first = "policy drop;\n\t\tmeta nfproto != @active accept\n"
	if !strings.Contains(out, first) || !strings.Contains(fwd, first) {
		t.Errorf("the expiry rule is not first in both chains:\n%s", s)
	}
	if strings.Contains(killSwitchScript("osase0", nil, nil, 0, localNameRules{ResolverUID: 193}), "853") {
		t.Error("the normal kill switch must not permit other resolvers")
	}
}
