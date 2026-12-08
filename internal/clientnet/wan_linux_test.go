//go:build linux

package clientnet

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestWANSetupCommands(t *testing.T) {
	gw0 := netip.MustParseAddr("192.0.2.1")
	gw1 := netip.MustParseAddr("198.51.100.1")

	tests := []struct {
		name     string
		uplinks  []Uplink
		wantCmds []string
		wantUndo []string
		wantErr  bool
	}{
		{
			name: "two uplinks with gateways",
			uplinks: []Uplink{
				{Dev: "eth0", GW: gw0},
				{Dev: "wwan0", GW: gw1},
			},
			wantCmds: []string{
				"route replace default via 192.0.2.1 dev eth0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"rule add fwmark 0x51830 lookup 51830 priority 5190",
				"route replace default via 198.51.100.1 dev wwan0 table 51831",
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
				"rule add fwmark 0x51831 lookup 51831 priority 5190",
			},
			wantUndo: []string{
				"route del default via 192.0.2.1 dev eth0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"route del default via 198.51.100.1 dev wwan0 table 51831",
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
			},
		},
		{
			name: "gateway and point-to-point uplink",
			uplinks: []Uplink{
				{Dev: "eth0", GW: gw0},
				{Dev: "wwan0"},
			},
			wantCmds: []string{
				"route replace default via 192.0.2.1 dev eth0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"rule add fwmark 0x51830 lookup 51830 priority 5190",
				"route replace default dev wwan0 table 51831",
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
				"rule add fwmark 0x51831 lookup 51831 priority 5190",
			},
			wantUndo: []string{
				"route del default via 192.0.2.1 dev eth0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"route del default dev wwan0 table 51831",
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
			},
		},
		{
			name:    "single point-to-point uplink",
			uplinks: []Uplink{{Dev: "ppp0"}},
			wantCmds: []string{
				"route replace default dev ppp0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"rule add fwmark 0x51830 lookup 51830 priority 5190",
			},
			wantUndo: []string{
				"route del default dev ppp0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
			},
		},
		{
			name:    "no uplinks",
			uplinks: nil,
			wantErr: true,
		},
		{
			name: "more than two uplinks",
			uplinks: []Uplink{
				{Dev: "eth0", GW: gw0},
				{Dev: "eth1", GW: gw1},
				{Dev: "wwan0"},
			},
			wantErr: true,
		},
		{
			name:    "empty device",
			uplinks: []Uplink{{GW: gw0}},
			wantErr: true,
		},
		{
			name:    "IPv6 gateway rejected",
			uplinks: []Uplink{{Dev: "eth0", GW: netip.MustParseAddr("2001:db8::1")}},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmds, err := wanSetupCommands(tc.uplinks)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if got := joinIPCmds(cmds); !slices.Equal(got, tc.wantCmds) {
				t.Errorf("cmds:\ngot:  %v\nwant: %v", got, tc.wantCmds)
			}
			if got := joinUndoCmds(cmds); !slices.Equal(got, tc.wantUndo) {
				t.Errorf("undo:\ngot:  %v\nwant: %v", got, tc.wantUndo)
			}
		})
	}
}

func TestWANSetupWithRollbackAndUndo(t *testing.T) {
	uplinks := []Uplink{
		{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
		{Dev: "wwan0"},
	}

	tests := []struct {
		name      string
		failMatch []string
		wantErr   bool
		wantRan   []string
		wantUndo  []string
	}{
		{
			name: "tolerates missing rules on pre-del and tears down in reverse order",
			failMatch: []string{
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
			},
			wantRan: []string{
				"route replace default via 192.0.2.1 dev eth0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"rule add fwmark 0x51830 lookup 51830 priority 5190",
				"route replace default dev wwan0 table 51831",
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
				"rule add fwmark 0x51831 lookup 51831 priority 5190",
			},
			wantUndo: []string{
				"rule del fwmark 0x51831 lookup 51831 priority 5190",
				"route del default dev wwan0 table 51831",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"route del default via 192.0.2.1 dev eth0 table 51830",
			},
		},
		{
			name: "failure on second uplink rolls back first uplink",
			failMatch: []string{
				"route replace default dev wwan0 table 51831",
			},
			wantErr: true,
			wantRan: []string{
				"route replace default via 192.0.2.1 dev eth0 table 51830",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"rule add fwmark 0x51830 lookup 51830 priority 5190",
				"route replace default dev wwan0 table 51831",
				"rule del fwmark 0x51830 lookup 51830 priority 5190",
				"route del default via 192.0.2.1 dev eth0 table 51830",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ran []string
			runner := func(_ context.Context, args ...string) error {
				line := strings.Join(args, " ")
				ran = append(ran, line)
				if slices.Contains(tc.failMatch, line) {
					return errors.New("simulated ip error")
				}
				return nil
			}
			undo, err := wanSetupWith(context.Background(), uplinks, runner)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !slices.Equal(ran, tc.wantRan) {
				t.Errorf("setup calls:\ngot:  %v\nwant: %v", ran, tc.wantRan)
			}
			if tc.wantErr {
				return
			}
			ran = nil
			undo()
			if !slices.Equal(ran, tc.wantUndo) {
				t.Errorf("undo calls:\ngot:  %v\nwant: %v", ran, tc.wantUndo)
			}
		})
	}
}

func TestWANSwitchWith(t *testing.T) {
	cp := netip.MustParseAddr("198.51.100.10")
	edge := netip.MustParseAddr("203.0.113.20")
	v6 := netip.MustParseAddr("2001:db8::10")
	v4Mapped := netip.MustParseAddr("::ffff:198.51.100.10")

	tests := []struct {
		name         string
		uplink       Uplink
		bypass       []netip.Addr
		useMeshTable bool
		failOn       string
		wantCmds     []string
		wantErr      bool
	}{
		{
			name:         "gateway with bypass routes and mesh table",
			uplink:       Uplink{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
			bypass:       []netip.Addr{cp, v6, edge, v4Mapped, {}},
			useMeshTable: true,
			wantCmds: []string{
				"route replace 198.51.100.10/32 via 192.0.2.1 dev eth0",
				"route replace 203.0.113.20/32 via 192.0.2.1 dev eth0",
				"route replace default via 192.0.2.1 dev eth0 table 51820",
			},
		},
		{
			name:         "point-to-point uplink omits via",
			uplink:       Uplink{Dev: "wwan0"},
			bypass:       []netip.Addr{cp},
			useMeshTable: true,
			wantCmds: []string{
				"route replace 198.51.100.10/32 dev wwan0",
				"route replace default dev wwan0 table 51820",
			},
		},
		{
			name:         "mesh table disabled omits table 51820 route",
			uplink:       Uplink{Dev: "eth0", GW: netip.MustParseAddr("192.0.2.1")},
			bypass:       []netip.Addr{cp},
			useMeshTable: false,
			wantCmds: []string{
				"route replace 198.51.100.10/32 via 192.0.2.1 dev eth0",
			},
		},
		{
			name:         "runner failure returns error",
			uplink:       Uplink{Dev: "wwan0"},
			bypass:       []netip.Addr{cp, edge},
			useMeshTable: true,
			failOn:       "route replace 203.0.113.20/32 dev wwan0",
			wantCmds: []string{
				"route replace 198.51.100.10/32 dev wwan0",
				"route replace 203.0.113.20/32 dev wwan0",
			},
			wantErr: true,
		},
		{
			name:    "empty device rejected",
			uplink:  Uplink{GW: netip.MustParseAddr("192.0.2.1")},
			wantErr: true,
		},
		{
			name:    "IPv6 gateway rejected",
			uplink:  Uplink{Dev: "eth0", GW: v6},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ran []string
			runner := func(_ context.Context, args ...string) error {
				line := strings.Join(args, " ")
				ran = append(ran, line)
				if tc.failOn != "" && line == tc.failOn {
					return errors.New("simulated ip failure")
				}
				return nil
			}
			err := wanSwitchWith(context.Background(), tc.uplink, tc.bypass, tc.useMeshTable, runner)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !slices.Equal(ran, tc.wantCmds) {
				t.Errorf("cmds:\ngot:  %v\nwant: %v", ran, tc.wantCmds)
			}
		})
	}
}

func TestResolveBypassWith(t *testing.T) {
	ip4 := netip.MustParseAddr("198.51.100.10")
	ip6 := netip.MustParseAddr("2001:db8::10")
	lookup := fixedLookup(map[string][]netip.Addr{
		"edge.example.test": {ip4, ip6, ip6},
	})

	got := resolveBypassWith(context.Background(), []string{
		"edge.example.test",
		"missing.example.test",
		"::ffff:198.51.100.10",
		"203.0.113.5",
	}, lookup)
	want := []netip.Addr{ip4, ip6, netip.MustParseAddr("203.0.113.5")}
	if !slices.Equal(got, want) {
		t.Errorf("resolveBypassWith = %v, want %v", got, want)
	}
}
