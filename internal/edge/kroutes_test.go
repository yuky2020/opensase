package edge

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestKernelRoutesSync(t *testing.T) {
	a, b := netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("10.40.0.0/24")
	var calls []string
	fail := false
	kr := newKernelRoutes("wg0", nil)
	kr.runner = func(_ context.Context, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if fail {
			return errors.New("boom")
		}
		return nil
	}
	steps := []struct {
		name  string
		want  []netip.Prefix
		fail  bool
		calls []string
	}{
		{"install two", []netip.Prefix{a, b}, false, []string{"route replace 10.30.0.0/24 dev wg0", "route replace 10.40.0.0/24 dev wg0"}},
		{"unchanged", []netip.Prefix{b, a}, false, nil},
		{"remove one", []netip.Prefix{b}, false, []string{"route del 10.30.0.0/24 dev wg0"}},
		{"add fails", []netip.Prefix{a, b}, true, []string{"route replace 10.30.0.0/24 dev wg0"}},
		{"retried next time", []netip.Prefix{a, b}, false, []string{"route replace 10.30.0.0/24 dev wg0"}},
		{"ipv6 ignored", []netip.Prefix{a, b, netip.MustParsePrefix("fd00::/64")}, false, nil},
	}
	for _, s := range steps {
		calls, fail = nil, s.fail
		kr.sync(context.Background(), s.want)
		if !slices.Equal(calls, s.calls) {
			t.Errorf("%s: calls %q, want %q", s.name, calls, s.calls)
		}
	}
}

func TestKernelRoutesSyncIPv6(t *testing.T) {
	v4 := netip.MustParsePrefix("10.30.0.0/24")
	v6a := netip.MustParsePrefix("fd00:1::/64")
	v6b := netip.MustParsePrefix("fd00:2::/64")

	var calls []string
	fail := false
	kr := newKernelRoutes("wg0", nil)
	kr.ipv6 = true
	kr.runner = func(_ context.Context, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if fail {
			return errors.New("boom")
		}
		return nil
	}

	steps := []struct {
		name  string
		want  []netip.Prefix
		fail  bool
		calls []string
	}{
		{
			"install v4 and two v6",
			[]netip.Prefix{v6b, v4, v6a},
			false,
			[]string{
				"route replace 10.30.0.0/24 dev wg0",
				"-6 route replace fd00:1::/64 dev wg0",
				"-6 route replace fd00:2::/64 dev wg0",
			},
		},
		{
			"unchanged",
			[]netip.Prefix{v4, v6a, v6b},
			false,
			nil,
		},
		{
			"remove one v6",
			[]netip.Prefix{v4, v6b},
			false,
			[]string{"-6 route del fd00:1::/64 dev wg0"},
		},
		{
			"re-add v6 fails",
			[]netip.Prefix{v4, v6a, v6b},
			true,
			[]string{"-6 route replace fd00:1::/64 dev wg0"},
		},
		{
			"retried next time",
			[]netip.Prefix{v4, v6a, v6b},
			false,
			[]string{"-6 route replace fd00:1::/64 dev wg0"},
		},
		{
			"remove all v6",
			[]netip.Prefix{v4},
			false,
			[]string{
				"-6 route del fd00:1::/64 dev wg0",
				"-6 route del fd00:2::/64 dev wg0",
			},
		},
	}

	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			calls, fail = nil, s.fail
			kr.sync(context.Background(), s.want)
			if !slices.Equal(calls, s.calls) {
				t.Errorf("calls %q, want %q", calls, s.calls)
			}
		})
	}
}

func TestKernelRoutesNoTUN(t *testing.T) {
	kr := newKernelRoutes("", nil)
	kr.runner = func(context.Context, ...string) error { t.Fatal("runner called without a TUN"); return nil }
	kr.sync(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")})
}

func TestKernelRoutesSyncDevices(t *testing.T) {
	devRoute := netip.MustParsePrefix("10.30.0.0/24")
	remIP4 := netip.MustParsePrefix("100.64.0.10/32")
	remIP6 := netip.MustParsePrefix("fd7a:5a5e::a/128")
	remRoute := netip.MustParsePrefix("10.40.0.0/24")

	var calls []string
	fail := false
	kr := newKernelRoutes("wg0", nil)
	kr.ipv6 = true
	kr.runner = func(_ context.Context, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if fail {
			return errors.New("boom")
		}
		return nil
	}

	steps := []struct {
		name  string
		want  map[netip.Prefix]string
		fail  bool
		calls []string
	}{
		{
			name: "install local and backbone routes",
			want: map[netip.Prefix]string{
				devRoute: "wg0",
				remRoute: "osbb0",
				remIP4:   "osbb0",
				remIP6:   "osbb0",
			},
			calls: []string{
				"route replace 10.30.0.0/24 dev wg0",
				"route replace 10.40.0.0/24 dev osbb0",
				"route replace 100.64.0.10/32 dev osbb0",
				"-6 route replace fd7a:5a5e::a/128 dev osbb0",
			},
		},
		{
			name: "unchanged is idempotent",
			want: map[netip.Prefix]string{
				devRoute: "wg0",
				remRoute: "osbb0",
				remIP4:   "osbb0",
				remIP6:   "osbb0",
			},
			calls: nil,
		},
		{
			name: "move route from backbone to local and drop remote tunnel IPs",
			want: map[netip.Prefix]string{
				devRoute: "wg0",
				remRoute: "wg0",
			},
			calls: []string{
				"route replace 10.40.0.0/24 dev wg0",
				"route del 100.64.0.10/32 dev osbb0",
				"-6 route del fd7a:5a5e::a/128 dev osbb0",
			},
		},
		{
			name: "move route to backbone fails and retries",
			want: map[netip.Prefix]string{
				devRoute: "wg0",
				remRoute: "osbb0",
			},
			fail:  true,
			calls: []string{"route replace 10.40.0.0/24 dev osbb0"},
		},
		{
			name: "retry succeeds",
			want: map[netip.Prefix]string{
				devRoute: "wg0",
				remRoute: "osbb0",
			},
			calls: []string{"route replace 10.40.0.0/24 dev osbb0"},
		},
		{
			name:  "remove all",
			want:  nil,
			calls: []string{"route del 10.30.0.0/24 dev wg0", "route del 10.40.0.0/24 dev osbb0"},
		},
	}

	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			calls, fail = nil, s.fail
			kr.syncDevices(context.Background(), s.want)
			if !slices.Equal(calls, s.calls) {
				t.Errorf("calls %q, want %q", calls, s.calls)
			}
		})
	}
}
