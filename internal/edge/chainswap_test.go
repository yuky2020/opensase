package edge

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/policy"
)

// fakeTables is a minimal iptables: chains with their rules, and the rules a packet meets.
type fakeTables struct {
	chains map[string][]string
	fail   func(cmd string) bool
	each   func() // runs after every command
}

func (f *fakeTables) run(args ...string) error {
	cmd := strings.Join(args, " ")
	if f.fail != nil && f.fail(cmd) {
		return errors.New("refused")
	}
	defer f.each()
	op, chain, rest := args[0], args[1], args[2:]
	rules, exists := f.chains[chain]
	switch op {
	case "-N":
		if exists {
			return errors.New("chain already exists")
		}
		f.chains[chain] = []string{}
	case "-F":
		f.chains[chain] = []string{}
	case "-C":
		if !slices.Contains(rules, strings.Join(rest, " ")) {
			return errors.New("missing")
		}
	case "-I":
		f.chains[chain] = append([]string{strings.Join(rest[1:], " ")}, rules...)
	case "-A":
		f.chains[chain] = append(rules, strings.Join(rest, " "))
	case "-R":
		if len(rules) == 0 {
			return errors.New("index of replacement too big")
		}
		rules[0] = strings.Join(rest[1:], " ")
	default:
		return errors.New("unknown command " + op)
	}
	return nil
}

func (f *fakeTables) effective(chain string) []string {
	var out []string
	for _, r := range f.chains[chain] {
		if target, ok := strings.CutPrefix(r, "-j "); ok {
			if _, isChain := f.chains[target]; isChain {
				out = append(out, f.effective(target)...)
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func TestSwapChainHasNoGap(t *testing.T) {
	// A restart: the chain of an earlier process still holds its rule.
	f := &fakeTables{chains: map[string][]string{"FORWARD": {"-j X"}, "X": {"-s old"}}, each: func() {}}
	var active string
	one := [][]string{{"-s", "1"}, {"-d", "1"}}
	if err := swapChain(f.run, "FORWARD", "X", &active, one); err != nil {
		t.Fatal(err)
	}
	if got := f.effective("FORWARD"); !slices.Equal(got, []string{"-s 1", "-d 1"}) {
		t.Fatalf("after the first call: %v", got)
	}

	// Every later update shows the old rules or the new ones, never a part.
	prev := f.effective("FORWARD")
	for i, rules := range [][][]string{{{"-s", "1"}, {"-s", "2"}}, {{"-s", "3"}}, {}, one} {
		want := make([]string, 0, len(rules))
		for _, r := range rules {
			want = append(want, strings.Join(r, " "))
		}
		f.each = func() {
			if got := f.effective("FORWARD"); !slices.Equal(got, prev) && !slices.Equal(got, want) {
				t.Errorf("update %d shows %v, want %v or %v", i, got, prev, want)
			}
		}
		if err := swapChain(f.run, "FORWARD", "X", &active, rules); err != nil {
			t.Fatal(err)
		}
		if got := f.effective("FORWARD"); !slices.Equal(got, want) {
			t.Fatalf("update %d: %v, want %v", i, got, want)
		}
		prev = want
	}

	// A refused rule leaves the old set, and the next call works.
	f.fail = func(cmd string) bool { return strings.Contains(cmd, "-s bad") }
	if err := swapChain(f.run, "FORWARD", "X", &active, [][]string{{"-s", "ok"}, {"-s", "bad"}}); err == nil {
		t.Fatal("want an error")
	}
	if got := f.effective("FORWARD"); !slices.Equal(got, prev) {
		t.Fatalf("after a failure: %v, want %v", got, prev)
	}
	f.each = func() {}
	if err := swapChain(f.run, "FORWARD", "X", &active, [][]string{{"-s", "ok"}}); err != nil {
		t.Fatal(err)
	}
	if got := f.effective("FORWARD"); !slices.Equal(got, []string{"-s ok"}) {
		t.Fatalf("after recovery: %v", got)
	}
}

// Traffic of the subnets behind a gateway or site device gets the device's IPS mode and the
// tenant's egress address, like the device's own.
func TestRoutedSubnetsRules(t *testing.T) {
	d4, d6 := addrAt(2)
	e4, e6 := addrAt(3)
	routes := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd00:20::/64")}

	ips := newIPSState(Config{IPSEVESocket: "/tmp/eve.sock"}, nil, nil, nil, nil)
	// Two connectors of one site route the same subnets.
	r4, r6 := ips.computeRules([]ipsDevice{
		{ip4: d4, ip6: d6, mode: policy.IPSPrevent, routes: routes},
		{ip4: e4, ip6: e6, mode: policy.IPSPrevent, routes: routes},
	}, true)
	has := func(rs []ipsRule, p netip.Prefix) (n int) {
		for _, r := range rs {
			if r.addr == p {
				n++
			}
		}
		return n
	}
	if len(r4) != 3 || len(r6) != 3 || has(r4, routes[0]) != 1 || has(r6, routes[1]) != 1 {
		t.Fatalf("ips rules %v %v", r4, r6)
	}

	eg := newEgressState()
	v4, v6 := netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8::10")
	eg.update(map[string][]string{"acme": {v4.String(), v6.String()}}, []netip.Addr{v4, v6})
	eg.setInside("osase0", "", "osbb0")
	var cmds []string
	eg.reconcile(context.Background(), func(_ context.Context, bin string, args ...string) error {
		cmds = append(cmds, bin+" "+strings.Join(args[4:], " "))
		return nil
	}, nil, []egressDevice{{tenantID: "acme", ip4: d4, ip6: d6, routes: routes}}, true)
	at := func(cmd string) int {
		i := slices.Index(cmds, cmd)
		if i < 0 {
			t.Fatalf("missing %q in\n%s", cmd, strings.Join(cmds, "\n"))
		}
		return i
	}
	snat := at("iptables -A OPENSASE-EGRESS-A -s 10.20.0.0/16 -j SNAT --to-source " + v4.String())
	at("ip6tables -A OPENSASE-EGRESS-A -s fd00:20::/64 -j SNAT --to-source " + v6.String())
	if at("iptables -A OPENSASE-EGRESS-A -o osase0 -j RETURN") > snat || at("iptables -A OPENSASE-EGRESS-A -o osbb0 -j RETURN") > snat {
		t.Fatalf("traffic inside the network is translated:\n%s", strings.Join(cmds, "\n"))
	}
}
