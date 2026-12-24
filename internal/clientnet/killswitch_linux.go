package clientnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/yuky2020/opensase/pkg/netset"
)

// Linux kill switch (issue #79): while the tunnel is up, an nftables table of its own drops
// every packet that leaves outside the tunnel (both locally originated and forwarded), except
// to the Edge and Control Plane addresses (bypass hosts), loopback, DHCP and IPv6 neighbour
// discovery. Gateway mode manages forwarding separately and does not enable this kill switch.
// Removing the table on disconnect restores normal traffic. If the daemon dies, the table stays
// and the machine stays offline until `opensase disconnect` or a reboot (the table is not
// persistent).

const ksTable = "opensase_killswitch"

// ksHoldTable is a second copy of the kill switch that stays while Reapply replaces the first.
const ksHoldTable = "opensase_killswitch_hold"

// ksUpdateTable is the copy that stays while an update replaces the daemon. The kernel ends it:
// its rules apply only while the set ksActiveSet has elements, and those have a timeout. A
// failed update can therefore not leave the machine offline, whatever happens to the daemon.
const (
	ksUpdateTable = "opensase_killswitch_update"
	ksActiveSet   = "active"
)

// localNameRules are the kill switch exceptions for local names (ADR-0058).
type localNameRules struct {
	// DNS are the physical network's resolvers that systemd-resolved may query on port 53.
	DNS []netip.Addr
	// ResolverUID is the uid of systemd-resolved: only that user may reach DNS.
	ResolverUID uint32
	// MDNS permits UDP 5353 to the mDNS multicast groups.
	MDNS bool
}

// killSwitchScript returns the nft script installing the kill switch.
func killSwitchScript(tunDev string, allow []netip.Addr, localNets []netip.Prefix, meshMark uint32, ln localNameRules) string {
	return killSwitchTable(ksTable, tunDev, allow, localNets, meshMark, ln, 0)
}

// killSwitchTable returns the script for one table. With expiry > 0 its rules stop applying
// after that time, and the system's resolver may look up names on the physical network: the new
// daemon must find the Control Plane before it has a tunnel.
func killSwitchTable(table, tunDev string, allow []netip.Addr, localNets []netip.Prefix, meshMark uint32, ln localNameRules, expiry time.Duration) string {
	var v4, v6 []string
	seen := make(map[netip.Addr]bool, len(allow))
	for _, a := range allow {
		a = a.Unmap().WithZone("")
		if !a.IsValid() || seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	var b strings.Builder
	// Delete-and-create in one transaction: re-running replaces the old rules atomically.
	fmt.Fprintf(&b, "table inet %s {}\ndelete table inet %s\ntable inet %s {\n", table, table, table)
	expired := ""
	if expiry > 0 {
		secs := max(1, int64(expiry/time.Second))
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype nf_proto; flags timeout;\n\t\telements = { ipv4 timeout %ds, ipv6 timeout %ds }\n\t}\n", ksActiveSet, secs, secs)
		expired = fmt.Sprintf("\t\tmeta nfproto != @%s accept\n", ksActiveSet)
	}
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority 0; policy drop;\n")
	b.WriteString(expired)
	b.WriteString("\t\toifname \"lo\" accept\n")
	if expiry > 0 {
		uids := "0"
		if ln.ResolverUID != 0 {
			uids += fmt.Sprintf(", %d", ln.ResolverUID)
		}
		fmt.Fprintf(&b, "\t\tmeta skuid { %s } meta l4proto { tcp, udp } th dport { 53, 853 } accept\n", uids)
	}
	if meshMark != 0 {
		// Direct-link sockets set SO_MARK=meshMark (ADR-0034). Setting SO_MARK requires
		// CAP_NET_ADMIN, so unprivileged processes cannot spoof this mark to bypass the kill switch.
		fmt.Fprintf(&b, "\t\tmeta mark 0x%x accept\n", meshMark)
	}
	fmt.Fprintf(&b, "\t\toifname %q accept\n", tunDev)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "\t\tip daddr { %s } accept\n", strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "\t\tip6 daddr { %s } accept\n", strings.Join(v6, ", "))
	}
	var n4, n6 []string
	for _, p := range netset.Normalize(localNets) {
		if p.Addr().Is4() {
			n4 = append(n4, p.String())
		} else {
			n6 = append(n6, p.String())
		}
	}
	if len(n4)+len(n6) > 0 {
		// Local networks outside the tunnel (ADR-0054), but not their DNS servers: names
		// resolve through the tunnel, except the local suffixes that systemd-resolved sends to
		// the physical network's resolver (ADR-0058). Only its uid may do that, so no other
		// process can use the LAN resolver for arbitrary names.
		var d4, d6 []string
		for _, a := range ln.DNS {
			if a.Is4() {
				d4 = append(d4, a.String())
			} else {
				d6 = append(d6, a.String())
			}
		}
		if ln.ResolverUID != 0 {
			if len(d4) > 0 {
				fmt.Fprintf(&b, "\t\tmeta skuid %d ip daddr { %s } meta l4proto { tcp, udp } th dport 53 accept\n", ln.ResolverUID, strings.Join(d4, ", "))
			}
			if len(d6) > 0 {
				fmt.Fprintf(&b, "\t\tmeta skuid %d ip6 daddr { %s } meta l4proto { tcp, udp } th dport 53 accept\n", ln.ResolverUID, strings.Join(d6, ", "))
			}
		}
		b.WriteString("\t\tmeta l4proto { tcp, udp } th dport 53 reject\n")
		if ln.MDNS {
			fmt.Fprintf(&b, "\t\tip daddr %s udp dport 5353 accept\n", mdnsGroup4)
			fmt.Fprintf(&b, "\t\tip6 daddr %s udp dport 5353 accept\n", mdnsGroup6)
		}
	}
	if len(n4) > 0 {
		fmt.Fprintf(&b, "\t\tip daddr { %s } accept\n", strings.Join(n4, ", "))
	}
	if len(n6) > 0 {
		fmt.Fprintf(&b, "\t\tip6 daddr { %s } accept\n", strings.Join(n6, ", "))
	}
	b.WriteString("\t\tudp sport 68 udp dport 67 accept\n")
	b.WriteString("\t\tudp sport 546 udp dport 547 accept\n")
	b.WriteString("\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	b.WriteString("\t\treject\n\t}\n")
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n")
	b.WriteString(expired)
	fmt.Fprintf(&b, "\t\toifname %q accept\n", tunDev)
	fmt.Fprintf(&b, "\t\tiifname %q accept\n", tunDev)
	b.WriteString("\t}\n}\n")
	return b.String()
}

// resolveAllow resolves the bypass hosts to the addresses the kill switch lets through.
func resolveAllow(ctx context.Context, hosts []string) []netip.Addr {
	var out []netip.Addr
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			out = append(out, a.Unmap())
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if err != nil {
			continue
		}
		for _, a := range ips {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// lookNft checks that nft is installed; a variable so tests can skip the check.
var lookNft = func() error { _, err := exec.LookPath("nft"); return err }

// nft runs nft with a script on stdin; a variable so tests can record it.
var nft = func(ctx context.Context, script string, args ...string) error {
	cmd := exec.CommandContext(ctx, "nft", args...) //nolint:gosec // G204: fixed binary and arguments
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// enableKillSwitch installs the kill switch and returns the function that removes it.
func enableKillSwitch(ctx context.Context, tunDev string, allow []netip.Addr, localNets []netip.Prefix, meshMark uint32, ln localNameRules, log *slog.Logger) (func(), error) {
	if lookNft() != nil {
		return nil, errors.New("nft not found: install nftables, or turn the kill switch off with the tenant policy's disableKillSwitch")
	}
	if err := nft(ctx, killSwitchScript(tunDev, allow, localNets, meshMark, ln), "-f", "-"); err != nil {
		return nil, err
	}
	log.Info("kill switch on: traffic outside the tunnel is blocked", "allowed", len(allow), "localNetworks", len(localNets), "localResolvers", len(ln.DNS), "mdns", ln.MDNS)
	return func() { //nolint:contextcheck // runs at teardown, after the connect request's context is gone
		if err := nft(context.Background(), dropTableScript(ksTable), "-f", "-"); err != nil {
			log.Error("kill switch not removed; run: nft delete table inet "+ksTable, "err", err)
			return
		}
		log.Info("kill switch off")
	}, nil
}

// holdKillSwitchPlatform installs the second copy. A packet must pass both tables, so the
// first can be removed and installed again behind it.
func holdKillSwitchPlatform(ctx context.Context, c Config, log *slog.Logger) (func(), error) {
	script := killSwitchTable(ksHoldTable, c.Dev, resolveAllow(ctx, c.Bypass), c.LocalNetworks, c.MeshMark, localNameRules{MDNS: c.LocalMDNS}, 0)
	if err := nft(ctx, script, "-f", "-"); err != nil {
		return nil, err
	}
	return func() { //nolint:contextcheck // may run at teardown
		if err := nft(context.Background(), dropTableScript(ksHoldTable), "-f", "-"); err != nil {
			log.Error("kill switch not removed; run: nft delete table inet "+ksHoldTable, "err", err)
		}
	}, nil
}

func holdForUpdatePlatform(ctx context.Context, _ string, c Config, limit time.Duration, log *slog.Logger) error {
	script := killSwitchTable(ksUpdateTable, c.Dev, resolveAllow(ctx, c.Bypass), c.LocalNetworks, c.MeshMark,
		localNameRules{MDNS: c.LocalMDNS, ResolverUID: resolverUID()}, limit)
	if err := nft(ctx, script, "-f", "-"); err != nil {
		return err
	}
	log.Info("kill switch stays on during the update", "limit", limit)
	return nil
}

func releaseUpdateHoldPlatform(ctx context.Context, _ string) error {
	if lookNft() != nil {
		return nil
	}
	return nft(ctx, dropTableScript(ksUpdateTable), "-f", "-")
}

func dropTableScript(table string) string {
	return fmt.Sprintf("table inet %s {}\ndelete table inet %s\n", table, table)
}

func cleanupKillSwitchPlatform(ctx context.Context) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return nil
	}
	return nft(ctx, dropTableScript(ksTable)+dropTableScript(ksHoldTable), "-f", "-")
}
