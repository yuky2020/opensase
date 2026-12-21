package clientnet

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
)

// resolvedUser is the account systemd-resolved runs as.
const resolvedUser = "systemd-resolve"

// resolvectlField returns the values `resolvectl dns|domain <link>` prints after "Link N (dev):".
func resolvectlField(out []byte) []string {
	var vals []string
	for line := range bytes.Lines(out) {
		_, rest, ok := bytes.Cut(line, []byte("):"))
		if !ok {
			continue
		}
		vals = append(vals, strings.Fields(string(rest))...)
	}
	return vals
}

// parseResolvers parses the addresses of `resolvectl dns <link>`; entries may carry a zone
// ("fe80::1%2") or a port and SNI ("192.0.2.1:853#dns.example"), which are dropped.
func parseResolvers(vals []string) []netip.Addr {
	var out []netip.Addr
	for _, v := range vals {
		v, _, _ = strings.Cut(v, "#")
		if ap, err := netip.ParseAddrPort(v); err == nil {
			out = append(out, ap.Addr())
			continue
		}
		if a, err := netip.ParseAddr(v); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// localDomainArgs returns the `resolvectl domain` arguments for the physical link while
// connected: only the admin's local suffixes, as routing domains. The link's own domains (a
// search domain set by the network's DHCP) are dropped until disconnect, because systemd-resolved
// would send them to the network's resolver, which the kill switch now lets it reach: the leak
// must stay limited to the suffixes the admin chose.
func localDomainArgs(dev string, suffixes []string) []string {
	args := []string{"domain", dev}
	for _, s := range suffixes {
		args = append(args, "~"+s)
	}
	return args
}

// resolverUID returns the uid of systemd-resolved, or 0 when the account does not exist.
func resolverUID() uint32 {
	u, err := user.Lookup(resolvedUser)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// localNamesPlan is what local names need on Linux: the physical link, its domains before the
// change and the resolvers the kill switch lets systemd-resolved reach.
type localNamesPlan struct {
	dev      string
	existing []string
	suffixes []string
	rules    localNameRules
}

// planLocalNames reads the physical link's resolvers and domains. It returns ok=false, after one
// log line, when local names cannot work here: no systemd-resolved, no default route or no
// resolver inside the local networks.
func planLocalNames(ctx context.Context, c Config, log *slog.Logger) (localNamesPlan, bool) {
	p := localNamesPlan{suffixes: localSuffixes(c.LocalDomains), rules: localNameRules{MDNS: c.LocalMDNS}}
	if len(c.LocalNetworks) == 0 || (len(p.suffixes) == 0 && !c.LocalMDNS) {
		return p, false
	}
	if len(p.suffixes) == 0 {
		return p, true // mDNS only
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		log.Warn("local names need systemd-resolved; they resolve through the tunnel", "suffixes", strings.Join(p.suffixes, ","))
		p.suffixes = nil
		return p, c.LocalMDNS
	}
	_, dev, err := defaultGateway(ctx)
	if err != nil {
		_, dev, err = defaultGateway6(ctx)
	}
	if err != nil {
		log.Warn("local names: no physical default route", "err", err)
		p.suffixes = nil
		return p, c.LocalMDNS
	}
	run := func(args ...string) []string {
		out, err := exec.CommandContext(ctx, "resolvectl", args...).Output() //nolint:gosec // G204: fixed binary; dev comes from the routing table
		if err != nil {
			return nil
		}
		return resolvectlField(out)
	}
	p.dev = dev
	p.existing = run("domain", dev)
	p.rules.DNS = localDNSServers(parseResolvers(run("dns", dev)), c.LocalNetworks)
	p.rules.ResolverUID = resolverUID()
	if len(p.rules.DNS) == 0 || p.rules.ResolverUID == 0 {
		log.Warn("local names: the network has no resolver inside the local networks; they resolve through the tunnel", "link", dev)
		p.suffixes = nil
		p.rules.DNS = nil
		return p, c.LocalMDNS
	}
	return p, true
}

// applyLocalDomains adds the routing domains to the physical link. The tunnel link keeps "~.",
// so every other name still goes to the tunnel: systemd-resolved picks the longest match.
func applyLocalDomains(ctx context.Context, p localNamesPlan, log *slog.Logger) func() {
	if p.dev == "" || len(p.suffixes) == 0 {
		return func() {}
	}
	args := localDomainArgs(p.dev, p.suffixes)
	if out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed binary; validated suffixes
		log.Warn("local names not set", "err", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out))))
		return func() {}
	}
	log.Info("local names resolve through the network's resolver", "link", p.dev, "suffixes", strings.Join(p.suffixes, ","))
	return func() {
		restore := append([]string{"domain", p.dev}, p.existing...)
		if len(p.existing) == 0 {
			restore = append(restore, "")
		}
		if err := exec.Command("resolvectl", restore...).Run(); err != nil { //nolint:gosec,noctx // G204: fixed binary; runs at teardown without a request context
			log.Warn("local names not removed from the network link", "link", p.dev, "err", err)
		}
	}
}
