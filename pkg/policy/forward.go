package policy

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// ForwardDecision is the exit of a flow that a forwarding rule matched (ADR-0060).
type ForwardDecision struct {
	RuleID   string
	Via      ForwardingTarget
	Fallback string // ForwardingFallbackBlock or ForwardingFallbackEdge, never empty
}

type compiledForward struct {
	rule compiledRule // only its match conditions are used
	dec  ForwardDecision
}

// compileForwarding validates and compiles the forwarding rules, ordered by priority; equal
// priorities keep the snapshot order. It must run before any flow is evaluated because it
// adds patterns to the shared domain index.
func (c *Compiled) compileForwarding(rules []ForwardingRule) error {
	seen := make(map[string]struct{}, len(rules))
	order := make([]int, len(rules))
	compiled := make([]compiledForward, len(rules))
	for i := range rules {
		r := &rules[i]
		field := fmt.Sprintf("forwarding[%d]", i)
		if _, dup := seen[r.ID]; dup {
			return verr(field+".id", "duplicate id %q", r.ID)
		}
		seen[r.ID] = struct{}{}
		if err := validateForwarding(r, field); err != nil {
			return err
		}
		cr, err := c.compileRule(&Rule{ID: r.ID, Action: ActionAllow, Match: r.Match}, field)
		if err != nil {
			return err
		}
		c.hasSrcRules = c.hasSrcRules || cr.edgeOnly
		order[i] = i
		compiled[i] = compiledForward{rule: cr, dec: ForwardDecision{
			RuleID: r.ID, Via: r.Via, Fallback: cmp.Or(r.Fallback, ForwardingFallbackBlock),
		}}
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(rules[a].Priority, rules[b].Priority) })
	for _, i := range order {
		c.forwarding = append(c.forwarding, compiled[i])
	}
	return nil
}

// validateForwarding checks the target, the fallback and that the target can honour every
// condition; compileRule checks the conditions themselves.
func validateForwarding(r *ForwardingRule, field string) error {
	switch r.Fallback {
	case "", ForwardingFallbackBlock, ForwardingFallbackEdge:
	default:
		return verr(field+".fallback", "invalid fallback %q (block, edge)", r.Fallback)
	}
	m := &r.Match
	switch {
	case len(m.Apps) > 0:
		return verr(field+".match.apps", "not supported in forwarding rules")
	case len(m.Networks) > 0:
		return verr(field+".match.networks", "not supported in forwarding rules")
	case m.AuthMaxAge != 0:
		return verr(field+".match.authMaxAge", "not supported in forwarding rules")
	}
	v := &r.Via
	switch v.Kind {
	case ForwardingEdge, ForwardingConnector, ForwardingSite:
	default:
		return verr(field+".via.kind", "invalid target %q (edge, connector, site)", v.Kind)
	}
	if v.Kind != ForwardingConnector && v.ConnectorGroup != "" {
		return verr(field+".via.connectorGroup", "only allowed with a connector target")
	}
	if v.Kind != ForwardingSite && v.Site != "" {
		return verr(field+".via.site", "only allowed with a site target")
	}
	if v.Kind == ForwardingSite {
		if v.Site == "" {
			return verr(field+".via.site", "empty")
		}
		return nil // every condition works: the Edge decides per packet
	}
	if v.Kind != ForwardingConnector {
		return nil
	}
	if v.ConnectorGroup == "" {
		return verr(field+".via.connectorGroup", "empty")
	}
	// A Connector receives a name, not a packet, and dials only the names of its allowlist.
	const byName = "not supported with a connector target, which receives a name and not an address"
	switch {
	case len(m.CIDRs) > 0:
		return verr(field+".match.cidrs", byName)
	case len(m.Countries) > 0:
		return verr(field+".match.countries", byName)
	case len(m.ASNs) > 0:
		return verr(field+".match.asns", byName)
	case len(m.SrcCIDRs) > 0:
		return verr(field+".match.srcCidrs", byName)
	case len(m.Domains) == 0:
		return verr(field+".match.domains", "at least one domain is required with a connector target")
	}
	for _, p := range m.Protocols {
		if flowProto(p)&(protoICMP|protoICMPv6) != 0 {
			return verr(field+".match.protocols", "a connector carries only tcp and udp")
		}
	}
	return nil
}

// Forward returns the exit of f chosen by the first matching forwarding rule (ADR-0060). ok is
// false when no rule matches: the flow leaves from the Edge. Only the Edge calls it, for
// flows that Evaluate allowed; it never changes that verdict. A country or ASN condition does
// not match while the destination's data is unknown.
func (c *Compiled) Forward(f Flow) (dec ForwardDecision, ok bool) {
	if len(c.forwarding) == 0 {
		return ForwardDecision{}, false
	}
	fc := flowCtx{f: &f, proto: flowProto(f.Protocol)}
	if ip, err := netip.ParseAddr(f.DstIP); err == nil {
		fc.ip = ip.Unmap()
	}
	if ip, err := netip.ParseAddr(f.SrcIP); err == nil {
		fc.src = ip.Unmap()
	}
	if f.Domain != "" {
		c.matchDomains(&fc)
	}
	for i := range c.forwarding {
		r := &c.forwarding[i].rule
		if r.matches(&fc) && (!r.geo() || f.GeoKnown) {
			return c.forwarding[i].dec, true
		}
	}
	return ForwardDecision{}, false
}

// ForwardsName reports whether some flow to name may leave through a Connector, so the Edge
// resolver must steer it. An earlier edge or site rule that covers the whole name excludes it.
func (c *Compiled) ForwardsName(name string) bool {
	if len(c.forwarding) == 0 || name == "" {
		return false
	}
	f := Flow{Domain: name}
	fc := flowCtx{f: &f}
	c.matchDomains(&fc)
	for i := range c.forwarding {
		r := &c.forwarding[i].rule
		if len(r.domainIDs) > 0 && !slices.ContainsFunc(fc.domains[:fc.nDomains], func(id int32) bool {
			_, found := slices.BinarySearch(r.domainIDs, id)
			return found
		}) {
			continue
		}
		if c.forwarding[i].dec.Via.Kind == ForwardingConnector {
			return true
		}
		if r.protos == 0 && len(r.ports) == 0 && len(r.prefixes) == 0 && len(r.srcPrefixes) == 0 && !r.geo() {
			return false
		}
	}
	return false
}

// SiteEgress returns the ID of the site whose internet line this device, the site's active
// connector, opens to forwarding rules (ADR-0060), "" for every other device.
func (c *Compiled) SiteEgress() string { return c.siteEgress }
