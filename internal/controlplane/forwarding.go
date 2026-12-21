package controlplane

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

// Forwarding control (ADR-0060): the Control Plane validates the tenant's forwarding rules,
// scopes them to each device and compiles the allowlist of the connectors they target.

// validateForwardingRules checks what the policy compiler does not know: the posture
// condition, which snapshots never carry.
func validateForwardingRules(rules []policy.ForwardingRule) error {
	for i, r := range rules {
		switch r.Posture {
		case "", policy.PostureCompliant, policy.PostureNoncompliant:
		default:
			return &policy.ValidationError{Field: fmt.Sprintf("forwarding[%d].posture", i), Msg: fmt.Sprintf("invalid posture condition %q", r.Posture)}
		}
	}
	return nil
}

// validateForwardingTargets checks that every target exists in tenantID: a connector group
// needs a connector that is not revoked, a site must allow egress.
func (s *Server) validateForwardingTargets(ctx context.Context, tenantID string, rules []policy.ForwardingRule) error {
	groups, exits := map[string]bool{}, map[string]bool{}
	if slices.ContainsFunc(rules, func(r policy.ForwardingRule) bool { return r.Via.Kind == policy.ForwardingSite }) {
		sites, err := s.cfg.Store.ListSites(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("list sites: %w", err)
		}
		for _, st := range sites {
			exits[st.ID] = st.Egress
		}
	}
	if slices.ContainsFunc(rules, func(r policy.ForwardingRule) bool { return r.Via.Kind == policy.ForwardingConnector }) {
		cs, err := s.cfg.Store.ListConnectors(ctx, store.ConnectorFilter{TenantID: tenantID})
		if err != nil {
			return fmt.Errorf("list connectors: %w", err)
		}
		for _, c := range cs {
			groups[c.Group] = true
		}
	}
	for i, r := range rules {
		field := fmt.Sprintf("forwarding[%d].via", i)
		switch r.Via.Kind {
		case policy.ForwardingConnector:
			if !groups[r.Via.ConnectorGroup] {
				return &policy.ValidationError{Field: field + ".connectorGroup", Msg: fmt.Sprintf("no connector in group %q", r.Via.ConnectorGroup)}
			}
		case policy.ForwardingSite:
			egress, found := exits[r.Via.Site]
			switch {
			case !found:
				return &policy.ValidationError{Field: field + ".site", Msg: fmt.Sprintf("no site with ID %q", r.Via.Site)}
			case !egress:
				return &policy.ValidationError{Field: field + ".site", Msg: fmt.Sprintf("site %q does not allow egress", r.Via.Site)}
			}
		}
	}
	return nil
}

// inScope reports whether a rule limited to users and groups applies to user u, a member of
// member. Both lists empty: every user.
func inScope(users, groups []string, u store.User, member []string) bool {
	if len(users) == 0 && len(groups) == 0 {
		return true
	}
	return slices.Contains(users, u.ID) ||
		slices.ContainsFunc(users, func(x string) bool { return strings.EqualFold(x, u.Email) }) ||
		slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(member, g) })
}

// scopeForwarding returns the rules for a device of user u with the given compliance, without
// the conditions that only the Control Plane evaluates.
func scopeForwarding(rules []policy.ForwardingRule, u store.User, groups []string, compliant bool) []policy.ForwardingRule {
	var out []policy.ForwardingRule
	for _, r := range rules {
		if (r.Posture == policy.PostureCompliant && !compliant) || (r.Posture == policy.PostureNoncompliant && compliant) ||
			!inScope(r.Users, r.Groups, u, groups) {
			continue
		}
		r.Users, r.Groups, r.Posture = nil, nil, policy.PostureAny
		out = append(out, r)
	}
	return out
}

// connectorForward compiles the public names that connectors of group may dial.
func connectorForward(tp api.TenantPolicy, group string) []api.ConnectorForward {
	var out []api.ConnectorForward
	for _, r := range tp.Forwarding {
		if r.Via.Kind != policy.ForwardingConnector || r.Via.ConnectorGroup != group {
			continue
		}
		ports := r.Match.Ports
		if len(ports) == 0 {
			ports = []policy.PortRange{{From: 1, To: 65535}}
		}
		f := api.ConnectorForward{Domains: r.Match.Domains}
		has := func(proto string) bool {
			return len(r.Match.Protocols) == 0 || slices.ContainsFunc(r.Match.Protocols, func(p string) bool { return strings.EqualFold(p, proto) })
		}
		if has("tcp") {
			f.Ports = ports
		}
		if has("udp") {
			f.UDPPorts = ports
		}
		out = append(out, f)
	}
	return out
}

// siteEgressMinClientVersion is the first connector that can let forwarded traffic out of its
// site. The forwarding rules of older ones apply their fallback. handlePutPosture recompiles
// the snapshot when a client crosses isolateMinClientVersion, the same version.
const siteEgressMinClientVersion = isolateMinClientVersion

// siteEgress returns the ID of the site that device d, running clientVersion, lets forwarded
// traffic out of: a site with Egress whose active connector is d, "" if none. The only
// connector of a site that nobody has claimed counts as the active one.
func siteEgress(sites []store.Site, d store.Device, clientVersion string) string {
	if !semverAtLeast(clientVersion, siteEgressMinClientVersion) {
		return ""
	}
	for _, st := range sites {
		active := st.Active
		if active == "" && len(st.Connectors) == 1 {
			active = st.Connectors[0]
		}
		if st.Egress && active == d.ID {
			return st.ID
		}
	}
	return ""
}

// recompileEgress rebuilds the snapshots of the connectors of sites when one of them lets
// forwarded traffic out: the versions of one site before and after a change.
func (s *Server) recompileEgress(ctx context.Context, tenantID string, sites ...store.Site) error {
	if !slices.ContainsFunc(sites, func(st store.Site) bool { return st.Egress }) {
		return nil
	}
	seen := map[string]bool{}
	var devs []store.Device
	for _, st := range sites {
		for _, id := range st.Connectors {
			if seen[id] {
				continue
			}
			seen[id] = true
			d, err := s.cfg.Store.GetDevice(ctx, id)
			if errors.Is(err, store.ErrNotFound) || (err == nil && d.Revoked) {
				continue
			}
			if err != nil {
				return err
			}
			devs = append(devs, d)
		}
	}
	if len(devs) == 0 {
		return nil
	}
	_, err := s.compileDevices(ctx, tenantID, devs)
	return err
}
