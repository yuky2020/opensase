package controlplane

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
	"github.com/yuky2020/opensase/pkg/tunneladdr"
)

// policyTestExit returns where flow f of dev, decided as d, would leave the network (ADR-0060),
// or nil when it is blocked or goes to a private app. It applies the rules as the Edge does
// (internal/edge/forwarding.go); whether a target is up is what the Edges last reported.
func (s *Server) policyTestExit(ctx context.Context, c *policy.Compiled, dev store.Device, f policy.Flow, d policy.Decision) (*api.PolicyTestExit, error) {
	if d.Action != policy.ActionAllow || d.Layer == policy.LayerZTNA {
		return nil, nil
	}
	edge := &api.PolicyTestExit{Via: policy.ForwardingTarget{Kind: policy.ForwardingEdge}, Available: true}
	dst, err := netip.ParseAddr(f.DstIP)
	if f.SrcIP == "" && tunneladdr.Usable(dev.TunnelOffset) {
		v4, v6 := tunneladdr.AddrAt(dev.TunnelOffset)
		f.SrcIP = v4.String()
		if err == nil && dst.Unmap().Is6() {
			f.SrcIP = v6.String()
		}
	}
	fw, ok := c.Forward(f)
	if !ok {
		return edge, nil
	}
	x := &api.PolicyTestExit{RuleID: fw.RuleID, Via: fw.Via, Fallback: fw.Fallback}
	carried := !strings.HasPrefix(f.Protocol, "icmp") // connectors carry only TCP and UDP
	switch fw.Via.Kind {
	case policy.ForwardingEdge:
		x.Available, x.Fallback = true, ""
	case policy.ForwardingConnector:
		up, err := s.connectorGroupUp(ctx, dev.TenantID, fw.Via.ConnectorGroup)
		if err != nil {
			return nil, err
		}
		x.Available = up && carried
	case policy.ForwardingSite:
		if err == nil && !netset.IsPublic(dst) {
			return edge, nil // forwarding through a site is only for public destinations
		}
		up, err := s.siteExitUp(ctx, dev.TenantID, fw.Via.Site)
		if err != nil {
			return nil, err
		}
		x.Available = up && carried
	}
	return x, nil
}

// connectorGroupUp reports whether an Edge recently saw a connector of the group connected.
func (s *Server) connectorGroupUp(ctx context.Context, tenant, group string) (bool, error) {
	conns, err := s.cfg.Store.ListConnectors(ctx, store.ConnectorFilter{TenantID: tenant, EnrolledOnly: true})
	if err != nil {
		return false, err
	}
	now := s.now()
	for _, c := range conns {
		if c.Group == group && !c.LastSeen.IsZero() && now.Sub(c.LastSeen) <= edgeSessionTTL {
			return true, nil
		}
	}
	return false, nil
}

// siteExitUp reports whether the site allows egress and its active connector is online with a
// version that supports it.
func (s *Server) siteExitUp(ctx context.Context, tenant, id string) (bool, error) {
	st, err := s.cfg.Store.GetSite(ctx, tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	v, err := s.siteView(ctx, st)
	if err != nil {
		return false, err
	}
	for _, cs := range v.Status {
		if cs.Online && siteEgress([]store.Site{st}, store.Device{ID: cs.DeviceID}, cs.Version) != "" {
			return true, nil
		}
	}
	return false, nil
}
