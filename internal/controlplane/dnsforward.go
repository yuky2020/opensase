package controlplane

import (
	"context"
	"fmt"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

// validateDNSForwarders checks who asks the servers of each forwarded zone (ADR-0063): a
// connector group that has a connector or, for public servers only, the Edge. It runs when an
// admin saves the policy, not when a snapshot is compiled, so a policy stored before this rule
// still compiles; the Edge refuses its private servers.
func (s *Server) validateDNSForwarders(ctx context.Context, tenantID string, fs []policy.DNSForwarder) error {
	var groups map[string]bool
	for i, f := range fs {
		field := fmt.Sprintf("dns.forwarders[%d]", i)
		if f.ConnectorGroup == "" {
			for _, sv := range f.Servers {
				if ap, err := policy.ParseDNSServer(sv); err != nil || !netset.IsPublic(ap.Addr()) {
					return &policy.ValidationError{Field: field + ".connectorGroup", Msg: fmt.Sprintf("server %s is not a public address: choose the connector group that reaches it", sv)}
				}
			}
			continue
		}
		if groups == nil {
			cs, err := s.cfg.Store.ListConnectors(ctx, store.ConnectorFilter{TenantID: tenantID})
			if err != nil {
				return fmt.Errorf("list connectors: %w", err)
			}
			groups = map[string]bool{}
			for _, c := range cs {
				groups[c.Group] = true
			}
		}
		if !groups[f.ConnectorGroup] {
			return &policy.ValidationError{Field: field + ".connectorGroup", Msg: fmt.Sprintf("no connector in group %q", f.ConnectorGroup)}
		}
	}
	return nil
}

// connectorDNS returns the forwarded zones that connectors of group may ask.
func connectorDNS(tp api.TenantPolicy, group string) []policy.DNSForwarder {
	var out []policy.DNSForwarder
	for _, f := range tp.DNS.Forwarders {
		if f.ConnectorGroup != "" && f.ConnectorGroup == group {
			out = append(out, policy.DNSForwarder{Zone: f.Zone, Servers: f.Servers})
		}
	}
	return out
}
