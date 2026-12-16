package controlplane

import (
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// defaultTenantPolicy is the policy a new tenant starts with (design 2026-12-15): the
// firewall blocks by default and opens DNS, web, email, calls and time; plain DNS is answered
// to the Edge resolver; newly registered and unknown domains are blocked. The admin edits
// it like any other policy. Existing tenants are never changed.
func defaultTenantPolicy() api.TenantPolicy {
	rule := func(i int, id string, protos []string, desc string, ports ...policy.PortRange) policy.Rule {
		return policy.Rule{
			ID: id, Priority: 90 + 10*i, Action: policy.ActionAllow, Source: policy.SourceTenant,
			Description: desc, Match: policy.Match{Protocols: protos, Ports: ports},
		}
	}
	tcp, udp := []string{"tcp"}, []string{"udp"}
	return api.TenantPolicy{
		DefaultAction: policy.ActionBlock,
		Rules: []policy.Rule{
			// DNS to any resolver: the Edge answers it with its own resolver (redirectQueries).
			rule(0, "default-dns", []string{"udp", "tcp"}, "DNS (answered by the Edge resolver)", policy.PortRange{From: 53}),
			rule(1, "default-web-tcp", tcp, "Web (HTTP and HTTPS)", policy.PortRange{From: 80}, policy.PortRange{From: 443}),
			rule(2, "default-web-quic", udp, "Web over QUIC (HTTP/3)", policy.PortRange{From: 443}),
			rule(3, "default-email", tcp, "Email (SMTPS, submission, IMAPS)", policy.PortRange{From: 465}, policy.PortRange{From: 587}, policy.PortRange{From: 993}),
			rule(4, "default-calls", udp, "Calls and meetings (STUN/TURN)", policy.PortRange{From: 3478, To: 3481}, policy.PortRange{From: 19302}),
			rule(5, "default-ntp", udp, "Time (NTP)", policy.PortRange{From: 123}),
		},
		DNS:        policy.DNSPolicy{BlockResponse: "nxdomain", RedirectQueries: true},
		Web:        policy.WebPolicy{BlockECH: true},
		Categories: []string{catNewlyRegistd, catUnknown},
	}
}
