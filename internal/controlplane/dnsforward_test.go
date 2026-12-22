package controlplane

import (
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/policy"
)

// TestDNSForwarderPolicy: a private DNS server needs a live connector group, and only that
// group's connectors learn the zone (ADR-0063).
func TestDNSForwarderPolicy(t *testing.T) {
	e := newEnvCfg(t, brokerEdgesCfg)
	e.setupTenant(1)
	dc := e.createConnector("acme", "dc", "dc")
	other := e.createConnector("acme", "other", "other")
	gone := e.createConnector("acme", "gone", "gone")
	e.adminDo("POST", "/v1/admin/tenants/acme/connectors/"+gone.Connector.ID+"/revoke", nil, 204)

	put := func(want int, fs ...policy.DNSForwarder) string {
		t.Helper()
		p := examplePolicy()
		p.DNS.Forwarders = fs
		return string(e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, want))
	}
	private := []string{"10.0.0.53"}
	for name, f := range map[string]policy.DNSForwarder{
		"private from the Edge": {Zone: "corp.test", Servers: private},
		"one private server":    {Zone: "corp.test", Servers: []string{"1.1.1.1", "[fd00::53]:53"}},
		"unknown group":         {Zone: "corp.test", Servers: private, ConnectorGroup: "nope"},
		"revoked group":         {Zone: "corp.test", Servers: private, ConnectorGroup: "gone"},
	} {
		if body := put(400, f); !strings.Contains(body, "dns.forwarders[0].connectorGroup") {
			t.Errorf("%s: %s", name, body)
		}
	}
	put(204, policy.DNSForwarder{Zone: "partner.test", Servers: []string{"1.1.1.1"}},
		policy.DNSForwarder{Zone: "corp.test", Servers: private, ConnectorGroup: "dc"})

	_, cert := e.enrollConnector(dc.ProvisioningKey)
	if code, _, cfg := e.connectorConfig(e.client(&cert), nil, ""); code != 200 || len(cfg.DNS) != 1 || cfg.DNS[0].Zone != "corp.test" {
		t.Errorf("connector config %d %+v, want only corp.test", code, cfg.DNS)
	}
	_, cert = e.enrollConnector(other.ProvisioningKey)
	if code, _, cfg := e.connectorConfig(e.client(&cert), nil, ""); code != 200 || len(cfg.DNS) != 0 {
		t.Errorf("connector of another group: %d %+v", code, cfg.DNS)
	}
}
