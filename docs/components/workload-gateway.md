# Workload Gateway

A Workload Gateway sends the traffic of a whole server subnet through the Edge, so the servers need
no client. It is `opensase-client` in gateway mode, on a Linux host that the servers use as their
default route. Step by step: [Connect a workload subnet](../kb/connect-a-workload-subnet.md). For an
office, use the [Branch Connector](branch-connector.md), which is the same program as a ready-made
image.

## How to run it

```
opensase-client -gateway 10.30.0.0/24 -enroll -control https://cp:9443 -key-file /run/secrets/pk -state /var/lib/opensase-gw
```

- The gateway enrolls as a device of a service user. The workloads get that user's policy, enforced
  on the gateway and at the Edge.
- Subnet traffic is NATed into the PQ WireGuard tunnel, with TCP MSS clamped.
- Workload DNS (port 53) is diverted to the Edge resolver, so DNS policy and private app names
  (ZTNA) work for workloads.
- Fail closed: forwarded traffic can only leave through the tunnel, and after shutdown a kill
  switch keeps blocking the subnets.
- Needs `iptables` and the `net.ipv4.ip_forward` sysctl for IPv4 subnets.

### IPv6 subnets (issue #92)

`-gateway`, `-geneve-cidrs`, and GENEVE ingress (EtherType `0x86DD`) also accept IPv6 subnets alongside IPv4 subnets (excluding `::/0`, link-local `fe80::/10`, IPv4-mapped prefixes, and `fd7a:5a5e::/32`):

```
opensase-client -gateway 10.30.0.0/24,fd00:1::/64 -gateway-routed -enroll -control https://cp:9443 -key-file /run/secrets/pk -state /var/lib/opensase-gw
```

- **Routed IPv6 prefix rules:** Authorized device routes in the Control Plane accept IPv6 Unique Local Addresses (ULA) inside `fc00::/7` with prefix length 48 to 128, never overlapping `fd7a:5a5e::/32` (reserved for the Edge tunnel pool and dev network).
- **Gateway host:** IPv6 forwarding (`net.ipv6.conf.all.forwarding`) and `ip6tables` rules (`OSASE_GW_FWD`, `OSASE_GW_NAT`, `OSASE_GW_DNS`, `OSASE_GW_MSS`) are enabled only when at least one IPv6 subnet is configured. Return traffic, unsolicited-tunnel drops, TCP MSS clamping, and the shutdown kill switch mirror IPv4. Workload IPv6 port-53 DNS is redirected to the Edge's IPv6 resolver when the session provides one, and dropped otherwise.
- **Edge requirements:** Routed IPv6 subnets require IPv6 enabled on the Edge (IPv6 forwarding active and `ip6tables` NAT66 available). The Edge installs `ip -6 route` entries into the tunnel, restricts each peer to its authorized prefixes via WireGuard allowed IPs, and applies egress NAT66 (`MASQUERADE`) for `fc00::/7` leaving the WAN interface.

### Internet exit of the site

When internet exit (`egress`) is turned on for a site, its active Branch Connector (`opensase-client` in gateway mode on Linux, version 1.1.0 or later) carries forwarded TCP and UDP traffic out through the site's internet line ([ADR-0060](../adr/0060-forwarding-control.md)). The connector checks the signed policy itself and connects only to public addresses, never to the site's subnets, private ranges, or its own addresses; turning the setting off also stops running traffic. It needs no inbound firewall rule, only outbound internet access, and packets between the Edge and the connector are 36 bytes larger (keep the Edge `-mtu` at 1380 or less; the default 1280 needs no change). See [How to send traffic out through a site](../kb/send-traffic-out-through-a-site.md).

### Per-host rules

By default the servers share the identity and the address of the gateway. In routed mode
(`-gateway-routed`) the Edge sees the address of each server, so rules can use it
(`match.srcCidrs`, [ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)).

### Cloud load balancers

The gateway accepts GENEVE (`-geneve-listen`), the format that cloud gateway load balancers use, and
answers health checks (`-health-listen`). It has not been tested behind a real cloud load balancer,
and cloud metadata, autoscaling and Terraform modules are not included.

## When something fails

- **The tunnel is down:** traffic of the subnet is blocked, also after the gateway stops.
- **The Edge does not answer:** the gateway moves to the next Edge, like any client.
- **The gateway itself fails:** the subnet has no route. Use a
  [standby pair](../kb/run-a-branch-ha-pair.md) if that matters.
