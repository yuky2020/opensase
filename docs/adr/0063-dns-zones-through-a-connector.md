# ADR-0063: Forwarded DNS zones through a Connector

Status: Accepted (2026-12-22) by the lead, with the contract changes in `pkg/policy/types.go` and
`pkg/api/types.go`. Changes the conditional forwarders of issue #62. Builds on ADR-0013
(Connector).

## Context

Clients, servers and sites always resolve names at the Edge. A tenant can forward zones, for
example `ad.example.com`, to its own DNS servers (`dns.forwarders`). The Edge asked those servers
itself, at any address the tenant wrote. That had two problems:

- It assumed that the Edge is in the company network. It is not: the Edge is a separate role, often
  run by someone else, and the part of OpenSASE that lives in the company network is the Connector.
- On a shared Edge, the admin of one tenant could name an address of the operator's network
  (`127.0.0.11`, the operator's own DNS server) and read the answers. The Edge's deny list covered
  device traffic, but not these queries.

## Decision

```text
client -> Edge resolver -> Connector (outbound link) -> company DNS server
```

- `DNSForwarder.ConnectorGroup` names the Connector group that asks the servers. Clients still talk
  only to the Edge, and the Connector still opens only outbound connections.
- **Without a group the Edge asks the servers itself, and they must be public addresses.** The
  Control Plane refuses a policy with another address when it is saved. The Edge checks again, also
  against its own addresses and `-deny-cidrs`. `-allow-private` does not change this.
- **The Connector is the second enforcement point.** `ConnectorConfig.DNS` lists the zones and
  servers of its group. `POST /v1/dns` on the broker link carries one DNS query, and the Connector
  parses it, checks that the name is in a zone that lists that server, and sends its own packet
  (UDP, then TCP when the answer is truncated). Zone transfers and updates are refused, and so are
  loopback and link-local servers. A compromised Edge cannot use it to reach anything else.
- **No fallback.** When no Connector of the group is live, or no server answers, the query fails
  with `SERVFAIL`. The names of the zone are never sent to the Edge's upstream resolver.
- Everything the Edge does with an answer stays the same: CNAME checks against blocklists and
  categories, ECH removal, query log.

Resolving a name does not give access to it. A host with a private address is reachable only as a
private app (ADR-0013) or through a mesh rule to a site (ADR-0053).

## Approaches considered

1. **Through a Connector (chosen).** Keeps the roles separate and reuses the link, identity and
   allowlist of private apps.
2. **The Edge asks, but follows its deny list.** Closes the hole on shared Edges, but still needs
   the Edge in the company network.
3. **Through a Branch Connector as well.** Its exit accepts only public addresses, on purpose, and
   its role is to connect the networks of a site. A company that needs internal DNS runs a Connector.
4. **A generic TCP and UDP stream to the server.** Less code in the Connector, but a compromised Edge
   could send anything to port 53 of the server.

## Consequences

- Existing policies that forward to a private server without a group keep loading, but the Edge no
  longer asks those servers: the zone fails until the admin chooses a group. The policy cannot be
  saved again without one.
- A Connector older than this change answers 404 and the zone fails. Update Connectors before
  setting the group.
- A lookup costs one more round trip, Edge to Connector.
