# DNS management

This page is for tenant admins and policy editors configuring DNS resolution, internal zones, and
domain blocklists. The **DNS** screen (`/dns`) configures the tenant's DNS security settings and
the Edge internal resolver. Every enrolled device resolves domain names through its Edge resolver
(`100.64.0.1`), which enforces these policies.

<figure markdown="span">
  ![DNS: resolver, internal zone and blocklists](../assets/screenshots/admin/dns.png#only-dark){ loading=lazy }![DNS: resolver, internal zone and blocklists](../assets/screenshots/admin/dns_dark.png#only-light){ loading=lazy }
  <figcaption>DNS: resolver, internal zone and blocklists</figcaption>
</figure>

For technical details on how the Edge resolver implements DNS protection and internal resolution,
see [DNS security](../operations/dns-security.md).

```mermaid
flowchart TD
    Client[Client Device] -->|DNS Query| Edge[Edge Resolver 100.64.0.1]
    Edge -->|1. Internal zone & records| Internal[Answer internal IP]
    Edge -->|2. Conditional forwarders| Conn[Connector] --> CorpDNS[Company DNS server]
    Edge -->|3. Allow domains override| Upstream[Resolve upstream]
    Edge -->|4. Blocklists & Categories| Block[Block: NXDOMAIN / Zero IP]
    Edge -->|5. Permitted queries| Upstream
```

## Resolver configuration

The **Resolver** section configures how the Edge resolver handles and logs queries:

| Setting | Field | Description |
|---|---|---|
| **Block response** | `dns.blockResponse` | DNS response for blocked queries: `nxdomain` (default, returns `RCODE 3`) or `zero` (returns `0.0.0.0` for `A` queries and `::` for `AAAA` queries). |
| **Redirect DNS queries to the Edge resolver** | `dns.redirectQueries` | When enabled, plain UDP/TCP port 53 DNS queries addressed by client applications to external resolvers are redirected to the Edge resolver and evaluated against the tenant policy. |
| **Log allowed queries** | `dns.logQueries` | When enabled, allowed DNS queries are recorded as flow records (layer `dns`) and visible in flow logs. Blocked DNS queries are always recorded regardless of this setting. |

!!! note
    DNS over TLS (port 853), known DNS-over-HTTPS endpoints, and external IPv6 DNS queries remain
    blocked regardless of `dns.redirectQueries`.

## Internal DNS zone

The **Internal zone** section configures tenant-local name resolution answered directly by the Edge
without consulting upstream resolvers:

| Setting | Field | Description |
|---|---|---|
| **Internal zone name** | `dns.zone` | Tenant internal domain suffix (for example `corp.internal`). Every enrolled device automatically gets `<device>.<user>.<zone>` (for example `laptop.alice.corp.internal`) pointing to its tunnel IP addresses, which are static across all Edges. |
| **Records** | `dns.records` | Static DNS records served by the Edge resolver: **Name** (FQDN, for example `nas.corp.internal`), **Type** (`A`, `AAAA`, `CNAME`, or `TXT`), **Value** (IP address, target hostname, or text string), and **TTL** (seconds; default `300`, maximum `86400`). |
| **Forwarders** | `dns.forwarders` | Delegates specific zones to upstream internal nameservers: **Zone** (domain prefix, for example `ad.example.com`), **Servers** (comma-separated nameserver IP addresses, for example `10.0.0.53, 10.0.0.54`) and **Through** (`connectorGroup`), the Connector group that asks them from the company network. Without a group the Edge asks them, and they must be public addresses ([ADR-0063](../adr/0063-dns-zones-through-a-connector.md)). When no Connector of the group is connected, names in the zone do not resolve. The most specific matching zone forwarder wins. |

Internal zone names, static records, and forwarders are evaluated before blocklists and are never sent
to public upstream resolvers.

## Blocklists

The **Blocklists** section manages built-in and external domain blocklists:

### Built-in blocklists (`builtinLists`)

Lists maintained and distributed by OpenSASE (`GET /v1/admin/blocklists`):

| ID | Title | Source / Licence |
|---|---|---|
| `malware` | Malware distribution sites | URLhaus / abuse.ch (CC0) |

Toggle the checkbox in the portal to enable or disable the list.

### Custom blocklists (`customLists`)

Custom blocklists configured by URL. The Control Plane downloads and refreshes these lists every 6 hours:

- **ID:** Unique slug identifier containing lowercase alphanumeric characters and hyphens (e.g. `adblock-main`).
- **Title:** Display name in the portal.
- **URL:** HTTPS URL on a public IP address (up to 64 MiB per list; maximum 32 lists per tenant).

Supported list formats:
1. Standard hosts files (e.g. `0.0.0.0 bad.example` or `127.0.0.1 bad.example`).
2. Plain text files with one domain per line (`bad.example`).
3. Domain-only adblock syntax (`||bad.example^`).

Lines beginning with `#` or `!` are treated as comments and ignored. Blocked entries apply to the
specified domain and all subdomains across both DNS queries and Edge web traffic. If a background
refresh fails, the last successfully downloaded copy remains in effect.

## Domain overrides

The **Domain overrides** section allows explicit exclusions or manual blocks:

- **Allowed domains** (`dns.allowDomains`): Domains that are always permitted, bypassing built-in
  blocklists, custom blocklists, and SaaS blocks. Supports exact names (`service.example.com`) and
  wildcards (`*.example.com`).
- **Blocked domains** (`dns.blockDomains`): Explicit domains blocked by the Edge resolver.

Click **Save** in the top action bar to write changes to `PUT /v1/admin/tenants/{t}/policy`.

**See also:** [Policy editor](policy.md), [Web and SaaS security](web-security.md), and [DNS security operations](../operations/dns-security.md).
