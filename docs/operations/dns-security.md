# DNS security

This guide is for operators and tenant admins configuring Edge DNS filtering, forced DNS, and
internal name resolution. Every device resolves names through its Edge resolver (`100.64.0.1`),
which applies the tenant policy. Three tenant policy settings control how DNS is protected (issue #63).

## Blocklists from URLs

`customLists` names domain blocklists that the Control Plane downloads and refreshes every
6 hours:

```json
"customLists": [
  {"id": "corp-bad", "title": "Corporate blocklist", "url": "https://lists.example.com/hosts.txt"}
]
```

- Formats: a hosts file (`0.0.0.0 bad.example`), one domain per line, or domain-only adblock
  rules (`||bad.example^`). Comments with `#` or `!` are skipped.
- An entry blocks the domain and all its subdomains, on DNS and on Edge web traffic, as a web
  category does.
- Only `https://` URLs on public addresses are fetched, up to 64 MiB per list and 32 lists per
  tenant.
- If a download fails, the last good copy stays in force.

## Built-in lists

`builtinLists` enables lists from the built-in catalog by ID
(`GET /v1/admin/blocklists`):

| ID | List | Licence |
|---|---|---|
| `malware` | Malware distribution sites (URLhaus, abuse.ch) | CC0 |

```json
"builtinLists": ["malware"]
```

## Web categories

`categories` blocks categories of the web category list; see
[the categories ADR](../adr/0022-web-categories-ut1.md).

## Forced DNS

By default the Edge blocks DNS that a device sends to any other resolver:

- plain DNS on port 53;
- DNS over TLS on port 853;
- known DNS-over-HTTPS endpoints.

With `dns.redirectQueries`, plain IPv4 DNS to another resolver is answered by the Edge
resolver instead, so applications with a hard-coded resolver keep working under the
policy:

```json
"dns": {"blockResponse": "nxdomain", "redirectQueries": true}
```

DNS over TLS, DNS over HTTPS and IPv6 DNS to other resolvers stay blocked.

## Internal DNS

The Edge resolver also answers the tenant's internal names (issue #62):

```json
"dns": {
  "blockResponse": "nxdomain",
  "zone": "corp.internal",
  "records": [
    {"name": "nas.corp.internal", "type": "A", "value": "10.0.0.5"},
    {"name": "wiki.corp.internal", "type": "CNAME", "value": "nas.corp.internal"}
  ],
  "forwarders": [
    {"zone": "ad.example.com", "servers": ["10.0.0.53", "10.0.0.54"], "connectorGroup": "default"}
  ],
  "logQueries": false
}
```

| Setting | Description |
|---|---|
| `zone` | With `zone` set, every device of the tenant gets `<device>.<user>.<zone>` (for example `laptop.alice.corp.internal`) answering with the device's tunnel addresses, which stay the same on every Edge. The Control Plane derives the name from the device name and user ID, adding a suffix when two devices of a user share a name. |
| `records` | Holds `A`, `AAAA`, `CNAME`, and `TXT` records the Edge answers itself. The TTL defaults to `300` seconds and is at most `86400`. |
| `forwarders` | Sends a zone and its subdomains to other resolvers. `connectorGroup` names the Connector group that asks them; without it the Edge does, and they must be public. The most specific zone wins. |
| `logQueries` | Also records allowed queries as flow records (layer `dns`), so the portal can show them. Blocked queries are always recorded. Mind the volume and retention of flow records. |

!!! note
    Internal names and records are answered before blocklists and never go upstream.

**See also:** [DNS management](../admin/dns.md), [Device mesh](mesh.md), and [Troubleshooting](troubleshooting.md#4-dns-not-resolving).
