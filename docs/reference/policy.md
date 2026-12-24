# Tenant policy reference

OpenSASE defines tenant-level security configurations using a single JSON document conforming to the
JSON Schema standard.

The full JSON schema specification is available at [tenant-policy.schema.json](../schema/tenant-policy.schema.json).
The Go type definitions live in `pkg/api/types.go` (`api.TenantPolicy`).

Policies are managed with `opensasectl policy get` and `opensasectl policy set` (see [CLI reference](cli.md)),
or through the admin portal under **Policy**.

---

## Top-level fields

| Field | Type | Description |
|---|---|---|
| `defaultAction` | `string` | Fallback action when no firewall rule matches. Allowed values: `"allow"`, `"block"`, `"ask"`. |
| `allowUserRules` | `boolean` | When `true`, user-defined firewall rules and per-app policies are evaluated after tenant rules. When `false`, user rules return HTTP 403. |
| `lockdown` | `boolean` | When `true`, enables lockdown mode: unclassified traffic and unmanaged applications are blocked by default. |
| `disableKillSwitch` | `boolean` | When `true`, disables the fail-closed desktop kill switch on Linux and Windows clients, allowing traffic outside the tunnel. Default is `false` (kill switch active). |
| `excludedNetworks` | `array` | CIDR prefixes that devices reach directly outside the tunnel ([ADR-0054](../adr/0054-local-networks-outside-the-tunnel.md)). When omitted or empty, defaults to `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `fe80::/10`. At most 64 canonical CIDRs (IPv4 `/8` or longer, IPv6 `/7` or longer, no IPv4-mapped IPv6, not inside `100.64.0.0/10` or `fd7a:5a5e::/32`). Ignored when `enforceFullTunnel` is `true`. |
| `enforceFullTunnel` | `boolean` | When `true`, sends all traffic into the tunnel and ignores `excludedNetworks`, keeping local networks closed on desktop kill switches and Android ([ADR-0054](../adr/0054-local-networks-outside-the-tunnel.md)). Default is `false`. |
| `localDomains` | `array` | DNS suffixes resolved through the local network's resolver on Windows and Linux while connected, when that resolver is inside `excludedNetworks` ([ADR-0058](../adr/0058-local-names-while-connected.md)). When omitted or empty, defaults to `lan`, `home`, `home.arpa`, and `localdomain`; `["-"]` turns local names off. At most 16 lower-case DNS names without leading or trailing dots; public suffixes and suffixes equal to, inside, or containing the internal DNS zone, a conditional forwarder zone, or a private app domain are refused (conflicting defaults are dropped automatically). Ignored when `enforceFullTunnel` is `true` and on Android. |
| `localMdns` | `boolean` | When `true`, permits mDNS (`.local` names, UDP 5353 to `224.0.0.251` and `ff02::fb`) on Windows and Linux while connected ([ADR-0058](../adr/0058-local-names-while-connected.md)). Ignored when `enforceFullTunnel` is `true` and on Android. Default is `false`. |
| `rules` | `array` | Ordered list of tenant network firewall rules evaluated per flow. |
| `forwarding` | `array` | Ordered list of forwarding rules that send allowed traffic to public destinations out through an App Connector or a site instead of the Edge ([ADR-0060](../adr/0060-forwarding-control.md)). |
| `apps` | `object` | Mandatory per-application network restrictions keyed by application identifier (e.g. package name or executable). |
| `dns` | `object` | DNS security configuration, including custom zones, internal records, forwarders, and domain blocklists. |
| `privateApps` | `array` | ZTNA private applications published through Connectors ([ADR-0013](../adr/0013-ztna-connector.md)). |
| `saas` | `object` | Cloud SaaS application controls based on the built-in application catalog ([ADR-0017](../adr/0017-web-saas-control-sni.md)). |
| `web` | `object` | TLS inspection, URL filtering, HTTP header injection, DLP, and malware scanning configuration ([ADR-0018](../adr/0018-tls-inspection.md)). |
| `categories` | `array` | List of web category names to block across DNS queries and TLS SNI hostnames ([ADR-0022](../adr/0022-web-categories-ut1.md)). |
| `safeSearch` | `boolean` | When `true`, forces SafeSearch and restricted mode on supported search engines and video platforms ([ADR-0025](../adr/0025-safesearch.md)). |
| `customLists` | `array` | External domain blocklists downloaded from HTTPS URLs every 6 hours. |
| `builtinLists` | `array` | Built-in threat intelligence blocklist identifiers to enforce (for example `["malware"]`). |
| `ips` | `object` | Intrusion prevention at the Edge ([ADR-0046](../adr/0046-edge-ips.md)): `mode` is `"detect"` (default, only records), `"prevent"` or `"off"`. |
| `posture` | `object` | Device posture checks ([ADR-0035](../adr/0035-device-posture.md)). |
| `mesh` | `object` | Device-to-device mesh connectivity rules ([ADR-0034](../adr/0034-device-mesh.md)). Off when omitted. |
| `decideBlockDomains` | `array` | Domain names blocked exclusively by the cloud decision API for deferred ("ask") flows. |
| `decideBlockCidrs` | `array` | Destination CIDR prefixes blocked exclusively by the cloud decision API for deferred ("ask") flows. |
| `decideDefault` | `string` | Fallback action for flows deferred to the cloud decision API (`"allow"` or `"block"`). |

---

## Field details

### `rules`

An array of firewall rule objects. Rules are evaluated in priority order (lowest priority integer first):

- `id`: Stable string identifier for the rule.
- `source`: Must be `"tenant"`.
- `priority`: Integer evaluation priority.
- `action`: Enforcement decision (`"allow"`, `"block"`, or `"ask"`).
- `match`: Flow match conditions:
  - `apps`: Array of matching application identifiers.
  - `networks`: Array of network types (`"wifi"`, `"cellular"`, `"roaming"`, `"ethernet"`, `"unknown"`).
  - `protocols`: Array of transport protocols (`"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`; `"icmp"` matches both ICMPv4 and ICMPv6).
  - `cidrs`: Array of destination IP CIDRs (IPv4 and IPv6).
  - `ports`: Array of port ranges (`from` and `to` integers, `0` to `65535`).
  - `domains`: Array of matching destination domain names or wildcards.
  - `countries`, `asns`: Destination countries (`"IT"`) and network numbers ([ADR-0044](../adr/0044-geo-asn-criteria.md)). Need country data on the Control Plane.
  - `srcCidrs`: Source addresses of hosts behind a routed gateway or site; checked at the Edge ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)).
  - `authMaxAge`: For `allow` rules, the longest time in seconds since the user's last sign-in ([ADR-0048](../adr/0048-step-up-auth.md)).
- `posture`: Optional; `"compliant"` or `"noncompliant"` limits the rule to devices with that posture.
- `users`: Optional list of user IDs or email addresses permitted to match this rule.
- `groups`: Optional list of identity provider group names permitted to match this rule.
- `log`: Boolean flag indicating whether flows matching this rule must generate audit flow logs.
- `description`: Plain-text description of the rule intent.

### `forwarding`

An array of forwarding rule objects ([ADR-0060](../adr/0060-forwarding-control.md)). Rules are
evaluated by lowest `priority` first, and the first match wins. Forwarding never allows a flow that
the firewall or web policy blocks.

| Field | Type | Description |
|---|---|---|
| `id` | `string` | Required unique identifier for the rule. |
| `priority` | `integer` | Evaluation order; lower numbers run first and the first match wins. |
| `description` | `string` | Optional plain-text description of the rule. |
| `match` | `object` | Flow match conditions. A `connector` rule needs at least one entry in `match.domains` (`example.com` exact; `*.example.com` matches the name and every name below it) and may also set `match.ports` and `match.protocols` (`"tcp"`, `"udp"`); addresses, countries, ASNs, and source addresses are refused because the Connector receives a name, not an address. A `site` rule supports every condition (`domains`, `cidrs`, `countries`, `asns`, `srcCidrs`, `protocols`, `ports`). |
| `users` | `array` | Optional list of user IDs or email addresses scoped to this rule. |
| `groups` | `array` | Optional list of identity provider group names scoped to this rule. |
| `posture` | `string` | Optional: `"compliant"` or `"noncompliant"` limits the rule to devices with that posture. |
| `via` | `object` | Exit target. `via.kind` is `"edge"` (exception to a broader rule), `"connector"` (requires `via.connectorGroup` with at least one non-revoked Connector), or `"site"` (requires `via.site` naming an existing site with `egress` turned on). |
| `fallback` | `string` | Action when no Connector in the group is connected, or no compatible Branch Connector (version 1.1.0 or later) is online for the site: `"block"` (default, also when empty) or `"edge"`. Blocked flows are recorded with rule `forward-unavailable:<rule id>`. |

An App Connector dials only names in its rules and refuses a forwarded name that resolves to a
private, loopback, or link-local address; publish a private app (`privateApps`) for internal
destinations. A site's active Branch Connector carries TCP and UDP only (ping applies the fallback)
and connects only to public addresses, never to the site's subnets, private ranges, or its own
addresses. Flow records include `egress` (`edge`, `connector:<id>`, or `site:<id>`) and
`forwardRule` (the matching rule ID). See [How to send traffic out through a
Connector](../kb/send-traffic-out-through-a-connector.md) and [How to send traffic out through a
site](../kb/send-traffic-out-through-a-site.md).

### `apps`

A map of application identifiers to network permission objects:

```json
{
  "com.example.app": {
    "wifi": "allow",
    "cellular": "block",
    "roaming": "block"
  }
}
```

Permitted values for network interfaces are `"allow"`, `"block"`, and `"ask"`.

### `dns`

Configures the Edge internal DNS resolver:

- `blockResponse`: DNS answer format for blocked queries (`"nxdomain"` or `"zero"`).
- `blocklists`: Array of domain blocklists embedded directly in the policy.
- `allowDomains`: Domains explicitly exempt from all DNS blocks and threat lists.
- `blockDomains`: Custom domain names blocked across all clients.
- `redirectQueries`: When `true`, intercepts plain DNS queries sent to foreign resolvers and answers them at the Edge.
- `zone`: Internal DNS zone suffix (e.g. `"corp.internal"`). Devices resolve as `<device>.<user>.<zone>`.
- `records`: Array of static internal DNS records (`name`, `type` [`A`, `AAAA`, `CNAME`, `TXT`], `value`, `ttl`).
- `forwarders`: Array of conditional DNS forwarders routing specific internal zones to upstream corporate resolvers (`zone`, `servers`, `connectorGroup`). With `connectorGroup`, a Connector of that group asks the servers; without it the Edge does, and every server must be a public address ([ADR-0063](../adr/0063-dns-zones-through-a-connector.md)).
- `logQueries`: When `true`, logs allowed DNS resolutions as flow records.

### `privateApps`

Defines ZTNA private applications reachable through Connectors:

- `id`: Unique application identifier.
- `name`: Display name.
- `domains`: Domain names that route to this application.
- `ports`: Allowed TCP port ranges (`from`, `to`).
- `udpPorts`: Allowed UDP port ranges ([ADR-0049](../adr/0049-connector-udp.md)). Omit for no UDP access.
- `posture`: Optional; limits the app to `"compliant"` or `"noncompliant"` devices.
- `connectorGroup`: Connector group responsible for reaching the target application.
- `users`: User IDs or emails authorized to access the application. Omit to grant access to all tenant users.

### `saas`

Enforces access controls for cloud SaaS services without TLS decryption:

- `blockApps`: Array of catalog application IDs to block.
- `blockCategories`: Array of catalog application categories to block.
- `allowApps`: Array of catalog application IDs exempt from category-level blocks.

### `web`

Configures TLS inspection on Edge proxies:

- `inspect`: When `true`, enables man-in-the-middle TLS decryption using the tenant CA.
- `blockECH`: When `true`, strips Encrypted Client Hello (ECH) parameters from DNS HTTPS/SVCB records so domain SNIs remain inspectable ([ADR-0030](../adr/0030-ech-and-http3.md)).
- `bypass`: Array of domains exempt from TLS inspection (e.g. banking or privacy-sensitive services).
- `rules`: HTTP URL inspection rules (`id`, `domains`, `pathPrefixes`, `methods`, `action`). The action is `allow`, `block`, `readonly` or `isolate`.
- `categoryRules`: The action `readonly` or `isolate` for a whole web category (`category`, `action`).
- `failOpenUninspected`: When `true`, sites with such an action open normally, and are recorded, if the Edge cannot inspect them. Default: they are blocked.
- `isolation`: `downloads` is `off` (default) or `safe-copy`. With `safe-copy` a user of an isolated
  site can get a PDF rebuilt from pictures of a file's pages, never the original file
  ([ADR-0073](../adr/0073-safe-copy-of-isolated-downloads.md)). `inspect` must be `true`.
- `mcp`: Remote MCP servers and tool rules (`id`, `domains`, `pathPrefixes`, `mode`, `default`,
  `tools`) that record which tools AI agents call on the inspected path (ADR-0069). Each tool rule
  has `id`, `names` (exact or `prefix*`) and `action` (`allow` or `block`); unmatched tools use
  `default` (`block` by default). Only `mode` `"log"` is accepted for now, and `inspect` must be
  `true`.
- `headers`: Custom HTTP headers injected into outbound requests (`domains`, `name`, `value`).
- `dlp`: Data loss prevention scanning rules ([ADR-0019](../adr/0019-dlp-request-bodies.md), [ADR-0021](../adr/0021-dlp-documents-downloads.md)).
- `malware`: Antivirus scanning controls for uploads and downloads ([ADR-0020](../adr/0020-malware-scanning.md)).

### `posture`

Checks that a device must pass:

- `minOsVersion`: Lowest OS version for each platform, for example `{"android": "14"}`.
- `minClientVersion`: Lowest client version.
- `require`: Any of `diskEncryption`, `screenLock`, `firewall` (Windows only) and `managed`.
- `restrict`: When `true`, a failing device reaches only the Control Plane, DNS and `remediationDomains`.
- `remediationDomains`: Domains that stay reachable, for example update servers.

### `mesh`

Configures peer-to-peer device mesh networking ([ADR-0034](../adr/0034-device-mesh.md)):

- `directLinks`: When `true`, allows devices on the same physical network to negotiate direct WireGuard links bypassing the Edge.
- `rules`: Access rules between devices specifying source (`from`), destination (`to`), protocol (`"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`, or empty for any; `"icmp"` matches both ICMPv4 and ICMPv6), and port ranges.

---

## Minimal policy example

```json
{
  "defaultAction": "allow",
  "allowUserRules": true,
  "lockdown": false,
  "rules": [
    {
      "id": "block-quic",
      "source": "tenant",
      "priority": 100,
      "action": "block",
      "match": {
        "protocols": ["udp"],
        "ports": [{"from": 443, "to": 443}]
      },
      "description": "Block QUIC to force HTTP/2 inspection",
      "log": true
    }
  ],
  "dns": {
    "blockResponse": "nxdomain",
    "allowDomains": [],
    "blockDomains": []
  },
  "decideDefault": "allow"
}
```
