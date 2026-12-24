# Policy editor

This page is for tenant admins and policy editors who author, update, and test tenant security
policies. The **Policy** screen (`/policy`) manages the tenant's security policy. When saved, the
Control Plane compiles and signs a new Policy Snapshot for every device of the tenant
([ADR-0005](../adr/0005-policy-language.md), [ADR-0012](../adr/0012-android-client-first.md)).

<figure markdown="span">
  ![Policy page: default action, tenant rules and DNS](../assets/screenshots/admin/policy.png#only-dark){ loading=lazy }![Policy page: default action, tenant rules and DNS](../assets/screenshots/admin/policy_dark.png#only-light){ loading=lazy }
  <figcaption>Policy page: default action, tenant rules and DNS</figcaption>
</figure>

```mermaid
flowchart TD
    Admin[Admin portal / CLI] -->|"PUT /v1/admin/tenants/{t}/policy"| CP[Control Plane]
    CP -->|Recompile & sign snapshots| DB[(Database)]
    CP -.->|Snapshot long-poll /v1/snapshot| Device[Device core]
    CP -.->|Peer feed /v1/edge/peers| Edge[Edge node]
```

## Policy structure

The policy is submitted as a JSON document to `PUT /v1/admin/tenants/{t}/policy`. It contains the
following main sections:

### General settings

| Setting | Field | Description |
|---|---|---|
| **Default action** | `defaultAction` | Fallback verdict when no rule matches: `allow` (permit the flow), `block` (drop the flow), or `ask` (defer to the Control Plane cloud decision API at `POST /v1/decide`). |
| **Allow user rules** | `allowUserRules` | When enabled, client users may configure their own user-layer rules on their devices. User rules are evaluated only after all tenant rules have been evaluated. |
| **Lockdown mode** | `lockdown` | When enabled, applications not explicitly listed in the tenant or user per-app policies are blocked, and unclassified traffic is dropped. |
| **Disable desktop kill switch** | `disableKillSwitch` | When set to `true`, turns off the desktop kill switch on Linux and Windows clients (default is `false`, keeping the kill switch active). |
| **Excluded networks** | `excludedNetworks` | CIDRs that devices reach directly outside the tunnel ([ADR-0054](../adr/0054-local-networks-outside-the-tunnel.md)). When omitted or empty, defaults to `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `fe80::/10`. Ignored when `enforceFullTunnel` is `true`. |
| **Enforce full tunnel** | `enforceFullTunnel` | When `true`, sends all traffic into the tunnel and keeps local networks closed (default is `false`). |
| **Local names** | `localDomains` | DNS suffixes resolved through the local network's resolver while connected on Windows and Linux (defaults to `lan`, `home`, `home.arpa`, and `localdomain`; `["-"]` turns it off; ignored when `enforceFullTunnel` is `true`; [ADR-0058](../adr/0058-local-names-while-connected.md)). |
| **Resolve .local names (mDNS)** | `localMdns` | When `true`, permits mDNS (`.local` names on UDP port 5353) on Windows and Linux while connected, unless `enforceFullTunnel` is `true` (default is `false`). |

### Local networks

By default, connected devices reach their own local network directly outside the tunnel so users can
use local printers, NAS devices, file shares, and home routers without disabling the kill switch
([ADR-0054](../adr/0054-local-networks-outside-the-tunnel.md)).

- **Default list:** When `excludedNetworks` is empty or omitted, the Control Plane applies
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `fe80::/10`. Admins can customize the list in
  the **Local networks** card on the **Policy** page (up to 64 canonical CIDRs; IPv4 at least `/8`,
  IPv6 at least `/7`, no IPv4-mapped IPv6, and not inside the tunnel prefixes `100.64.0.0/10` or
  `fd7a:5a5e::/32`). Click **Restore defaults** to clear the custom list and return to the defaults.
- **Company sites stay in the tunnel:** Subnets routed behind the tenant's Branch Connectors (using
  mapped subnets where configured) and Workload Gateways are compiled into the snapshot as
  `tunnelNetworks` and subtracted from the excluded set. For example, keeping `10.0.0.0/8` excluded
  still routes a company site at `10.30.0.0/24` through the tunnel. If a device's own LAN uses the
  exact same subnet as a company site, the device's on-link route wins.
- **Enforce full tunnel:** Turn on **Enforce full tunnel** (`enforceFullTunnel: true`) to ignore
  `excludedNetworks`, route everything into the tunnel, and have the desktop kill switch block local
  networks as well.
- **No inspection or logging:** Traffic to excluded networks leaves the device directly and never
  reaches the Edge, so it is not inspected, logged, or filtered by OpenSASE. The portal warns when
  an entry falls outside private and link-local ranges (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`).
- **Local names:** On Windows and Linux, names under `localDomains` (defaults to `lan`, `home`,
  `home.arpa`, and `localdomain`; set `["-"]` to turn off) resolve through the local network's
  resolver when its address is in `excludedNetworks`, while all other names stay in the tunnel
  ([ADR-0058](../adr/0058-local-names-while-connected.md)). Those queries leave outside the tunnel
  and are not filtered or logged; Linux needs `systemd-resolved`, and Android uses IP addresses.
- **mDNS:** Turn on **Resolve .local names (mDNS)** (`localMdns: true`) to permit `.local`
  resolution (UDP 5353 to `224.0.0.251` and `ff02::fb`) on Windows and Linux (via Avahi).
- **Older clients:** Clients older than this release ignore the new snapshot fields and keep the
  previous full-tunnel behaviour (local networks blocked while connected).

See [How to reach printers and file shares while connected](../kb/reach-printers-and-shares-while-connected.md).

### Firewall rules (`rules`)

Tenant firewall rules are evaluated in order of **Priority** (ascending integer; lower values match first).
The first matching rule determines the verdict.

Each rule defines:

| Field | Description |
|---|---|
| `id` | Unique identifier (e.g. `rule-10`). |
| `priority` | Integer determining evaluation order. |
| `action` | Verdict: `allow`, `block`, or `ask`. |
| `log` | Boolean flag to record matching flows in flow logs. |
| `description` | Optional text description. |
| `match.domains` | Hostnames: exact (`app.example.com`) or wildcards (`*.example.com` matches subdomains and apex). |
| `match.cidrs` | Destination IPv4 or IPv6 prefixes (e.g. `192.168.1.0/24`). |
| `match.ports` | Destination port ranges with `from` and `to` (e.g. `{"from": 443, "to": 443}`). |
| `match.protocols` | Network protocols: `tcp`, `udp`, `icmp`. |
| `match.networks` | Interface types: `wifi`, `cellular`, `roaming`, `ethernet`, `unknown`. |
| `match.apps` | Application package names (Android). |

#### Scoping by user and group

Tenant rules can be scoped to specific users or identity provider groups ([ADR-0027](../adr/0027-tenant-roles.md), issue #68):

```json
{
  "id": "crm-access",
  "priority": 20,
  "action": "allow",
  "users": ["alice@example.com"],
  "groups": ["sales", "contractors"],
  "match": {
    "domains": ["crm.example.com"],
    "ports": [{"from": 443}]
  }
}
```

- `users`: User IDs or email addresses.
- `groups`: Names of IdP groups synchronized via OIDC or SCIM.

The Control Plane includes the rule **only** in the compiled snapshots of matching users and strips
both fields from the snapshot, ensuring devices and Edges never see user or group memberships.

### Forwarding

By default, allowed traffic to public destinations leaves from the Edge. Forwarding rules
(`forwarding`) send matching traffic out through an App Connector or a branch site instead, so the
destination sees the public address of that network ([ADR-0060](../adr/0060-forwarding-control.md)).

Manage forwarding rules on the **Forwarding** tab of the **Policy** page. Rules run by lowest
`priority` first, and the first match wins. Each rule picks an exit (`connector` with a Connector
group, `site` with a site whose **Internet exit for forwarding rules** setting is on, or `edge` for
an exception) and a `fallback` (`block` by default, or `edge`) for when no target is online.

A `connector` rule matches by domain, protocol, and port, and resolves the name with the
Connector's own DNS resolver. A `site` rule supports every match condition (`domains`, `cidrs`,
`countries`, `asns`, `srcCidrs`, `protocols`, and `ports`) and carries TCP and UDP through the
site's active Branch Connector (version 1.1.0 or later), while DNS stays on the Edge resolver.

Forwarding never allows a flow that the firewall or web policy blocks. Both targets refuse private
and local addresses. Use the **Exit** column on the **Activity** page to see whether each flow left
from `edge`, `connector:<id>`, or `site:<id>`. Click **Test a destination** on the **Forwarding**
tab to open **Policy test** and check which forwarding rule and exit an allowed flow would use
without sending traffic.

See [How to send traffic out through a Connector](../kb/send-traffic-out-through-a-connector.md) and
[How to send traffic out through a site](../kb/send-traffic-out-through-a-site.md).

### Mandatory app policies (`apps`)

Defines network access per application package on mobile devices:

```json
"apps": {
  "com.example.internal": {
    "wifi": "allow",
    "cellular": "allow",
    "roaming": "block"
  }
}
```

Under lockdown mode, only apps listed in the tenant layer or allowed user apps can establish flows.

### Web categories (`categories`)

Blocks domain and URL categories using the public UT1 category list loaded by the Control Plane
([ADR-0022](../adr/0022-web-categories-ut1.md)):

```json
"categories": ["malware", "phishing", "gambling", "adult"]
```

Edges enforce category blocks at the DNS resolver and on the TLS SNI or HTTP Host of every flow.

### SafeSearch (`safeSearch`)

When set to `true`, Edges force SafeSearch on search engines (Google, Bing, DuckDuckGo) and restricted
mode on video streaming sites ([ADR-0025](../adr/0025-safesearch.md)). Enforced via DNS rewrites,
flow hostnames, and HTTP request headers on inspected paths.

### SaaS app control (`saas`)

Controls applications from the built-in SaaS catalog ([ADR-0017](../adr/0017-web-saas-control-sni.md)):

```json
"saas": {
  "blockCategories": ["file-sharing", "social-media"],
  "allowApps": ["approved-storage"],
  "blockApps": ["unapproved-ai"]
}
```

The Control Plane compiles SaaS blocks into DNS blocklists with IDs `saas:<app>` and enforces them on
DNS lookups and Edge TLS SNI/HTTP Host headers without requiring decryption.

### TLS inspection (`web`)

The Edge decrypts and inspects HTTPS traffic for tenant devices ([ADR-0018](../adr/0018-tls-inspection.md)):

| Field | Description |
|---|---|
| `web.inspect` | Boolean enabling TLS interception. |
| `web.blockECH` | Strips Encrypted Client Hello parameters from DNS HTTPS/SVCB responses ([ADR-0030](../adr/0030-ech-and-http3.md)). |
| `web.bypass` | Domains exempted from TLS decryption (for example banking, health, or certificate-pinned apps). |
| `web.rules` | Ordered URL path and method rules matching `domains`, `pathPrefixes`, and `methods` with `action: allow \| block`. |
| `web.headers` | Injects custom HTTP headers into matching requests (for example limiting login to corporate tenants). |
| `web.malware` | Malware scanning on uploads and downloads using ClamAV or ICAP ([ADR-0020](../adr/0020-malware-scanning.md)). |

Devices must install the tenant inspection root CA, downloadable via the portal or CLI:

```bash
opensasectl inspection-ca -tenant <tenant> -o tenant-ca.crt
```

### Data Loss Prevention (`web.dlp`)

Scans HTTP request bodies on inspected uploads, and optionally file downloads ([ADR-0019](../adr/0019-dlp-request-bodies.md),
[ADR-0021](../adr/0021-dlp-documents-downloads.md)):

```json
"web": {
  "inspect": true,
  "dlp": [
    {
      "id": "block-cards",
      "detectors": ["credit-card", "iban"],
      "action": "block",
      "minMatches": 1,
      "blockUnscanned": true
    }
  ]
}
```

- **Built-in detectors:** `credit-card`, `iban`, `tax-id`, `private-key`.
- **Exact data match datasets (`datasets`):** Match keyed hashes of sensitive data records or documents ([ADR-0029](../adr/0029-dlp-exact-data-match.md)).
- **Custom patterns (`patterns`):** Case-insensitive RE2 regular expressions.

## Visual editor and JSON editor

The policy interface provides two synchronized tabs:

1. **Form tab:** Visual forms for general settings, firewall rules with drag-and-drop reordering,
   app policies, and resolver settings.
2. **JSON tab:** Direct editing of the raw `TenantPolicy` JSON document.

Changes in the form immediately update the JSON text. When editing the raw JSON, syntax and schema
validation run live:
- If the JSON contains errors, the **Form** tab is locked to prevent state corruption.
- Correcting the JSON unlocks the form editor.

## Concurrency and If-Match conflicts

To prevent concurrent administrators from overwriting each other's changes, OpenSASE uses HTTP ETags:

1. `GET /v1/admin/tenants/{t}/policy` returns an `ETag` header.
2. When saving, the portal sends `PUT /v1/admin/tenants/{t}/policy` with `If-Match: <etag>`.
3. If another administrator updated the policy in the meantime, the server rejects the request with
   `412 Precondition Failed`.
4. The portal displays a conflict error banner and disables saving.
5. Click **Reload** to fetch the latest server policy, resolve conflicting edits, and save again.

The OIDC and SAML settings (`/v1/admin/tenants/{t}/oidc` and `/saml`) work the same way, also for
`DELETE`. With `If-None-Match: *`, a `PUT` only creates the settings and never replaces existing ones.
Requests without these headers, such as those of `opensasectl`, overwrite what is stored.

## Policy history and restore

Every distinct policy save records a version in the Control Plane (kept for 365 days, and always at
least the newest 20 versions per tenant; [ADR-0071](../adr/0071-policy-history.md)).

- Open **Policy > History** (or run `opensasectl policy history`, `policy diff`, and `policy restore`)
  to see who saved each version, compare any two kept versions without exposing web header values or
  blocklist URL credentials, and restore an earlier version.
- Every tenant role can view history and compare versions; `admin` and `policy-editor` can restore.
- A save or restore can also require confirmation within 1 minute to 1 hour (10 minutes via
  **Save with options** in the portal, or `-confirm-within` in `opensasectl`), otherwise the
  Control Plane undoes the change automatically ([ADR-0072](../adr/0072-confirm-policy-changes.md)).

See [How to compare and restore policies](../kb/compare-and-restore-policies.md) and
[How to confirm a policy change or undo it automatically](../kb/confirm-policy-changes.md).

## Test a flow

The **Policy test** screen (`/policy-test`) evaluates sample network flows against a device's current signed policy snapshot without generating network traffic or recording flow logs (issue #75).

Administrators in any tenant role can test how firewall rules, mandatory app policies, and fallback actions resolve for specific traffic:

1. **Select device:** Choose an enrolled device to evaluate its compiled snapshot (showing device name and user).
2. **Specify flow attributes:**
   - **Protocol:** Transport protocol (`tcp`, `udp`, or `icmp`).
   - **Destination IP:** Destination IPv4 or IPv6 address.
   - **Destination port:** Port number (0–65535).
   - **Domain:** Optional domain name (e.g. `api.example.com`).
   - **Application package:** Android package identifier (e.g. `com.example.app`), active only when "Evaluate as the Edge" is off.
   - **Network type:** Network interface (`wifi`, `cellular`, `roaming`, `ethernet`, or `unknown`).
3. **Evaluate as the Edge:** Toggle to simulate evaluation on an Edge node. In Edge mode, client-only attributes (application package and network interface) are ignored.
4. **Test:** Click **Test** to view the verdict chip (`allow` or `block`), decision layer (`tenant`, `user`, `app`, `lockdown`, `ztna`, `default`, or `cloud`), matched rule identifier, reason (if the decision has one), and the snapshot version evaluated.

**See also:** [DNS management](dns.md), [Web and SaaS security](web-security.md), [Device mesh](mesh.md), [Device posture](posture.md), and the [Tenant policy reference](../reference/policy.md).

