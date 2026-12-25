# Policy engine

The policy engine decides what happens to each connection. The same Go code (`pkg/policy`) runs on
the device and at the Edge, so both give the same answer. To write rules, see
[Policy editor](../admin/policy.md); for every field, see [Tenant policy](../reference/policy.md).

## How a policy reaches a device

1. An admin saves the tenant policy, one JSON document, in the portal or with `opensasectl`.
2. The Control Plane checks it and compiles a *snapshot* for each device: only the rules and private
   apps that apply to its user and groups, and to its posture.
3. It signs the snapshot. The device and its Edge check the signature and replace the old one at
   once.

Evaluation needs no request to another server. The [benchmark gate](../release-quality-bar.md)
stops changes that make it slower.

## Order of evaluation

The first match decides:

1. Tenant rules, lowest `priority` number first.
2. The user's own rules, if the tenant allows them.
3. The setting of the app for the current network type. In lockdown, an app without a setting is
   blocked.
4. Private apps that the user may open.
5. The default action.

## Actions

| Action | Effect |
|---|---|
| `allow` | The connection goes through. |
| `block` | The connection is refused and recorded. |
| `ask` | The Control Plane decides. Without an answer the connection is blocked. |

Web rules also know `readonly` and `isolate`: see [Secure web gateway](swg.md).

## Match conditions

All non-empty fields on a firewall rule's `match` object must match (logical AND); multiple entries inside one field are alternatives (logical OR).

| Field | Wire JSON | Scope | Description |
|---|---|---|---|
| `Apps` | `apps` | Device only | Application package names; skipped during Edge evaluation. |
| `Networks` | `networks` | Device only | Network types (`wifi`, `cellular`, `roaming`, `ethernet`, `unknown`); skipped during Edge evaluation. |
| `Protocols` | `protocols` | Device & Edge | Transport protocols (`tcp`, `udp`, `icmp`, `icmpv6`). |
| `CIDRs` | `cidrs` | Device & Edge | Destination IPv4 or IPv6 CIDR prefixes. |
| `SrcCIDRs` | `srcCidrs` | Edge only | Source IPv4 or IPv6 CIDR prefixes matched against `Flow.SrcIP` (LAN hosts behind a routed Branch Connector or Workload Gateway, [ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)); skipped during device evaluation. |
| `Ports` | `ports` | Device & Edge | Destination port ranges (`from`, `to`). |
| `Domains` | `domains` | Device & Edge | Exact domains (`example.com`) or suffix wildcards (`*.example.com`, including apex). |
| `Countries` | `countries` | Edge & Control Plane | Destination ISO 3166-1 alpha-2 country codes ([ADR-0044](../adr/0044-geo-asn-criteria.md)); devices answer `ask`. |
| `ASNs` | `asns` | Edge & Control Plane | Destination autonomous system numbers ([ADR-0044](../adr/0044-geo-asn-criteria.md)); devices answer `ask`. |
| `AuthMaxAge` | `authMaxAge` | Device & Edge | Maximum seconds since last IdP sign-in (`Snapshot.AuthAt`) on `allow` rules ([ADR-0048](../adr/0048-step-up-auth.md)). |

## Step-up authentication
Allow rules can require proof that the device owner signed in recently at the tenant's identity provider (ADR-0048):

- **Rule condition (`Match.AuthMaxAge`):** Optional freshness window in seconds on `allow` rules, bounded between 5 minutes (`300`) and 30 days (`2592000`). Setting `AuthMaxAge` on non-`allow` rules is rejected at compilation.
- **Recorded sign-in time (`Snapshot.AuthAt`):** The Control Plane stores per device the timestamp of the owner's last identity provider authentication (`auth_time` from OIDC ID tokens, falling back to `iat` at SSO enrollment if omitted; `AuthnInstant` from SAML assertions) and embeds it in the signed Policy Snapshot as `Snapshot.AuthAt`. Devices enrolled with static provisioning keys start with a zero `AuthAt`.
- **Unified evaluation:** When a flow matches an `allow` rule with `AuthMaxAge > 0` and `Snapshot.AuthAt` is zero or older than `AuthMaxAge`, `Evaluate` returns `ActionAsk` with `RuleID` set to `"stepup:<rule id>"` (logged unconditionally). Both the Client and the Edge evaluate this locally against the signed snapshot without an extra round trip; neither resolves step-up asks via `/v1/decide` and both block the flow until the user re-authenticates.
- **Re-authentication:** On the Client, a blocked step-up flow emits a rate-limited `stepup` event to prompt the user. Calling `POST /v1/device/reauth` (device mTLS, rate-limited to 6 requests per device per hour) creates a short-lived, single-use re-authentication request and returns a Control Plane start URL (`/v1/device/reauth/start?id=...`) that redirects the browser to the tenant's IdP with forced authentication (OIDC `prompt=login` and `max_age=0`, or SAML `ForceAuthn="true"`). On callback, the Control Plane verifies that the signed-in user matches the device's active owner and that the sign-in timestamp (`auth_time` / `AuthnInstant`) is within the last 10 minutes, updates `devices.auth_at`, compiles and pushes a new Policy Snapshot for that device (waking `/v1/snapshot` long-polls and Edge peer sync), audits `device.reauth`, and redirects to `ReturnTo?result=ok|denied`. Current clients send `code: true`: the browser then carries a one-time code back to the client, and the update happens when the device sends it to `POST /v1/device/reauth/complete`.

## When something fails

- **A policy is not valid:** the Control Plane refuses to save it and says why.
- **A snapshot has a wrong signature:** it is ignored and the last valid one stays.
- **The Control Plane does not answer:** device and Edge keep the last snapshot; `ask` rules block.

Use [Policy test](../kb/test-a-policy.md) to see which rule decides before users notice.
