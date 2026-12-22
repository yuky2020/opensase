# Admin Portal

The Admin Portal is the web interface for managing [OpenSASE](../glossary.md) tenants, policies, users, private applications, and infrastructure. It is a Flutter web single-page application (`clients/admin`) served directly by the [Control Plane](control-plane.md) at `/admin/` when `-portal-dir` (or `OPENSASE_PORTAL_DIR`) is set.

## Sign-in and access control

Administrators sign in over HTTPS to the Control Plane Public API (`/v1/admin`) using one of three methods:

- **Admin token:** the Control Plane super-admin token or a tenant-scoped admin token (`osa_...`).
- **Sign in with your organisation:** single sign-on (SSO) through the tenant's configured OIDC or SAML 2.0 identity provider, mapping identity provider groups to tenant roles.
- **Local account:** a tenant-scoped email, password, and 6-digit authenticator code (TOTP), set up from a one-time link valid for 72 hours. Portal access for a local account can also be restricted by source network CIDR and country. See [Identity and sign-in](../admin/identity.md).

By default, the portal keeps the session token in browser memory only. Checking **Remember for this tab** stores it in that tab's `sessionStorage` until the tab closes; it is never written to `localStorage`.

Access is scoped by role:

- **Super-admin:** manages all tenants, registers and revokes Edges and isolation nodes, inspects deployment **Status**, and verifies the global audit hash chain.
- **Tenant roles:** `admin` (full control of one tenant, including local accounts, retention, log export, and intrusion prevention mode), `policy-editor` (read access plus editing the tenant policy), and `viewer` (read-only access, including running **Policy test**).

All write requests from the portal are recorded in the Control Plane's hash-chained admin audit log. For programmatic automation against the same `/v1/admin` HTTPS/JSON API, use [`opensasectl`](../reference/cli.md) or the [Admin API](../reference/admin-api.md) directly.

## Screens

The portal uses a responsive layout (navigation rail on wide screens, drawer on narrow screens) with a top-bar tenant picker, **Theme** toggle (`System`, `Light`, `Dark`), and **Sign out** button.

### Tenant setup and identity
- **Overview:** summary of active devices, online Connectors, Edges, blocks in the last hour, and a verdicts-by-layer chart for recent flows.
- **Get started:** guided onboarding wizard covering organisation setup, SSO sign-in, baseline policy template, DNS settings, Connector deployment, and device enrolment. See [Onboarding](../admin/onboarding.md).
- **Tenants:** list tenants and, as super-admin, create new tenants.
- **Users:** manage directory users, generate one-time device provisioning keys and enrolment QR codes, export or permanently delete a user's data, and manage **Local accounts** (tenant `admin` only).
- **Admin tokens:** create and revoke tenant-scoped tokens (`admin`, `policy-editor`, or `viewer`, valid 1 to 365 days).
- **Single sign-on:** configure **OIDC** or **SAML** (mutually exclusive) and group-to-role mappings. See [Identity and sign-in](../admin/identity.md).

### Policy and security controls
- **Policy:** edit the tenant policy across three tabs — **Form**, **Forwarding**, and **JSON** — with client-side validation, **Discard changes**, and **Save** (refuses to save if the policy failed to load). Covers general defaults, **Local networks** and **Local names** (including `.local` mDNS), **Device posture**, **Intrusion prevention** (`Off`, `Detect`, `Prevent`), ordered firewall **Tenant rules** (including source subnets, countries, ASNs, and step-up **Require sign-in within**), **Per-app policies**, cloud decisions, and **Forwarding rules** (with a **Test a destination** shortcut to **Policy test**). See [Policy management](../admin/policy.md).
- **Policy test:** evaluate a sample flow against a device's signed Policy Snapshot (or as the Edge) without changing live policy, showing the decision, layer, rule ID, snapshot version, and **Exit** preview (Edge, Connector group, or site, plus forwarding rule and availability).
- **DNS:** configure resolver settings (block response, DNS query redirection to the Edge, allowed-query logging), internal DNS zone and custom records, conditional **Forwarders** (**Through** selects the Edge for public servers or a Connector group for private servers), built-in and custom security blocklists, and domain allow/block overrides. See [DNS management](../admin/dns.md).
- **Private apps:** define [Application Segments](../glossary.md) by domain name, TCP and UDP ports, Connector group, and allowed users. See [Private apps](../admin/private-apps.md).
- **SaaS apps:** block individual SaaS applications or entire categories, with recent flow discovery counts.
- **Web categories:** block web categories from the Control Plane's loaded category list, enable risk categories (**Newly registered domains** and **Unknown sites**), and toggle **Force SafeSearch**. See [Web security](../admin/web-security.md).
- **Web inspection:** toggle TLS inspection, download the tenant **Inspection root** CA, block Encrypted Client Hello (ECH), maintain the **Never decrypt** bypass list, author **URL rules** (`allow`, `block`, `readonly`, `isolate`) and **Request headers**, configure **Read-only browsing** and **Browser isolation** categories, and manage **Data loss prevention** and malware scanning. See [Web security](../admin/web-security.md).

### Infrastructure, activity, and settings
- **Connectors:** register App Connectors (generates a single-use key valid for 24 hours), view online status, and revoke Connectors.
- **Sites:** manage branch office sites (NAT or Routed mode, LAN subnets, optional subnet address mapping, **Internet exit for forwarding rules**, and active/standby Branch Connectors). See [Branch Connector](branch-connector.md).
- **Devices:** view enrolled devices, last-seen timestamps, and **Posture** status and details, or revoke devices. See [Device posture](../admin/posture.md).
- **Activity:** inspect flow records with filters for verdict, layer, where, device, **IPS alerts**, and free-text search, an **Exit** column, and 10-second auto-refresh. See [Activity, events and audit](../admin/activity.md).
- **Experience:** inspect per-device and per-Edge digital experience telemetry (median and p95 RTT, packet loss, median DNS latency) over 1 hour, 24 hours, 7 days, or 30 days.
- **Security events:** review DLP, malware, URL rule, category, SafeSearch, SaaS, and TLS inspection detections from recent flows with per-kind counts and filters. Flow records never hold matched data, so neither does this page.
- **Audit:** inspect tenant admin changes and, as super-admin, verify the tamper-evident hash chain head.
- **Settings:** configure the Control URL (with `#sha256=` root CA pin) used in enrolment QR codes, plus per-tenant **Data retention**, **Log export**, **Client updates**, and **Egress addresses** cards.
- **Super-admin infrastructure screens:** **Edges** (register/revoke public and Private Edges), **Isolation nodes** (register/revoke browser isolation nodes, view connected Edges, open sessions, versions, and 21-day Chromium image age warnings), and **Status** (leader replica, reporting Edges, session counts, Edge **IPS** status, online Connectors, certificate expiry, category and geo database age, and audit chain state). See [Deployment status](../admin/status.md).

## Interfaces
| Peer | Protocol | Direction | Purpose |
|---|---|---|---|
| Admin Browser | HTTPS (HTML/JS/WASM) | Inbound to `/admin/` | Serves the static Flutter web bundle from the Control Plane |
| Control Plane (`/v1/admin`) | HTTPS / JSON (Bearer token) | Outbound from Browser | All read, write, policy simulation, and telemetry queries |
| External IdP (OIDC / SAML 2.0) | HTTPS redirects | Browser via Control Plane | Single sign-on authentication for portal administrators |

## Security considerations
- **Transport and headers:** the Control Plane serves `/admin/` over post-quantum TLS and sets `Content-Security-Policy` (same-origin only, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`, with `Cache-Control: no-cache` on `index.html`.
- **Credential handling:** tokens are sent as `Authorization: Bearer` headers (not cookies), held in memory by default, and never written to `localStorage`. Write-only secrets (OIDC client secrets, log export credentials) are masked in API responses.
- **Brute-force protection:** after 20 refused admin credentials per minute from one source address (`/64` for IPv6), the Control Plane returns HTTP `429` for the rest of the minute (`-admin-auth-rate`).
- **Tenant isolation:** tenant-scoped tokens receive HTTP `404` for any other tenant's routes so tenant IDs cannot be probed.

## Failure modes & HA
- **Control Plane replica failover:** when the Control Plane runs multiple replicas behind a load balancer with PostgreSQL, each replica serves the same static `/admin/` directory and reads/writes shared state in PostgreSQL.
- **Unsaved policy protection:** the portal refuses to overwrite a policy that failed to load from the server, and **Discard changes** reloads the current server state cleanly.
- **Expired or revoked token:** an HTTP `401` response clears the session and returns the administrator to the sign-in screen.
- **IdP outage:** if an external OIDC or SAML identity provider is unreachable, administrators can still sign in with a valid admin token or an enabled local account.
