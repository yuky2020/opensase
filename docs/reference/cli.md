# Command-line interface (CLI) reference

This page lists the commands and flags of every OpenSASE program. Most people need only
[`opensase`](#opensase-desktop-cli) on a device and [`opensasectl`](#opensasectl) for
administration.

---

## `opensasectl`

`opensasectl` is the administrative and operational CLI for OpenSASE.

### Global flags

These flags apply to all `opensasectl` subcommands. They default to the environment variables shown.

| Flag | Default | Description |
|---|---|---|
| `-url URL` | `$OPENSASE_URL` or `https://localhost:9443` | Control Plane URL. |
| `-ca PATH` | `$OPENSASE_CA` or `deploy/dev/pki/root.crt` | Root CA PEM certificate file. |
| `-token TOKEN` | `$OPENSASE_ADMIN_TOKEN` | Admin bearer token. Visible in process listings; prefer `-token-file` or the environment variable. |
| `-token-file PATH` | | Path to a file holding the admin token. File permissions must be `0600`. |
| `-timeout DUR` | `15s` | Request timeout. |

### Commands

#### `pki init`

Initialises a development PKI directory with a root CA, server certificates, private keys, and `edges.json`.

```bash
opensasectl pki init [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-dir DIR` | `deploy/dev/pki` | PKI target directory. Edge material is placed in `DIR/edge`. |
| `-edge-id ID` | `edge-1` | Identifier for the initial Edge. |
| `-session-url URL` | `https://edge:8443` | Edge session setup URL returned to clients. |
| `-wg-endpoint HOST:PORT` | `edge:51820` | Edge WireGuard UDP endpoint returned to clients. |
| `-broker-addr HOST:PORT` | `edge:8444` | Edge broker address dialed by Connectors. Empty disables. |
| `-backbone-endpoint HOST:PORT` | | Address at which other Edges reach this one ([ADR-0050](../adr/0050-edge-backbone.md)). |
| `-region REGION` | `dev` | Region label for the Edge. |
| `-cp-san SANS` | *(dev defaults)* | Comma-separated DNS names and IP addresses for the Control Plane TLS certificate. |
| `-edge-san SANS` | *(dev defaults)* | Comma-separated DNS names and IP addresses for the Edge TLS certificate. |

#### `pki export-ca`

Exports the certificate authority bundle published by the Control Plane.

```bash
opensasectl pki export-ca [-o FILE]
```

| Flag | Default | Description |
|---|---|---|
| `-o FILE` | *(stdout)* | Write the CA PEM bundle to this file instead of stdout. |

#### `bootstrap`

Creates an initial tenant, a user, and a device provisioning key.

```bash
opensasectl bootstrap -tenant ID [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `acme` | Tenant identifier. |
| `-tenant-name NAME` | *(same as ID)* | Human-readable tenant name. |
| `-user-id ID` | `user-1` | User identifier. |
| `-email EMAIL` | `user@example.com` | User email address. |
| `-name NAME` | `Dev User` | Human-readable user name. |
| `-max-uses N` | `5` | Maximum device enrolments allowed for the provisioning key. |
| `-valid-for DUR` | `24h` | Validity duration of the provisioning key. |
| `-control-url URL` | *(same as -url)* | Control Plane URL as reachable by client devices. |
| `-edge-id ID` | `edge-1` | Edge ID to register during bootstrap. Empty disables. |

#### `policy get`

Fetches and prints the active JSON security policy of a tenant.

```bash
opensasectl policy get [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `policy set`

Replaces the tenant security policy from a JSON file.

```bash
opensasectl policy set [-tenant ID] -f FILE
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-f FILE` | | Path to the JSON policy file ([Tenant policy](policy.md)). |

#### `flows`

Queries recent traffic flow records for a tenant.

```bash
opensasectl flows [-tenant ID] [-limit N] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-limit N` | `50` | Maximum number of records to return. |
| `-json` | `false` | Output raw JSON instead of a formatted table. |

#### `mcp`

Lists the MCP servers and tools that AI agents used, from the newest 10,000 flow records of the
tenant ([AI agent tools](../admin/web-security.md#ai-agent-tools-mcp)). `BLOCKED` counts the
refused calls, `WOULD BLOCK` the calls that a server in log mode let through but its rules would
refuse. A warning names the Edges that are too old to apply MCP rules. A row without a tool counts
the other messages of a server.

```bash
opensasectl mcp [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `devices`

Lists all enrolled devices belonging to a tenant. `KEY` is where the Control Plane verified the device key to be: `software`, `tee` or `strongbox` ([Hardware device keys](../operations/device-keys.md)).

```bash
opensasectl devices [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `revoke`

Revokes a client device registration.

```bash
opensasectl revoke [-tenant ID] -device ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-device ID` | | Device identifier to revoke. |

#### `user export`

Exports the data stored about a user as JSON.

```bash
opensasectl user export [-tenant ID] -user ID [-out FILE]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-user ID` | | User identifier. |
| `-out FILE` | *(stdout)* | Write to this file with mode `0600`. If the export fails, the file is not created or changed. |

The command waits up to 30 minutes, or `-timeout` if that is longer. Flow records and experience
samples are written one per line.

#### `user erase`

Permanently erases a user and the data stored about them. This cannot be undone.

```bash
opensasectl user erase [-tenant ID] -user ID -yes
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-user ID` | | User identifier. |
| `-yes` | `false` | Confirm. Required. |

#### `device-routes get`

Prints the authorized routed CIDRs for a gateway device.

```bash
opensasectl device-routes get [-tenant ID] -device ID [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-device ID` | | Device identifier. |
| `-json` | `false` | Output raw JSON. |

#### `device-routes set`

Sets the authorized routed CIDRs for a gateway device. Passing no `-cidr` flags clears all routes.

```bash
opensasectl device-routes set [-tenant ID] -device ID [-cidr PREFIX ...]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-device ID` | | Device identifier. |
| `-cidr PREFIX` | | Authorized IPv4 or IPv6 CIDR prefix. Repeatable. |

#### `site list`

Lists the branch sites of a tenant ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)). `site get -id ID` prints one.

```bash
opensasectl site list [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `site add`

Creates a site.

```bash
opensasectl site add [-tenant ID] -name NAME -subnets LIST -mode nat|routed [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-name NAME` | | Site name. |
| `-subnets LIST` | | Comma-separated LAN networks, for example `10.40.0.0/24`. |
| `-mode MODE` | | `nat` or `routed`. |
| `-connectors LIST` | | Up to 2 device IDs of Branch Connectors. |
| `-map LIST` | | Subnet mappings `SUBNET=MAPPED` for overlapping networks ([ADR-0051](../adr/0051-site-address-mapping.md)). |
| `-egress` | `false` | Let forwarding rules send traffic out of the site's Internet line ([ADR-0060](../adr/0060-forwarding-control.md)). |

#### `site set`

Changes only the settings given.

```bash
opensasectl site set [-tenant ID] -id ID [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Site identifier. |
| `-name NAME` | | Site name. |
| `-subnets LIST` | | Comma-separated LAN networks, for example `10.40.0.0/24`. |
| `-mode MODE` | | `nat` or `routed`. |
| `-connectors LIST` | | Up to 2 device IDs of Branch Connectors; empty clears. |
| `-map LIST` | | Subnet mappings `SUBNET=MAPPED` for overlapping networks ([ADR-0051](../adr/0051-site-address-mapping.md)); empty clears. |
| `-egress` | `false` | Let forwarding rules send traffic out of the site's Internet line ([ADR-0060](../adr/0060-forwarding-control.md)). |

#### `site rm`

Deletes a site.

```bash
opensasectl site rm [-tenant ID] -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Site identifier. |

#### `edge add`

Registers an Edge identifier with the Control Plane.

```bash
opensasectl edge add -id ID [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-id ID` | | Edge identifier matching the certificate SPIFFE ID (`spiffe://opensase/edge/<id>`). |
| `-tenant ID` | | Bind the Edge exclusively to this tenant ([ADR-0014](../adr/0014-private-edge.md)). Empty makes it a public multi-tenant Edge. |

#### `edge list`

Lists all registered public and private Edges. Requires the super-admin role.

```bash
opensasectl edge list
```

#### `edge revoke`

Permanently revokes an Edge registration. Requires the super-admin role.

```bash
opensasectl edge revoke -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-id ID` | | Edge identifier to revoke. |

#### `isolation-nodes`

Registers, lists and revokes the nodes that run isolated browsers ([Isolation nodes](../operations/isolation-nodes.md)). Requires the super-admin role. `add` prints a provisioning key.

```bash
opensasectl isolation-nodes add -name NAME -edges EDGE[,EDGE]
opensasectl isolation-nodes list
opensasectl isolation-nodes revoke -id ID
```

#### `egress`

Assigns dedicated egress addresses on an Edge to a tenant ([ADR-0045](../adr/0045-tenant-egress-ip.md)). `egress tenant` lists what a tenant has.

```bash
opensasectl egress get -edge ID [-json]
opensasectl egress set -edge ID -tenant ID -addresses LIST
opensasectl egress rm -edge ID -tenant ID
opensasectl egress tenant -tenant ID [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-edge ID` | | Edge identifier. |
| `-addresses LIST` | | Comma-separated IPv4 and IPv6 addresses. |

#### `connector add`

Creates a new private application Connector and outputs its one-time provisioning key ([ADR-0013](../adr/0013-ztna-connector.md)).

```bash
opensasectl connector add [-tenant ID] -name NAME [-group GROUP] [-key-out FILE]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-name NAME` | | Descriptive name for the Connector. |
| `-group GROUP` | `default` | Connector group identifier. |
| `-key-out FILE` | | Write the one-time provisioning key to this file with mode `0600`. File must not already exist. |

#### `connector list`

Lists all Connectors configured for a tenant.

```bash
opensasectl connector list [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `connector revoke`

Revokes a Connector registration.

```bash
opensasectl connector revoke [-tenant ID] -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Connector identifier to revoke. |

#### `app set`

Replaces the tenant's private application definitions (ZTNA) from a JSON file.

If somebody else saves the policy at the same moment, the command changes nothing and asks you to run it again.

```bash
opensasectl app set [-tenant ID] -file FILE
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-file FILE` | | Path to JSON file containing an array of `api.TenantPrivateApp` objects. |

#### `app list`

Lists all private applications defined for a tenant.

```bash
opensasectl app list [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON accepted by `app set`. |

#### `admin-token add`

Issues a scoped admin bearer token for a tenant ([ADR-0027](../adr/0027-tenant-roles.md)). The raw token is displayed only once.

```bash
opensasectl admin-token add [-tenant ID] -name NAME [-role ROLE] [-valid-for DUR] [-token-out FILE]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-name NAME` | | Description of who or what uses this token. |
| `-role ROLE` | `admin` | Permission role: `admin`, `policy-editor`, or `viewer`. |
| `-valid-for DUR` | `90d` | Token validity duration (maximum 365 days). |
| `-token-out FILE` | | Write the token string to this file with mode `0600`. File must not already exist. |

#### `admin-token list`

Lists all admin tokens issued for a tenant.

```bash
opensasectl admin-token list [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `admin-token revoke`

Revokes an admin token by identifier.

```bash
opensasectl admin-token revoke [-tenant ID] -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Admin token identifier to revoke. |

#### `local-user add`

Creates a local account with a password and an authenticator code ([ADR-0061](../adr/0061-local-users.md)) and prints its user ID, one-time setup link and expiry (72 hours). Send the link to the user through a private channel. Needs the tenant `admin` role.

```bash
opensasectl local-user add [-tenant ID] -email EMAIL [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-email EMAIL` | | Email address (required). A directory user with this email is reused. |
| `-name NAME` | | Display name. |
| `-role ROLE` | none | Portal role: `admin`, `policy-editor`, `viewer` or `none` (no portal access). |
| `-devices` | `false` | Allow the account to enrol devices. |
| `-cidrs LIST` | | Comma-separated networks the portal may be used from. Empty means any. |
| `-countries LIST` | | Comma-separated ISO 3166-1 alpha-2 codes the portal may be used from. Empty means any. Needs geolocation data. |

#### `local-user list`

Lists local accounts with role, device enrolment, state (`setup-pending`, `active`, `locked`, `disabled`), networks and countries.

```bash
opensasectl local-user list [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Print JSON. |

#### `local-user set`

Changes only the settings given. Open portal sessions use the new values on their next request.

```bash
opensasectl local-user set [-tenant ID] -id ID [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Local user ID. |
| `-role ROLE` | | `admin`, `policy-editor`, `viewer` or `none`. |
| `-devices` | | Allow device enrolment; `-devices=false` turns it off. |
| `-cidrs LIST` | | Allowed networks; `-cidrs ""` clears them. |
| `-countries LIST` | | Allowed countries; `-countries ""` clears them. |
| `-disabled` | | Disable the account; `-disabled=false` enables it. Enrolled devices are not revoked. |

#### `local-user reset`

Clears the password and authenticator seed, signs out the user's portal sessions and prints a new one-time setup link.

```bash
opensasectl local-user reset [-tenant ID] -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Local user ID. |

#### `local-user rm`

Deletes the local account and signs out its portal sessions. The directory user and its devices stay.

```bash
opensasectl local-user rm [-tenant ID] -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Local user ID. |

#### `whoami`

Queries and prints the identity and role associated with the current admin token.

```bash
opensasectl whoami
```

#### `audit`

Queries the administrative audit log.

```bash
opensasectl audit [-tenant ID] [-limit N] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | | Tenant identifier. Omit to query across all tenants (super-admin only). |
| `-limit N` | `100` | Maximum number of audit records (maximum `1000`). |
| `-json` | `false` | Output raw JSON. |

#### `audit verify`

Verifies the cryptographic integrity of the admin audit hash chain ([ADR-0028](../adr/0028-audit-hash-chain.md)).

```bash
opensasectl audit verify [-id N -hash HASH]
```

| Flag | Default | Description |
|---|---|---|
| `-id N` | `0` | Sequence ID of an audit head entry published earlier. |
| `-hash HASH` | | Expected SHA-256 hash published for entry `-id`. |

#### `info`

Displays the pinned Control Plane URL (including the root CA SHA-256 fingerprint), server version, and enabled features.

```bash
opensasectl info
```

#### `dlp-dataset put`

Uploads values or documents for exact data match DLP inspection ([ADR-0029](../adr/0029-dlp-exact-data-match.md)). Raw data is read locally and sent once; the Control Plane stores only keyed cryptographic hashes.

```bash
opensasectl dlp-dataset put [-tenant ID] -name NAME [-kind KIND] -file PATH [-file PATH ...]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-name NAME` | | Name of the dataset. |
| `-kind KIND` | `values` | Dataset kind: `values` (one line per entry), `document` or `records` (CSV). |
| `-file PATH` | | Path to file containing values or document content. Repeatable. |

#### `dlp-dataset list`

Lists exact data match DLP datasets configured for a tenant.

```bash
opensasectl dlp-dataset list [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `dlp-dataset delete`

Deletes a DLP dataset by name.

```bash
opensasectl dlp-dataset delete [-tenant ID] -name NAME
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-name NAME` | | Name of the dataset to delete. |

#### `oidc get`

Prints the OpenID Connect (OIDC) identity provider configuration for a tenant ([ADR-0031](../adr/0031-portal-oidc-sign-in.md)).

```bash
opensasectl oidc get [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `oidc set`

Configures or updates the OIDC identity provider integration for a tenant.

```bash
opensasectl oidc set [-tenant ID] -issuer URL -client-id ID [-client-secret-file FILE] -group G=ROLE ...
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-issuer URL` | | HTTPS issuer URL of the identity provider. |
| `-client-id ID` | | Client ID registered with the identity provider. |
| `-client-secret-file FILE` | | Path to file containing the client secret with mode `0600`. |
| `-group G=ROLE` | | Map an IdP group name to a tenant role (`admin`, `policy-editor`, or `viewer`). Repeatable. |

#### `oidc delete`

Removes the OIDC identity provider configuration for a tenant.

```bash
opensasectl oidc delete [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `signals get`

Prints the identity provider event stream configuration and poll status for a tenant (ADR-0066).

```bash
opensasectl signals get [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `signals set`

Configures or updates the identity provider event stream for a tenant (ADR-0066).

```bash
opensasectl signals set [-tenant ID] -issuer URL -client-id ID [-client-secret-file FILE] [-stream-id ID] [-token-url URL] [-match-email] [-sign-in-on EVENTS]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-issuer URL` | | HTTPS issuer URL of the identity provider. Required. |
| `-client-id ID` | | Client ID registered with the identity provider. Required. |
| `-client-secret-file FILE` | | Path to file containing the client secret with mode `0600`. |
| `-stream-id ID` | | Stream ID. Needed only if the client has several poll streams. |
| `-token-url URL` | | OAuth token endpoint URL. Needed only if the issuer has no OpenID discovery document. |
| `-match-email` | `false` | Also match users by email address. |
| `-sign-in-on EVENTS` | | Require a new sign-in after these events: `session-revoked`, `credential-change` or both, separated by a comma. Without it events are only recorded, and devices that wait for a sign-in get their access back. |

#### `signals delete`

Removes the identity provider event stream configuration for a tenant.

```bash
opensasectl signals delete [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `signals events`

Lists security events received from the tenant's identity provider, newest first (ADR-0066).

```bash
opensasectl signals events [-tenant ID] [-limit N] [-before ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-limit N` | `100` | Maximum number of events to return (`1` to `500`). |
| `-before ID` | | Return events with an ID smaller than this. |
| `-json` | `false` | Output raw JSON. |

#### `saml get`

Prints the SAML identity provider configuration of a tenant ([ADR-0047](../adr/0047-saml.md)). `saml delete` removes it.

```bash
opensasectl saml get [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `saml set`

Configures the SAML identity provider of a tenant.

```bash
opensasectl saml set [-tenant ID] (-metadata-file FILE | -metadata-url URL) -group-attribute ATTR -group-role G=ROLE ...
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-metadata-file FILE` | | File with the metadata XML of the identity provider. |
| `-metadata-url URL` | | HTTPS address of that metadata. |
| `-group-attribute ATTR` | | SAML attribute that carries the groups. |
| `-group-role G=ROLE` | | Map a group to `admin`, `policy-editor` or `viewer`. Repeatable. |

#### `retention get`

Prints the data retention settings for a tenant: flow records, digital experience samples, and the global admin audit retention ([ADR-0039](../adr/0039-per-tenant-retention.md)).

```bash
opensasectl retention get [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `retention set`

Updates per-tenant data retention for flow records and/or digital experience samples ([ADR-0039](../adr/0039-per-tenant-retention.md)). Reads the current settings and updates only the flags provided; at least one of `-flows` or `-experience` is required. Setting `0` restores the Control Plane default (`-flow-retention`).

```bash
opensasectl retention set [-tenant ID] [-flows N] [-experience N]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-flows N` | | Flow record retention in days (`0` for Control Plane default, or `1` to `365`). |
| `-experience N` | | Digital experience sample retention in days (`0` for Control Plane default, or `1` to `365`). |

#### `client-updates get`

Prints the client update settings of a tenant ([ADR-0043](../adr/0043-client-updates.md)).

```bash
opensasectl client-updates get [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `client-updates set`

Sets the client version recommended to devices and the update window for Windows and Linux.

```bash
opensasectl client-updates set [-tenant ID] [-version V] [-auto-update off|HH:MM-HH:MM]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-version V` | | Recommended version; `""` means the version of the Control Plane. |
| `-auto-update WINDOW` | | `off`, or a window in the device's local time. |

#### `client-updates devices`

Lists the devices of a tenant with their client version and update state.

```bash
opensasectl client-updates devices [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `client-updates request`

Requests a client update on chosen devices. Prints the version, the requested devices and those already up to date.

```bash
opensasectl client-updates request [-tenant ID] -device ID[,ID...] [-version V]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-device ID[,ID...]` | | Comma-separated device identifiers (required). |
| `-version V` | | Target client version. Empty uses the tenant's effective version. |

#### `client-updates cancel`

Cancels an open client update request.

```bash
opensasectl client-updates cancel [-tenant ID] -id ID
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-id ID` | | Update request identifier (required). |

#### `device-return get`

Prints how many days after certificate expiry devices and Connectors of a tenant return by themselves ([ADR-0074](../adr/0074-return-with-an-expired-certificate.md)).

```bash
opensasectl device-return get [-tenant ID]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |

#### `device-return set`

Sets how many days after certificate expiry devices and Connectors of a tenant return by themselves.

```bash
opensasectl device-return set [-tenant ID] -days N
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-days N` | | Days after certificate expiry (`0` to `90`, required). `0` requires a sign-in or readmission for every return. |

#### `readmit`

Allows an expired device, Connector or isolation node to return once within 24 hours ([ADR-0074](../adr/0074-return-with-an-expired-certificate.md)). Pass exactly one of `-device`, `-connector` or `-isolation-node`.

```bash
opensasectl readmit [-tenant ID] (-device ID | -connector ID | -isolation-node ID)
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier (not used for `-isolation-node`). |
| `-device ID` | | Device identifier. |
| `-connector ID` | | Connector identifier. |
| `-isolation-node ID` | | Isolation node identifier (super-admin only). |

#### `export list`

Lists the log export destinations of a tenant ([ADR-0042](../adr/0042-log-export-siem.md)). `export rm -id ID` deletes one, and `export test -id ID` tests one.

```bash
opensasectl export list [-tenant ID] [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-json` | `false` | Output raw JSON. |

#### `export add`

Adds a log export destination.

```bash
opensasectl export add [-tenant ID] -name NAME -kind syslog|webhook [flags]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-name NAME` | | Name of the destination. |
| `-kind KIND` | | `syslog` (over TLS) or `webhook`. |
| `-streams LIST` | `flows,audit` | What to send: `flows`, `audit` or both. |
| `-address HOST:PORT` | | Syslog server. |
| `-ca-file FILE` | | CA certificate of the syslog server. |
| `-url URL` | | Webhook address. |
| `-authorization-file FILE` | | File (mode `0600`) with the `Authorization` header value for the webhook. |
| `-signing-secret-file FILE` | | File (mode `0600`) with the HMAC signing secret for the webhook. |
| `-disabled` | `false` | Create it turned off. |

#### `categories`

Lists the web categories loaded into the Control Plane from the public UT1 archive ([ADR-0022](../adr/0022-web-categories-ut1.md)).

```bash
opensasectl categories [-json]
```

| Flag | Default | Description |
|---|---|---|
| `-json` | `false` | Output raw JSON. |

#### `inspection-ca`

Downloads the tenant's TLS inspection root CA certificate ([ADR-0018](../adr/0018-tls-inspection.md)) to install as a trusted root on client devices.

```bash
opensasectl inspection-ca [-tenant ID] [-o FILE]
```

| Flag | Default | Description |
|---|---|---|
| `-tenant ID` | `$OPENSASE_TENANT` or `acme` | Tenant identifier. |
| `-o FILE` | *(stdout)* | Path to write the inspection CA PEM file. |

#### `pq-check`

Performs a TLS handshake against the Control Plane or an Edge and prints the negotiated post-quantum key exchange parameters.

```bash
opensasectl pq-check [-edge-id ID]
```

| Flag | Default | Description |
|---|---|---|
| `-edge-id ID` | | Verify the SPIFFE identity of an Edge (`spiffe://opensase/edge/<id>`) instead of the Control Plane. |

#### `store backup`

Performs a consistent live backup of a SQLite Control Plane database ([Backup and restore](../operations/backup.md)).

```bash
opensasectl store backup -db DB_FILE -o OUT_FILE
```

| Flag | Default | Description |
|---|---|---|
| `-db DB_FILE` | | Path to the active SQLite database file. |
| `-o OUT_FILE` | | Destination path for the backup file. |

#### `store restore`

Restores a SQLite database from a backup file after verifying the audit hash chain.

```bash
opensasectl store restore -from BACKUP_FILE -to DB_FILE
```

| Flag | Default | Description |
|---|---|---|
| `-from BACKUP_FILE` | | Path to the backup file. |
| `-to DB_FILE` | | Target database path to create. |

#### `store migrate`

Migrates data from a stopped SQLite database into a target PostgreSQL database ([ADR-0033](../adr/0033-postgresql-and-replicas.md)).

```bash
opensasectl store migrate -from DB_FILE [-to POSTGRES_URL]
```

| Flag | Default | Description |
|---|---|---|
| `-from DB_FILE` | | Source SQLite database file of the stopped Control Plane. |
| `-to POSTGRES_URL` | `$OPENSASE_DB` | Destination `postgres://` connection URL. |

#### `store rotate-kek`

Re-seals every stored secret in the database (CA private keys, local account TOTP seeds, OIDC client secrets, event stream client secrets, SAML service provider private keys, and log export credentials) with a new installation key in one transaction ([ADR-0062](../adr/0062-sealed-secrets-and-admin-guessing-limit.md)). Stop every Control Plane replica first.

```bash
opensasectl store rotate-kek -db DSN -kek OLD_KEY -new-kek NEW_KEY
```

| Flag | Default | Description |
|---|---|---|
| `-db DSN` | | SQLite database file path or `postgres://` URL of the stopped Control Plane. Required. |
| `-kek OLD_KEY` | | Path to the current 32-byte installation key file (`ca-kek.key`). Must exist. Required. |
| `-new-kek NEW_KEY` | | Path to the new 32-byte installation key file (created with mode `0600` if missing). Required. |

---

## `controlplane`

`controlplane` runs the multi-tenant Control Plane service.

### Environment variables

- `OPENSASE_ADMIN_TOKEN`: Required. Secret super-admin token compared in constant time (minimum 16 characters).
- `OPENSASE_DB`: Default database connection string when `-db` is not supplied.
- `OPENSASE_PORTAL_DIR`: Default directory path for the static web admin portal.
- `OPENSASE_ADMIN_AUTH_RATE`: Default for `-admin-auth-rate` (a positive number; anything else stops the start).
- `OPENSASE_OIDC_ALLOW_PRIVATE`: `1` turns `-oidc-allow-private` on.

### Command-line flags

| Flag | Default | Description |
|---|---|---|
| `-listen ADDR` | `:9443` | HTTPS listen address. |
| `-db PATH_OR_URL` | `$OPENSASE_DB` or `controlplane.db` | SQLite database file path, or `postgres://` URL for multi-replica setups ([ADR-0033](../adr/0033-postgresql-and-replicas.md)). |
| `-pki DIR` | `pki` | Directory holding PKI files (`root.crt`, `root.key`, `controlplane.crt`, `controlplane.key`, `snapshot.key`, `edges.json`). |
| `-ca-kek-file PATH` | `<pki>/ca-kek.key` | Path to the 32-byte Key Encryption Key (KEK) used to seal tenant CA keys in the database. Created if missing. Must be identical across all replicas. |
| `-edges PATH` | `<pki>/edges.json` | JSON file containing array of `api.EdgeInfo` structures returned at device enrollment. |
| `-control-url URL` | `https://controlplane:9443` | Control Plane URL returned to client devices during enrollment. |
| `-max-conns N` | `4096` | Maximum number of concurrent network connections. |
| `-flow-retention DUR` | `168h0m0s` (7 days) | Retention window for flow records before automated cleanup. |
| `-flow-rate N` | `1000` | Maximum flow records accepted per device per minute. |
| `-oidc-allow-private` | `false` (`true` when `$OPENSASE_OIDC_ALLOW_PRIVATE` is `1`) | Allow OIDC identity providers on private networks (RFC 1918, RFC 4193, CGNAT) and on the Control Plane host. Link-local and metadata addresses stay refused ([ADR-0031](../adr/0031-portal-oidc-sign-in.md)). |
| `-admin-auth-rate N` | `$OPENSASE_ADMIN_AUTH_RATE` or `20` | Maximum refused admin credentials (Bearer tokens) accepted per source IP per minute; beyond it every admin request from that IP gets `429` with `Retry-After: 60` for the rest of the minute ([ADR-0062](../adr/0062-sealed-secrets-and-admin-guessing-limit.md)). |
| `-categories-file PATH` | | Cached UT1 category archive file (`blacklists.tar.gz`) ([ADR-0022](../adr/0022-web-categories-ut1.md)). |
| `-categories-url URL` | | URL from which to download and refresh the UT1 category archive daily. |
| `-geo-country-url URL` | | Download the DB-IP Country Lite CSV for rules by country and refresh it weekly; `{month}` becomes `YYYY-MM` ([ADR-0044](../adr/0044-geo-asn-criteria.md)). |
| `-geo-asn-url URL` | | The same for the DB-IP ASN Lite CSV. |
| `-nrd-url URL` | `https://www.whoisds.com//whois-database/newly-registered-domains/{file}/nrd` | Daily newly-registered-domains list (`{file}` is base64 of `YYYY-MM-DD.zip`); empty turns it off; downloaded by the leader only and stored as hashes in the database. |
| `-popular-url URL` | `https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz` | Weekly popular-site list for the `unknown` category; empty turns it off; downloaded by the leader only and stored as hashes in the database. |
| `-export-allow-private` | `false` | Allow log export to destinations on private networks ([ADR-0042](../adr/0042-log-export-siem.md)). |
| `-client-release-url URL` | GitHub releases of this project | Address template for client downloads; `{version}` becomes the version ([ADR-0043](../adr/0043-client-updates.md)). |
| `-android-apps LIST` | `$OPENSASE_ANDROID_APPS` | Android apps whose device keys are checked for being in security hardware: `package=SHA-256 of the signing certificate`, comma-separated. Empty: no check. Read [Hardware device keys](../operations/device-keys.md) before you remove it. |
| `-attestation-status-url URL` | `https://android.googleapis.com/attestation/status` | List of revoked attestation certificates, downloaded daily when `-android-apps` is set; empty: only the file. |
| `-attestation-status-file PATH` | | Cached copy of that list, or the list itself without a URL. |
| `-portal-dir PATH` | `$OPENSASE_PORTAL_DIR` | Directory containing the static Flutter web admin portal (`index.html`) served at `/admin/`. |
| `-backup-dir PATH` | | Directory where scheduled SQLite backups (database copy and PKI archive) are written. Empty disables automated backups. |
| `-backup-every DUR` | `24h0m0s` | Interval between scheduled backups. |
| `-backup-keep N` | `7` | Number of scheduled backups to retain. |
| `-ops-listen ADDR` | | Plain HTTP listen address for `/metrics`, `/healthz`, and `/readyz` ([Monitoring](../operations/monitoring.md)). |
| `-debug` | `false` | Enable verbose debug-level logging. |

OpenSASE ships no list data for `-nrd-url` or `-popular-url`: WhoisDS allows commercial use of its free lists but forbids redistribution and the CrUX derived list has no stated licence, so check their terms before using them in production or point the flags at a source you have a licence for.

---

## `edge`

`edge` runs the OpenSASE Edge data plane service. It requires Linux with `CAP_NET_ADMIN` and access to `/dev/net/tun`.

### Command-line flags

| Flag | Default | Description |
|---|---|---|
| `-control-url URL` | `https://controlplane:9443` | Control Plane API endpoint. |
| `-pki DIR` | `pki/edge` | Edge PKI directory containing `root.crt`, `edge.crt`, `edge.key`, and `edge-wg.key`. |
| `-listen ADDR` | `:8443` | HTTPS session-setup listener address. |
| `-wg-port PORT` | `51820` | WireGuard UDP listen port. |
| `-wg-endpoint HOST:PORT` | `edge:51820` | WireGuard endpoint advertised to client devices. |
| `-tun NAME` | `wg0` | TUN network interface name. |
| `-mtu N` | `1280` | Network MTU for the tunnel interface. |
| `-upstream-dns ADDR` | `1.1.1.1:53` | Upstream DNS resolver used for external query resolution. |
| `-rotate DUR` | `10m0s` | WireGuard PSK rotation interval returned to client devices. |
| `-deny-cidrs CIDRS` | | Comma-separated list of destination CIDRs blocked from tunnel traffic, in addition to standard private ranges. |
| `-allow-private` | `false` | Permit tunnel clients to reach RFC 1918, CGNAT, and IPv6 ULA ranges. Link-local, loopback, multicast, and Edge local IPs remain blocked. |
| `-allow-doh` | `false` | Disable the built-in blocking of external DNS-over-HTTPS resolver endpoints. |
| `-ocr URL` | | OCR service endpoint for DLP inspection on images ([ADR-0024](../adr/0024-dlp-legacy-office-ocr.md)), e.g. `http://ocr:8090`. |
| `-icap URL` | | ICAP service URL (`icap://host[:port]/service`) for malware scanning on inspected traffic. Alternative to `-clamd`. |
| `-clamd ADDR` | | ClamAV daemon address (`host:port`) for malware scanning on inspected traffic ([ADR-0020](../adr/0020-malware-scanning.md)). |
| `-inspect-listen ADDR` | `off` | Local listener address for decrypted TLS inspection traffic redirected by kernel iptables/nftables (`off` disables) ([ADR-0018](../adr/0018-tls-inspection.md)). |
| `-inspect-ipv6` | `false` | Also inspect IPv6 web traffic. Only for an Edge with working IPv6 Internet access. |
| `-inspect-upstream-ca FILE` | `$OPENSASE_INSPECT_UPSTREAM_CA` | Extra CA certificates to trust when the Edge verifies the servers of inspected traffic. |
| `-isolation-ports RANGE` | `40000-40999` | UDP ports on the tunnel address for the video of isolated browsers ([ADR-0059](../adr/0059-pixel-streaming-browser-isolation.md)). |
| `-ztna-listen ADDR` | `0.0.0.0:15001` | Local listener address for ZTNA private application traffic redirected from `100.96.0.0/12` (`off` disables). |
| `-ztna-udp-listen ADDR` | `0.0.0.0:15002` | Local listener for UDP private apps ([ADR-0049](../adr/0049-connector-udp.md)); `off` disables. |
| `-broker-listen ADDR` | `:8444` | Inbound mTLS listener port for ZTNA Connectors (`ALPN opensase-broker/1`; `off` disables). |
| `-backbone-listen ADDR` | | Listen address of the link between Edges, for example `:51821` ([ADR-0050](../adr/0050-edge-backbone.md)). Empty disables. |
| `-backbone-tun NAME` | `osbb0` | Interface name of that link. |
| `-ips-queue N` | `0` | NFQUEUE number for intrusion prevention in `prevent` mode ([ADR-0046](../adr/0046-edge-ips.md)). |
| `-ips-detect-queue N` | `1` | NFQUEUE number for `detect` mode; always lets traffic pass when Suricata is down. |
| `-ips-fail-closed` | `false` | Drop traffic in `prevent` mode while Suricata is down, instead of letting it pass. |
| `-ips-eve-socket PATH` | `/run/opensase-ips/eve.sock` | Socket on which Suricata reports alerts. Empty disables IPS. |
| `-tenant ID` | | Scope the Edge exclusively to this tenant (Private Edge, [ADR-0014](../adr/0014-private-edge.md)). Must match Control Plane registration. |
| `-state-dir PATH` | | Directory used to cache the last good Control Plane peer state for offline startup. |
| `-flow-log PATH` | | Path to a local JSONL file where flow records are appended (automatically rotated to `FILE.1` at 64 MiB). |
| `-ops-listen ADDR` | | Plain HTTP listen address for `/metrics`, `/healthz`, and `/readyz` ([Monitoring](../operations/monitoring.md)). |
| `-debug` | `false` | Enable verbose debug-level logging. |

---

## `connector`

`connector` runs next to private apps and connects out to the Edges
([Connector](../components/connector.md)).

| Flag | Default | Description |
|---|---|---|
| `-control URL` | | Control Plane URL, with `#sha256=<fingerprint>` for the first contact. |
| `-key-file FILE` | `$OPENSASE_CONNECTOR_KEY` | File with the provisioning key. Only for the first enrolment. |
| `-state DIR` | `/var/lib/opensase-connector` | Directory for the key and certificate. |
| `-allow-loopback` | `false` | Let apps resolve to loopback addresses. For tests only. |
| `-debug` | `false` | Debug logging. |

## `opensase-client`

`opensase-client` is the client without a user interface. Servers, the
[Workload Gateway](../components/workload-gateway.md) and the
[Branch Connector](../components/branch-connector.md) use it.

| Flag | Default | Description |
|---|---|---|
| `-control URL` | | Control Plane URL, with `#sha256=<fingerprint>` for the first contact. |
| `-enroll` | `false` | Enrol if the state directory has no identity yet. |
| `-key-file FILE` | `$OPENSASE_PROVISIONING_KEY` | File with the provisioning key. `-key` is deprecated, because it is visible in process listings. |
| `-name NAME` | *(hostname)* | Device name. |
| `-ca FILE` | | CA certificate to trust for the enrolment request. |
| `-state DIR` | | State directory. |
| `-routes` | `false` | Set the tunnel address and default routes. Needs `NET_ADMIN`. |
| `-tun NAME` | | Tunnel interface name. |
| `-kill-switch` | `true` | Use the kill switch when the tenant policy permits it. |
| `-transport MODE` | *(saved choice)* | `auto` (UDP, or TLS when UDP is blocked) or `tcp` (always TLS) ([ADR-0056](../adr/0056-wireguard-over-tls-443.md)). |
| `-network TYPE` | `ethernet` | Network type for the policy: `wifi`, `cellular`, `roaming`, `ethernet` or `unknown`. |
| `-gateway LIST` | | Gateway mode: IPv4 subnets whose traffic goes through the tunnel ([ADR-0015](../adr/0015-workload-gateway-mvp.md)). |
| `-gateway-routed` | `false` | Keep the source address of each host instead of hiding it behind the gateway. |
| `-gateway-map LIST` | | Address mapping `LAN=MAPPED` in routed mode ([ADR-0051](../adr/0051-site-address-mapping.md)). |
| `-geneve-listen ADDR` | | GENEVE ingress, for example `:6081`. Needs `-gateway`. |
| `-geneve-cidrs LIST` | | Subnets accepted over GENEVE, within `-gateway`. |
| `-health-listen ADDR` | | HTTP health check address. Needs `-gateway`. |
| `-site NAME` | | Site to join at enrolment ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)). |
| `-site-claim` | `false` | Let `opensase-client site-active` claim the routes of the site, for a standby pair. |
| `-wan LIST` | | Up to 2 Internet lines in order of priority, `iface[=gateway]` ([ADR-0052](../adr/0052-branch-multi-wan.md)). |
| `-status-every DUR` | `30s` | Print the status as JSON at this interval; `0` turns it off. |
| `-renew-now` | `false` | Renew the certificate as soon as the tunnel is up. For tests. |
| `-v` | `false` | Debug logging. |

## `opensased`

`opensased` is the background service of the desktop client. The packages start it for you.

| Flag | Default | Description |
|---|---|---|
| `-state DIR` | | State directory. |
| `-socket PATH` | `/run/opensase/opensased.sock` | Local API socket (Linux). |
| `-group NAME` | | Group that may use the socket (Linux). |
| `-pipe PATH` | `\\.\pipe\opensase` | Local API named pipe (Windows). |
| `-tun NAME` | | Tunnel interface name. |
| `-control URL` | | Default Control Plane URL. |
| `-connect-on-start` | `true` | Connect at start if the device is enrolled. |
| `-v` | `false` | Debug logging. |

## `isolation-node`

`isolation-node` runs the disposable browsers for isolated sites
([Isolation nodes](../operations/isolation-nodes.md)).

| Flag | Default | Description |
|---|---|---|
| `-control-url URL` | | Control Plane URL, with `#sha256=<fingerprint>` for the first contact. |
| `-provisioning-key-file FILE` | `$OPENSASE_ISOLATION_KEY` | File with the provisioning key. Only for the first enrolment. |
| `-state-dir DIR` | `/var/lib/opensase-isolation` | State directory. |
| `-sessions N` | `2` | Sessions at the same time; each needs about 1 vCPU and 1 GB. |
| `-image IMAGE` | | Container image of a session. |
| `-container-cli NAME` | `podman` | `podman` or `docker`. |
| `-runtime NAME` | | OCI runtime; `runsc` (gVisor) is recommended. |
| `-seccomp FILE` | *(the runtime's)* | Seccomp profile for the sessions. |
| `-inspection-roots DIR` | | Fallback directory of `<tenant>.pem` inspection roots. |
| `-debug` | `false` | Debug logging. |

## `ocrd`

`ocrd` reads text in images for data loss prevention
([ADR-0024](../adr/0024-dlp-legacy-office-ocr.md)).

| Flag | Default | Description |
|---|---|---|
| `-listen ADDR` | `:8090` | Listen address. |
| `-langs LIST` | `eng+ita` | Tesseract languages. |
| `-workers N` | `2` | Images read at the same time. |

---

## `opensase` (desktop CLI)

`opensase` controls the background desktop daemon (`opensased` on Linux or `OpenSASE` service on Windows) via its local API ([ADR-0032](../adr/0032-windows-client.md)).

### Global flags

| Flag | Default | Description |
|---|---|---|
| `-socket PATH` | `/run/opensase/opensased.sock` | Path to the local Unix domain socket (Linux / macOS). |
| `-pipe PATH` | `\\.\pipe\opensase` | Path to the local named pipe (Windows). |
| `-json` | `false` | Output responses in structured JSON format. |
| `-timeout DUR` | `15s` | Command execution timeout. |

### Commands

#### `status`

Displays the current daemon connection state, enrolled status, connected Edge, negotiated post-quantum key exchange, and active policy version.

```bash
opensase status
```

#### `connect`

Brings up the secure VPN tunnel through the nearest available Edge.

```bash
opensase connect
```

#### `disconnect`

Brings down the VPN tunnel and restores standard routing.

```bash
opensase disconnect
```

#### `enroll`

Enrolls the client device with the Control Plane. Modifies device certificates and requires elevated root or administrator privileges.

```bash
opensase enroll -control URL [-name NAME] [-key-file FILE | -sso TENANT]
```

| Flag | Default | Description |
|---|---|---|
| `-control URL` | | Control Plane URL including the root CA certificate SHA-256 fingerprint fragment (`#sha256=<hash>`). Required. |
| `-name NAME` | *(hostname)* | Device name registered in the tenant directory. |
| `-key-file FILE` | | Path to file containing the one-time device provisioning key. |
| `-sso TENANT` | | Authenticate via the tenant's configured OIDC identity provider in the browser. |

If neither `-key-file` nor `-sso` is provided, `opensase` checks the `OPENSASE_PROVISIONING_KEY` environment variable or prompts for the key interactively on stdin.

#### `unenroll`

Unenrolls the device, deleting local client certificates and cryptographic keys.

```bash
opensase unenroll [-yes]
```

| Flag | Default | Description |
|---|---|---|
| `-yes` | `false` | Confirm unenrollment without prompting. Required in non-interactive terminals. |

#### `flows`

Displays recent network traffic flows evaluated by the local policy engine.

```bash
opensase flows [-n N]
```

| Flag | Default | Description |
|---|---|---|
| `-n N` | `50` | Maximum number of flow records to display. |

#### `events`

Streams real-time policy engine events from the background daemon.

```bash
opensase events [-f]
```

| Flag | Default | Description |
|---|---|---|
| `-f` | `false` | Follow event stream indefinitely until interrupted. |

#### `version`

Prints the compiled client binary version.

```bash
opensase version
```
