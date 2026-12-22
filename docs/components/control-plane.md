# Control Plane

The Control Plane is where OpenSASE is managed. It serves the [admin portal](admin-portal.md) and
the API, issues certificates, and signs the policy that clients and Edges apply. No user traffic
goes through it.

## What it does

- **Tenants, users and devices.** Users come from the portal, SCIM, or the first sign-in.
- **Sign-in.** OpenID Connect, SAML or local accounts for admins and for enrolling devices.
- **Certificates.** Each tenant has its own certificate authority. Devices, Connectors and Edges get
  short-lived certificates ([ADR-0002](../adr/0002-client-tunnel-wireguard-pq-psk.md)).
- **Policy.** It compiles the tenant policy into one signed snapshot for each device
  ([Policy engine](policy-engine.md)).
- **Decisions** for rules with the action `ask`.
- **Lists.** It downloads web categories, custom blocklists and, if configured, country data.
- **Records.** Activity, security events, user experience and a tamper-evident audit log, with
  export to a SIEM ([Observability](observability.md)).

## Connections

| Peer | Protocol | Direction | For |
|---|---|---|---|
| Admin browser, `opensasectl` | HTTPS | Inbound | Portal and [admin API](../reference/admin-api.md) |
| Clients, Edges, Connectors, isolation nodes | Post-quantum mutual TLS | Inbound | Enrolment, policy and configuration, records |
| Identity provider | HTTPS | Both | Sign-in and SCIM |
| PostgreSQL | TLS | Outbound | Database, if not SQLite |
| SIEM or webhook | Syslog over TLS, HTTPS | Outbound | Log export |

Everything uses one port, `9443` by default. Clients that change nothing keep a request open and get
a new policy as soon as it is there.

## Security

- **Secrets in the database are encrypted** with the installation key: tenant CA keys, OIDC and SAML
  secrets, authenticator seeds and export credentials
  ([ADR-0062](../adr/0062-sealed-secrets-and-admin-guessing-limit.md)). Keep that key safe and
  [back it up](../operations/backup.md).
- **Tenants are separate:** a token of one tenant gets `404` for every other.
- **Guessing is limited:** refused admin tokens, sign-ins and enrolments are counted for each
  address.
- **Audit log:** every change is recorded in a chain of hashes, so later edits are visible.

## Database, replicas and failures

The Control Plane runs on one of two databases (ADR-0033):

| | SQLite (default) | PostgreSQL |
|---|---|---|
| Replicas | one | several, behind one address |
| Select with | `-db /data/controlplane.db` | `OPENSASE_DB=postgres://…` (or `-db`) |
| Fits | Compose, the quick start, one-node installs | Kubernetes with several replicas |

With PostgreSQL every replica mounts the same PKI directory, including `ca-kek.key`, the key
that seals tenant CA keys in the database (`-ca-kek-file`). Replicas coordinate through the
database:

- every write transaction holds a database-wide lock, as on SQLite;
- one replica is the leader and runs retention, snapshot re-signing and audit head logging;
  another takes over within about 15 seconds if it stops;
- long-poll wake-ups reach the other replicas through `NOTIFY`;
- a tenant created on one replica is trusted by the others within 30 seconds.

Moving an existing install: stop the Control Plane, then run
`OPENSASE_DB=postgres://… opensasectl store migrate -from controlplane.db`. The command
copies every table and checks the row counts and the audit chain.

Several Edges (issues #70, #71): list every Edge in `edges.json` (one object per Edge, as
`opensasectl pki init` writes it) and optionally give it a `"priority"` (lower first,
default 0) and a `"backboneEndpoint"` (`host:port` where other Edges reach its backbone
WireGuard and PSK port, ADR-0050; `opensasectl pki init -backbone-endpoint`). Devices fetch
the list from `GET /v1/edges` every hour, so an Edge added later reaches enrolled devices;
`backboneEndpoint` is omitted from device and Connector responses and returned only to other
backbone Edges in `GET /v1/edge/peers` (`backbone` and `locations`). Among Edges of equal
priority a client prefers the one with the lowest connect time, which is usually the nearest
region. Each device keeps the same tunnel addresses on every Edge, so moving between Edges
needs no reconnect: when its Edge stops answering, the client moves to the next one within
about 30 seconds, and it returns to the first one after 5 minutes of stable service there.

Backups (SQLite, issue #67):

- `-backup-dir DIR` writes `controlplane-<time>.db` (an online `VACUUM INTO` copy) and
  `pki-<time>.tar.gz` every `-backup-every` (default 24h). It keeps `-backup-keep` of each
  (default 7). The files are mode 0600 and hold private keys: copy them off the host.
- On demand: `opensasectl store backup -db controlplane.db -o backup.db`.
- Restore: stop the Control Plane, move the old database aside, run
  `opensasectl store restore -from backup.db -to controlplane.db` (it checks that the backup
  opens and that its audit chain verifies), restore the PKI directory from the archive with
  the same time, then start.
- PostgreSQL: back up with `pg_dump` and the PKI directory.

Failure modes:

- **Database outage**: devices, Edges and Connectors keep working on their cached signed
  Policy Snapshots; enrolment, policy changes and flow uploads fail until it returns.
- **A replica stops** (PostgreSQL): the others keep serving; leadership moves within about
  15 seconds.
- **Tenant CA key compromise**: revoke the affected devices, rotate the tenant CA, re-enrol.

## SAML sign-in

Tenants can authenticate Admin Portal administrators and enroll devices through a SAML 2.0 Identity Provider (ADR-0047) instead of OIDC.

### IdP setup steps
1. Configure SAML for the tenant via `PUT /v1/admin/tenants/{t}/saml`, `opensasectl saml set`, or the Admin Portal (**Single sign-on > SAML**), providing either an HTTPS IdP metadata URL (fetched from public addresses only, max 1 MiB, 10 s timeout) or pasted `EntityDescriptor` XML, the assertion attribute carrying group memberships (`groupAttribute`), and the `groupRoles` mapping (`admin`, `policy-editor`, `viewer`).
2. On first configuration the Control Plane generates a per-tenant RSA-3072 Service Provider (SP) key pair and 10-year self-signed certificate (`CN=opensase-sp-<tenant>`), which is preserved across subsequent updates.
3. Register OpenSASE in your IdP using the read-only SP values returned by `GET /v1/admin/tenants/{t}/saml` (or import the metadata XML directly):
   - **Entity ID**: `<public base URL>/v1/auth/saml/<tenant>/metadata`
   - **ACS URL** (HTTP-POST binding): `<public base URL>/v1/auth/saml/<tenant>/acs`
   - **Metadata URL**: `<public base URL>/v1/auth/saml/<tenant>/metadata` (`application/samlmetadata+xml`)
   - **NameID**: send a non-empty `NameID` (unspecified format requested) and/or a `mail`/`email` attribute (`mail`, `email`, `emailAddress`, `urn:oid:0.9.2342.19200300.100.1.3`, or WS-Federation `emailaddress`). Device enrollment requires an email address.
   - **Group attribute**: emit user group memberships in the attribute named by `groupAttribute`.

### Strict verification checks
- **SP-initiated only**: every `AuthnRequest` is signed with RSA-SHA256 (HTTP-Redirect binding) and recorded in `saml_requests` for 10 minutes with an opaque `RelayState` equal to the request ID.
- **Single-use request correlation**: `POST /v1/auth/saml/{tenant}/acs` caps request bodies at 256 KiB, atomically consumes the pending request (`TakeSAMLRequest`), requires the tenant to match, and requires `InResponseTo` on both the Response and bearer `SubjectConfirmationData` to match that exact request ID.
- **Signature and algorithm enforcement**: either the Response or the Assertion (or both) must carry a valid XML signature verified against the IdP signing certificate pinned in the stored metadata. SHA-1 signatures and SHA-1 digests (`rsa-sha1`, `ecdsa-sha1`, `dsa-sha1`, `hmac-sha1`, `sha1`) are refused. XML encryption to the SP RSA key is supported for encrypted assertions.
- **Audience, destination and clock skew**: `Destination` and bearer `Recipient` must match the tenant's ACS URL, `AudienceRestriction` must contain the tenant's Entity ID, and assertion timestamps (`IssueInstant`, `Conditions.{NotBefore,NotOnOrAfter}`, bearer `SubjectConfirmationData.{NotBefore,NotOnOrAfter}`) are enforced within a 2-minute clock skew window.
- **Fail-closed responses**: any verification error returns HTTP 403 with a generic message; detailed reasons are logged without assertion contents. Accepted logins record `AuthnInstant` in the admin audit log.

### OIDC/SAML exclusivity
A tenant uses either OIDC or SAML, not both. Configuring SAML while OIDC is present (or OIDC while SAML is present) fails with HTTP `409 Conflict` until the existing configuration is deleted.

### Device enrollment via SAML
Device enrollment supports `GET /v1/enroll/saml/{tenant}/start?return_to=...&state=...` with the same loopback/app `return_to` validation as OIDC enrollment. When a tenant uses SAML, both `/v1/auth/oidc/{tenant}/login` (used by the Admin Portal SSO button) and `/v1/enroll/oidc/{tenant}/start` (used by desktop and mobile clients) automatically redirect to the corresponding SAML start endpoint. On successful assertion verification, the Control Plane upserts the user, refreshes their groups, mints a single-use 5-minute provisioning key, audits `saml.enroll` with `AuthnInstant`, and redirects to `return_to`.

### Non-goals
- **No IdP-initiated SSO**: unsolicited assertions without a matching pending `InResponseTo` are always refused.
- **No Single Logout (SLO)**: admin tokens expire after 1 hour and can be revoked individually; no SAML SLO endpoint is exposed.
