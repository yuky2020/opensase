# Admin and device API reference

This page documents every HTTP API endpoint exposed by the OpenSASE Control Plane and Edge services,
derived from `internal/controlplane/server.go`, `internal/controlplane/scim.go`, and `pkg/api/types.go`.
Wire type names refer to the Go types in `pkg/api/types.go` unless noted otherwise.

## Authentication and transport

### Transport security

- **TLS version:** TLS 1.3 only.
- **Key exchange:** Restricted to post-quantum hybrid `X25519MLKEM768` ([ADR-0002](../adr/0002-client-tunnel-wireguard-pq-psk.md)).
- **Identity validation:** Clients verify server certificates by checking the SPIFFE ID in the Subject Alternative Name:
  - Control Plane: `spiffe://opensase/controlplane`
  - Edge: `spiffe://opensase/edge/<EdgeInfo.ID>`
- **Trust bootstrap:** Devices pin the SHA-256 fingerprint of the provider root CA certificate provided in the control URL fragment (`#sha256=<hex>`).

### Administrative authentication

Administrative endpoints under `/v1/admin/` require a Bearer token in the HTTP `Authorization` header:

```http
Authorization: Bearer <admin-token>
```

Administrative tokens operate under two distinct scopes:

1. **Super-admin:**
   - Configured via the `OPENSASE_ADMIN_TOKEN` environment variable on the Control Plane.
   - Grants global administrative access across all tenants, tenant provisioning, Edge registration, deployment status, and global audit verification.
2. **Tenant admin tokens:**
   - Created per tenant with the `osa_` prefix ([ADR-0016](../adr/0016-tenant-admin-tokens.md), [ADR-0027](../adr/0027-tenant-roles.md)).
   - Strictly scoped to a single tenant; attempts to access other tenants return `404 Not Found`.
   - Access to super-admin routes returns `403 Forbidden`.
   - Enforced per `roleAllows` in `internal/controlplane/admin.go` under three permission roles:
     - `admin`: Full administrative control over all tenant-level resources.
     - `policy-editor`: Read access to tenant resources (including `POST /v1/admin/tenants/{t}/policy-test`), plus permission to update (`PUT /v1/admin/tenants/{t}/policy`), restore (`POST /v1/admin/tenants/{t}/policy/versions/{v}/restore`), confirm (`POST /v1/admin/tenants/{t}/policy/versions/{v}/confirm`), and revert (`POST /v1/admin/tenants/{t}/policy/versions/{v}/revert`) the tenant policy.
     - `viewer`: Read-only (`GET` and `HEAD`) access to tenant resources, plus `POST /v1/admin/tenants/{t}/policy-test`.

3. **Local user sessions:**
   - A local user who signs in with password and authenticator code (`POST /v1/auth/local/{tenant}/login`) gets a 1-hour `osa_` token tied to the local account ([ADR-0061](../adr/0061-local-users.md)).
   - On every request the Control Plane loads the account again and uses its current portal role; the token stops working when the account is disabled, deleted, reset, deactivated by SCIM, left without a portal role, or used from a network or country outside its limits.

**Admin credential guessing limit:** After 20 refused Bearer credentials in one minute from a source IP (an IPv6 source counts as its /64) (`-admin-auth-rate` or `OPENSASE_ADMIN_AUTH_RATE`, default `20`), every request to `/v1/admin/` from that address returns `429 Too Many Requests` with `Retry-After: 60` until the minute ends, including requests with a valid token, so a guess cannot be confirmed ([ADR-0062](../adr/0062-sealed-secrets-and-admin-guessing-limit.md)). Requests without a credential do not count towards the limit.

**Admin audit logging:** Every request under `/v1/admin/` whose HTTP method is not `GET` or `HEAD` (`POST`, `PUT`, `DELETE`) is recorded in the hash-chained admin audit log (`auditAdmin` in `internal/controlplane/admin.go`) with its actor, tenant, method, path, and HTTP status, regardless of outcome ([ADR-0028](../adr/0028-audit-hash-chain.md)).

### Client, Edge, Connector, and SCIM authentication

- **Device certificates (mTLS):** Issued during enrollment (`POST /v1/enroll`), valid for 24 hours, and renewed at 50% of their lifetime.
- **Edge certificates (mTLS):** Issued during PKI setup (`spiffe://opensase/edge/<id>`), validated against the Control Plane Edge registry.
- **Connector certificates (mTLS):** Issued during connector enrollment (`spiffe://opensase/tenant/<t>/connector/<id>`), valid for 24 hours.
- **SCIM bearer tokens:** Issued per tenant with the `osscim_` prefix via `POST /v1/admin/tenants/{t}/scim-token` and sent as `Authorization: Bearer <scim-token>` to `/scim/v2/{tenant}/...`.

---

## Device and client endpoints

These endpoints handle device enrollment, OIDC sign-in, policy snapshot distribution, posture reporting, mesh discovery, cloud decisions, and flow logging.

| Method | Path | Caller | Request -> Response | Purpose |
|---|---|---|---|---|
| `POST` | `/v1/enroll` | Public | `EnrollRequest` -> `EnrollResponse` | Enrolls a device with a provisioning key and CSR, returning its certificate chain, trust bundle, Edges, and snapshot signing keys. |
| `GET` | `/v1/pki/ca` | Public | None -> `PKIBundle` | Exports the public PEM certificate bundle of tenant CAs and snapshot signing public keys. |
| `GET` | `/v1/enroll/oidc/{tenant}/start?return_to=&state=` | Public | Query `return_to`, `state` -> `302 Found` | Starts OIDC sign-in for device enrollment with a loopback or `opensase://enroll` return URL and redirects to the tenant identity provider. |
| `GET` | `/v1/auth/oidc/{tenant}/login` | Public | None -> `302 Found` | Redirects the browser to the tenant identity provider authorization URL for admin portal sign-in ([ADR-0031](../adr/0031-portal-oidc-sign-in.md)). |
| `GET` | `/v1/auth/oidc/callback?state=&code=` | Public | Query `state`, `code` -> `303 See Other` | Exchanges the OIDC authorization code and redirects either to the portal with a 1-hour tenant admin token or to the device enrollment `return_to` URL with a 5-minute single-use provisioning key. |
| `GET` | `/v1/snapshot` | Device certificate | None (`If-None-Match`, optional `?wait=`) -> `policy.Envelope` or `304` | Fetches or long-polls (up to 60 s) for the device's compiled and signed policy snapshot with `ETag` caching. |
| `POST` | `/v1/renew` | Device certificate (incl. superseded cert on retry) | `RenewRequest` -> `RenewResponse` | Renews the 24-hour device certificate using a CSR for a newly generated ECDSA P-256 key. |
| `GET` | `/v1/self/rules` | Device certificate | None -> `UserRules` | Retrieves the unmerged user-defined firewall rules and per-app policies stored on the Control Plane. |
| `PUT` | `/v1/self/rules` | Device certificate | `UserRules` -> `policy.Envelope` | Replaces the user's personal rule layer and recompiles snapshots for all of that user's devices; returns `403` if disabled by tenant policy. |
| `GET` | `/v1/edges` | Device certificate | None -> `DeviceEdges` | Retrieves the list of Edges the device may use, ordered by priority. |
| `POST` | `/v1/mesh/candidates` | Device certificate | `MeshCandidatesRequest` -> `204 No Content` | Reports the device's mesh WireGuard public key, mesh UDP listening port, and private LAN endpoint candidates for direct-link discovery ([ADR-0034](../adr/0034-device-mesh.md)). |
| `GET` | `/v1/mesh/peers` | Device certificate | None -> `MeshPeersResponse` | Lists same-tenant devices the caller may establish direct mesh links with, including their authenticated certificate serials and candidates; empty when `mesh.directLinks` is disabled ([ADR-0034](../adr/0034-device-mesh.md)). |
| `POST` | `/v1/posture` | Device certificate | `Posture` -> `204 No Content` | Reports advisory device posture and recompiles the device snapshot when compliance status changes ([ADR-0035](../adr/0035-device-posture.md)). |
| `POST` | `/v1/decide` | Device certificate, or Edge certificate with `?device=<id>` | `DecideRequest` -> `DecideResponse` | Evaluates a flow against the device snapshot and resolves `"ask"` verdicts using the tenant's cloud-only decision lists. |
| `POST` | `/v1/flows` | Device certificate or Edge certificate | `FlowBatch` -> `202 Accepted` | Submits a batch of logged flow records (and, from devices, digital experience probes) for tenant activity logs and experience summaries. |

---

## Edge session endpoints

These endpoints run on the Edge session-setup listener (`:8443`) and manage WireGuard tunnel establishment ([ADR-0002](../adr/0002-client-tunnel-wireguard-pq-psk.md)).

| Method | Path | Caller | Request -> Response | Purpose |
|---|---|---|---|---|
| `POST` | `/v1/session` | Device certificate | `SessionRequest` -> `SessionResponse` | Establishes or rotates a WireGuard session, allocates tunnel IP addresses, and derives the post-quantum PSK. |
| `GET` | `/v1/session/{sessionId}` | Device certificate | None -> `204 No Content` or `404 Not Found` | Verifies whether the specified session identifier is actively live on this Edge. |

---

## Edge coordination endpoints

These endpoints run on the Control Plane and are called by registered, non-revoked Edges using mTLS Edge certificates.

| Method | Path | Caller | Request -> Response | Purpose |
|---|---|---|---|---|
| `GET` | `/v1/edge/peers` | Edge certificate | None -> `EdgePeers` | Synchronizes active device snapshots, routes, tunnel offsets, DNS names, and enrolled Connectors; Private Edges receive only their own tenant. |
| `POST` | `/v1/edge/sessions` | Edge certificate | `EdgeSessions` -> `204 No Content` | Reports live device sessions, live Connector broker connections, and Edge-observed device outer UDP endpoints every 10 seconds. |
| `POST` | `/v1/edge/inspection-ca` | Edge certificate | `InspectionCARequest` -> `InspectionCAResponse` | Signs a 7-day TLS inspection intermediate CA from the Edge's CSR for a tenant it serves that has `web.inspect` enabled ([ADR-0018](../adr/0018-tls-inspection.md)). |
| `GET` | `/v1/edge/categories?names=a,b` | Edge certificate | Query `names` (`If-None-Match`) -> binary (`application/octet-stream`) or `304` | Downloads compiled binary web category and blocklist data (`pkg/categories` wire format) for 1 to 256 requested category names ([ADR-0022](../adr/0022-web-categories-ut1.md)). |
| `GET` | `/v1/edge/dlp-datasets?tenant=T&names=a,b` | Edge certificate | Query `tenant`, `names` -> `EdgeDatasets` | Downloads the HMAC keys and sorted 64-bit keyed hashes for 1 to 64 tenant exact data match DLP datasets ([ADR-0029](../adr/0029-dlp-exact-data-match.md)). |

---

## Connector endpoints

These endpoints manage private application Connectors on the Control Plane and the reverse HTTP/2 broker channel on the Edge ([ADR-0013](../adr/0013-ztna-connector.md)).

| Method | Path | Caller | Request -> Response | Purpose |
|---|---|---|---|---|
| `POST` | `/v1/connector/enroll` | Public | `ConnectorEnrollRequest` -> `ConnectorEnrollResponse` | Enrolls a Connector using a one-time `osc_` provisioning key and CSR, returning its identity certificate and trust bundle. |
| `GET` | `/v1/connector/config` | Connector certificate | None (`If-None-Match`, optional `?wait=`) -> `ConnectorConfig` or `304` | Fetches or long-polls (up to 60 s) for assigned Edges and private application routing configuration. |
| `POST` | `/v1/connector/renew` | Connector certificate (incl. superseded cert on retry) | `RenewRequest` -> `RenewResponse` | Renews the 24-hour Connector certificate using a CSR for a newly generated ECDSA P-256 key. |
| `POST` | `/v1/dial` | Edge (over reverse HTTP/2 broker channel) | Headers `X-Opensase-Target`, `X-Opensase-App`, `X-Opensase-Device` + TCP stream -> `200 OK` + TCP stream | Proxies a brokered TCP connection from an Edge through a Connector to an authorized private application. |

---

## SCIM 2.0 provisioning endpoints

These endpoints implement SCIM 2.0 (RFC 7643 and RFC 7644) under `/scim/v2/{tenant}` for identity provider user and group synchronization. All requests and responses use `application/scim+json` with RFC 7643/7644 SCIM JSON payloads (defined internally in `internal/controlplane/scim.go`, not in `pkg/api/types.go`).

| Method | Path | Caller | Request -> Response | Purpose |
|---|---|---|---|---|
| `GET` | `/scim/v2/{tenant}/Users` | SCIM token | Query `filter` (`userName eq` or `externalId eq`), `startIndex`, `count` -> SCIM `ListResponse` of `User` | Lists or filters tenant users with 1-based pagination. |
| `POST` | `/scim/v2/{tenant}/Users` | SCIM token | SCIM `User` -> `201 Created`, SCIM `User` | Creates a new tenant user provisioned by the identity provider. |
| `GET` | `/scim/v2/{tenant}/Users/{id}` | SCIM token | None -> SCIM `User` | Retrieves a single tenant user by ID. |
| `PUT` | `/scim/v2/{tenant}/Users/{id}` | SCIM token | SCIM `User` -> SCIM `User` | Replaces a user's attributes and immediately revokes all their devices if `active` is `false`. |
| `PATCH` | `/scim/v2/{tenant}/Users/{id}` | SCIM token | SCIM `PatchOp` -> SCIM `User` | Partially updates a user (`active`, `userName`, `displayName`, `externalId`) and revokes all their devices if deactivated. |
| `DELETE` | `/scim/v2/{tenant}/Users/{id}` | SCIM token | None -> `204 No Content` | Permanently erases the user and all associated devices, flows, experience samples, and personal rules ([ADR-0036](../adr/0036-user-data-export-and-erasure.md)). |
| `GET` | `/scim/v2/{tenant}/Groups` | SCIM token | Query `filter` (`displayName eq`), `startIndex`, `count` -> SCIM `ListResponse` of `Group` | Lists or filters tenant groups with 1-based pagination. |
| `POST` | `/scim/v2/{tenant}/Groups` | SCIM token | SCIM `Group` -> `201 Created`, SCIM `Group` | Creates a tenant group and recompiles policy snapshots for its members. |
| `GET` | `/scim/v2/{tenant}/Groups/{id}` | SCIM token | None -> SCIM `Group` | Retrieves a single tenant group and its member IDs. |
| `PUT` | `/scim/v2/{tenant}/Groups/{id}` | SCIM token | SCIM `Group` -> SCIM `Group` | Replaces a group's display name and membership, recompiling policy snapshots for affected members. |
| `PATCH` | `/scim/v2/{tenant}/Groups/{id}` | SCIM token | SCIM `PatchOp` -> SCIM `Group` | Updates a group's display name or membership (`add`, `remove`, `replace`) and recompiles policy snapshots for affected members. |
| `DELETE` | `/scim/v2/{tenant}/Groups/{id}` | SCIM token | None -> `204 No Content` | Deletes a tenant group and recompiles policy snapshots for its former members. |

---

## Admin endpoints: global and infrastructure

These endpoints require Bearer authentication under `/v1/admin/`. Routes marked **Any admin** accept both the super-admin token and any tenant admin role (`admin`, `policy-editor`, `viewer`).

| Method | Path | Caller | Request -> Response | Audited | Purpose |
|---|---|---|---|---|---|
| `GET` | `/v1/admin/whoami` | Any admin | None -> `AdminIdentity` | No | Returns the authenticated caller's scope (`super` or `tenant`), tenant ID, token ID, and tenant role. |
| `GET` | `/v1/admin/info` | Any admin | None -> `AdminInfo` | No | Returns the pinned Control Plane URL (with `#sha256=` root fingerprint), root SHA-256, build version, and feature list. |
| `GET` | `/v1/admin/saas/catalog` | Any admin | None -> `[]SaaSApp` | No | Lists built-in SaaS applications and domain definitions ([ADR-0017](../adr/0017-web-saas-control-sni.md)). |
| `GET` | `/v1/admin/categories` | Any admin | None -> `CategoryCatalog` | No | Lists loaded web categories, licence metadata, and domain/URL counts from the UT1 catalog ([ADR-0022](../adr/0022-web-categories-ut1.md)). |
| `GET` | `/v1/admin/blocklists` | Any admin | None -> `[]BuiltinBlocklist` | No | Lists available built-in threat intelligence blocklists that tenant policies can enable by ID. |
| `GET` | `/v1/admin/tenants` | Any admin | None -> `[]AdminTenant` | No | Lists tenants; super-admins see all tenants and tenant admins see only their own. |
| `POST` | `/v1/admin/tenants` | Super-admin | `AdminTenant` -> `201 Created`, `AdminTenant` | Yes | Creates a new tenant and initializes its dedicated certificate authority. |
| `GET` | `/v1/admin/edges` | Super-admin | None -> `[]AdminEdge` | No | Lists all registered public and private Edges. |
| `POST` | `/v1/admin/edges` | Super-admin | `AdminEdge` -> `201 Created`, `AdminEdge` | Yes | Registers an Edge identifier; setting `tenantId` binds it as a Private Edge ([ADR-0014](../adr/0014-private-edge.md)). |
| `POST` | `/v1/admin/edges/{e}/revoke` | Super-admin | None -> `204 No Content` | Yes | Revokes an Edge registration so its certificate is rejected on all Control Plane routes. |
| `GET` | `/v1/admin/audit` | Super-admin | Query `?limit=&tenant=` -> `[]AuditEntry` | No | Queries administrative audit log entries across all tenants (or filtered to one tenant), newest first. |
| `GET` | `/v1/admin/audit/verify` | Super-admin | Query optional `?id=&hash=` -> `AuditVerification` | No | Recomputes and verifies cryptographic integrity of the admin audit hash chain, optionally checking a pinned entry hash ([ADR-0028](../adr/0028-audit-hash-chain.md)). |
| `GET` | `/v1/admin/status` | Super-admin | None -> `AdminStatus` | No | Reports deployment health, reporting Edges, enrolled/online devices and Connectors, certificate expirations, audit chain status, and leadership. |

---

## Admin endpoints: tenant management

These endpoints administer resources within a specific tenant (`/v1/admin/tenants/{t}/...`).
They are accessible to the super-admin and to tenant admin tokens matching `{t}`, subject to the minimum role enforced by `roleAllows` in `internal/controlplane/admin.go`.

| Method | Path | Minimum role | Request -> Response | Audited | Purpose |
|---|---|---|---|---|---|
| `GET` | `/v1/admin/tenants/{t}/users` | `viewer` | None -> `[]AdminUser` | No | Lists users registered in the tenant directory. |
| `POST` | `/v1/admin/tenants/{t}/users` | `admin` | `AdminUser` -> `201 Created`, `AdminUser` | Yes | Adds a new user to the tenant directory. |
| `POST` | `/v1/admin/tenants/{t}/users/{u}/export` | `admin` | None -> `UserExport` | Yes | Exports all data the Control Plane stores about one user for a data subject access request ([ADR-0036](../adr/0036-user-data-export-and-erasure.md)). |
| `DELETE` | `/v1/admin/tenants/{t}/users/{u}` | `admin` | None -> `UserErased` | Yes | Permanently erases a user along with their devices, flows, experience samples, posture, routes, provisioning keys, and personal rules ([ADR-0036](../adr/0036-user-data-export-and-erasure.md)). |
| `GET` | `/v1/admin/tenants/{t}/local-users` | `admin` | None -> `[]LocalUser` | No | Lists the tenant's local accounts with their state (`setup-pending`, `active`, `locked`, `disabled`); never returns secrets ([ADR-0061](../adr/0061-local-users.md)). |
| `POST` | `/v1/admin/tenants/{t}/local-users` | `admin` | `LocalUserRequest` -> `201 Created`, `LocalUserSetup` | Yes | Creates a local account (reusing a directory user with the same email) and returns its one-time setup link, valid 72 hours and shown only in this reply. |
| `GET` | `/v1/admin/tenants/{t}/local-users/{id}` | `admin` | None -> `LocalUser` | No | Returns one local account. |
| `PUT` | `/v1/admin/tenants/{t}/local-users/{id}` | `admin` | `LocalUserRequest` -> `LocalUser` | Yes | Changes portal role, device enrolment, allowed networks and countries, or disables the account; the email is kept. Open portal sessions use the new values on their next request. |
| `DELETE` | `/v1/admin/tenants/{t}/local-users/{id}` | `admin` | None -> `204 No Content` | Yes | Deletes the local account and signs out its portal sessions; the directory user and its devices stay. |
| `POST` | `/v1/admin/tenants/{t}/local-users/{id}/sign-out` | `admin` | None -> `204` | Yes | Ends every portal session of the user. The password, the authenticator and the enrolled devices stay. |
| `POST` | `/v1/admin/tenants/{t}/local-users/{id}/reset` | `admin` | None -> `LocalUserSetup` | Yes | Clears the password and authenticator seed, signs out the user's portal sessions, and returns a new one-time setup link. |
| `POST` | `/v1/admin/tenants/{t}/provisioning-keys` | `admin` | `ProvisioningKeyRequest` -> `201 Created`, `ProvisioningKey` | Yes | Generates a single- or multi-use device provisioning key (`osk_`) for a user. |
| `POST` | `/v1/admin/tenants/{t}/scim-token` | `admin` | None -> `201 Created`, `{"token", "baseUrl"}` | Yes | Creates or replaces the tenant's SCIM 2.0 bearer token (`osscim_`), shown once alongside the tenant SCIM base URL. |
| `GET` | `/v1/admin/tenants/{t}/policy` | `viewer` | None -> `TenantPolicy` | No | Retrieves the active tenant security policy JSON and sets an `ETag` validator. |
| `PUT` | `/v1/admin/tenants/{t}/policy?note=&confirmWithin=` | `policy-editor` | `TenantPolicy` (optional `If-Match`, optional `?note=`, `?confirmWithin=`) -> `204 No Content` | Yes | Replaces the tenant policy (returning `412` on a stale `If-Match` or `409` while another change waits), records a history version with the optional note, optionally waits `60` to `3600` seconds for confirmation, and recompiles snapshots for all tenant devices ([ADR-0071](../adr/0071-policy-history.md), [ADR-0072](../adr/0072-confirm-policy-changes.md)). |
| `GET` | `/v1/admin/tenants/{t}/policy/pending` | `viewer` | None -> `PolicyPending` | No | Returns the policy change waiting for confirmation (`version: 0` if none waits) ([ADR-0072](../adr/0072-confirm-policy-changes.md)). |
| `POST` | `/v1/admin/tenants/{t}/policy/versions/{v}/confirm` | `policy-editor` | None -> `204 No Content` | Yes | Confirms waiting policy version `v` so it is not undone; returns `409` if version `v` does not wait ([ADR-0072](../adr/0072-confirm-policy-changes.md)). |
| `POST` | `/v1/admin/tenants/{t}/policy/versions/{v}/revert` | `policy-editor` | None -> `PolicyVersion` | Yes | Undoes waiting policy version `v` now, writing the previous policy as a new `revert` version without re-validation and recompiling snapshots; returns `409` if version `v` does not wait ([ADR-0072](../adr/0072-confirm-policy-changes.md)). |
| `GET` | `/v1/admin/tenants/{t}/policy/versions?before=&limit=` | `viewer` | Query `before`, `limit` (`1` to `200`, default `50`) -> `PolicyVersions` | No | Lists kept policy versions for the tenant, newest first ([ADR-0071](../adr/0071-policy-history.md)). |
| `GET` | `/v1/admin/tenants/{t}/policy/diff?from=&to=` | `viewer` | Query `from`, `to` -> `PolicyDiff` | No | Compares two kept policy versions on the server by element ID, hiding web header values and blocklist URL credentials/queries; returns `404` if missing or `410` if erased ([ADR-0071](../adr/0071-policy-history.md)). |
| `POST` | `/v1/admin/tenants/{t}/policy/versions/{v}/restore` | `policy-editor` | `PolicyRestore` (optional `If-Match`, optional `confirmWithin`) -> `PolicyVersion` | Yes | Re-validates and saves an earlier policy version as a new version (optionally waiting `60` to `3600` seconds for confirmation) and recompiles snapshots; returns `400` if no longer valid, `404` if missing, `409` while another change waits, `410` if erased, or `412` on a stale `If-Match` ([ADR-0071](../adr/0071-policy-history.md), [ADR-0072](../adr/0072-confirm-policy-changes.md)). |
| `POST` | `/v1/admin/tenants/{t}/policy-test` | `viewer` | `PolicyTestRequest` -> `PolicyTestResult` | Yes | Evaluates a sample flow against a device's saved signed snapshot (in device or Edge mode) and resolves `"ask"` via the cloud layer without sending traffic, evaluating web rules (URL and category rules), or storing a flow record. `flow.dstIp` is optional when `flow.domain` is set (rules by address, country, or ASN are then not considered because the Control Plane does not resolve the name). For allowed flows not going to a private app, the response includes `exit` (`ruleId` when a forwarding rule matched, `via` with `kind` `edge`, `connector`, or `site` plus `connectorGroup` or `site`, `fallback` `block` or `edge`, and `available` from Edge reports up to 2 minutes old; when `false`, the exit is not usable now because no connector is online, the connector is too old, the site setting is off, or the flow is ping, and the fallback applies). |
| `GET` | `/v1/admin/tenants/{t}/devices` | `viewer` | None -> `[]AdminDevice` (`internal/controlplane`) | No | Lists all enrolled client devices belonging to the tenant, including revoked devices. |
| `GET` | `/v1/admin/tenants/{t}/devices/{d}/posture` | `viewer` | None -> `DevicePosture` | No | Returns the latest self-reported posture and failing compliance checks for a device, or `404` if none has been reported ([ADR-0035](../adr/0035-device-posture.md)). |
| `POST` | `/v1/admin/tenants/{t}/devices/{d}/revoke` | `admin` | None -> `204 No Content` | Yes | Revokes a device certificate so the Control Plane and Edges reject it and drop active tunnel sessions. |
| `GET` | `/v1/admin/tenants/{t}/devices/{d}/routes` | `viewer` | None -> `DeviceRoutes` | No | Retrieves authorized routed CIDRs for a Workload Gateway device ([ADR-0015](../adr/0015-workload-gateway-mvp.md)). |
| `PUT` | `/v1/admin/tenants/{t}/devices/{d}/routes` | `admin` | `DeviceRoutes` -> `DeviceRoutes` | Yes | Sets authorized routed CIDRs for a Workload Gateway device ([ADR-0015](../adr/0015-workload-gateway-mvp.md)). |
| `GET` | `/v1/admin/tenants/{t}/flows` | `viewer` | Query `?limit=` -> `FlowBatch` | No | Queries recent flow records and policy decisions for the tenant. |
| `GET` | `/v1/admin/tenants/{t}/experience` | `viewer` | Query `?since=&device=` -> `[]ExperienceSummary` | No | Returns aggregated digital experience metrics (RTT p50/p95, packet loss, DNS p50) per device and Edge since the given Unix timestamp (default 24 hours ago, clamped to 30 days). |
| `GET` | `/v1/admin/tenants/{t}/connectors` | `viewer` | None -> `[]AdminConnector` | No | Lists all ZTNA Connectors configured for the tenant, including revoked ones. |
| `POST` | `/v1/admin/tenants/{t}/connectors` | `admin` | `AdminConnectorRequest` -> `201 Created`, `AdminConnectorCreated` | Yes | Creates a new Connector and returns a single-use `osc_` provisioning key valid for 24 hours. |
| `POST` | `/v1/admin/tenants/{t}/connectors/{c}/revoke` | `admin` | None -> `204 No Content` | Yes | Revokes a Connector registration so its certificate is rejected and Edges drop its broker channel. |
| `GET` | `/v1/admin/tenants/{t}/admin-tokens` | `viewer` | None -> `[]AdminToken` | No | Lists scoped admin tokens created for the tenant without their secrets. |
| `POST` | `/v1/admin/tenants/{t}/admin-tokens` | `admin` | `AdminTokenRequest` -> `201 Created`, `AdminTokenCreated` | Yes | Creates a new scoped tenant admin token (`osa_`) with role `admin`, `policy-editor`, or `viewer` (secret shown once). |
| `POST` | `/v1/admin/tenants/{t}/admin-tokens/{id}/revoke` | `admin` | None -> `204 No Content` | Yes | Revokes a tenant admin token so it can no longer authenticate. |
| `GET` | `/v1/admin/tenants/{t}/audit` | `viewer` | Query `?limit=` -> `[]AuditEntry` | No | Retrieves administrative audit log entries for the tenant, newest first. |
| `GET` | `/v1/admin/tenants/{t}/inspection-ca` | `viewer` | None -> PEM (`application/x-pem-file`) | No | Downloads the tenant TLS inspection root CA certificate in PEM format for installation on devices ([ADR-0018](../adr/0018-tls-inspection.md)). |
| `GET` | `/v1/admin/tenants/{t}/dlp-datasets` | `viewer` | None -> `[]DLPDataset` | No | Lists exact data match DLP datasets configured for the tenant ([ADR-0029](../adr/0029-dlp-exact-data-match.md)). |
| `PUT` | `/v1/admin/tenants/{t}/dlp-datasets/{name}` | `admin` | `DLPDatasetRequest` -> `DLPDataset` | Yes | Uploads values, records, or documents for exact data match DLP inspection, keeping only keyed hashes ([ADR-0029](../adr/0029-dlp-exact-data-match.md)). |
| `DELETE` | `/v1/admin/tenants/{t}/dlp-datasets/{name}` | `admin` | None -> `204 No Content` | Yes | Deletes a DLP exact data match dataset. |
| `GET` | `/v1/admin/tenants/{t}/oidc` | `viewer` | None -> `TenantOIDC` | No | Retrieves the tenant OIDC identity provider configuration and group-to-role mappings, omitting `clientSecret` ([ADR-0031](../adr/0031-portal-oidc-sign-in.md)). |
| `PUT` | `/v1/admin/tenants/{t}/oidc` | `admin` | `TenantOIDC` -> `TenantOIDC` | Yes | Configures or updates the tenant OIDC identity provider and group-to-role mappings. |
| `DELETE` | `/v1/admin/tenants/{t}/oidc` | `admin` | None -> `204 No Content` | Yes | Deletes the tenant OIDC identity provider configuration. |
| `GET` | `/v1/admin/tenants/{t}/signals` | `viewer` | None -> `SignalStream` | No | Retrieves the tenant event stream configuration and poll status, omitting `clientSecret` (ADR-0066). |
| `PUT` | `/v1/admin/tenants/{t}/signals` | `admin` | `SignalStream` -> `SignalStream` | Yes | Configures or updates the tenant identity provider event stream (ADR-0066). |
| `DELETE` | `/v1/admin/tenants/{t}/signals` | `admin` | None -> `204 No Content` | Yes | Deletes the tenant identity provider event stream configuration. |
| `GET` | `/v1/admin/tenants/{t}/signals/events?before=&limit=` | `viewer` | Query `before`, `limit` (`1` to `500`, default `100`) -> `[]SignalEvent` | No | Lists received security events for the tenant, newest first (ADR-0066). |
| `GET` | `/v1/admin/tenants/{t}/saml` | `viewer` | None -> `TenantSAML` | No | Retrieves the SAML identity provider configuration and the values to register at the provider. |
| `PUT` | `/v1/admin/tenants/{t}/saml` | `admin` | `TenantSAML` -> `TenantSAML` | Yes | Configures the SAML identity provider from a metadata URL or XML. |
| `POST` | `/v1/admin/tenants/{t}/saml/test` | `admin` | `{"idpMetadataUrl"}` or `{"idpMetadataXml"}` -> `{"entityId", "ssoUrl", "certificates"}` | Yes | Reads and checks identity provider metadata. Nothing is saved. |
| `DELETE` | `/v1/admin/tenants/{t}/saml` | `admin` | None -> `204 No Content` | Yes | Deletes the SAML identity provider configuration. |
| `GET` | `/v1/admin/tenants/{t}/sites` | `viewer` | None -> `[]Site` | No | Lists branch sites configured for the tenant ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)). |
| `POST` | `/v1/admin/tenants/{t}/sites` | `admin` | `Site` -> `201 Created`, `Site` | Yes | Creates a branch site (`name`, `subnets`, `mode`, optional `connectors`, `mappings`, and `egress`). |
| `GET` | `/v1/admin/tenants/{t}/sites/{id}` | `viewer` | None -> `Site` | No | Retrieves a single branch site and the live status of its connectors. |
| `PUT` | `/v1/admin/tenants/{t}/sites/{id}` | `admin` | `Site` -> `Site` | Yes | Updates a branch site, including `egress` (internet exit for forwarding rules, [ADR-0060](../adr/0060-forwarding-control.md)). |
| `DELETE` | `/v1/admin/tenants/{t}/sites/{id}` | `admin` | None -> `204 No Content` | Yes | Deletes a branch site. |
| `GET` | `/v1/admin/tenants/{t}/retention` | `viewer` | None -> `TenantRetention` | No | Retrieves the tenant's data retention settings (`flowDays`, `experienceDays`, where `0` uses the Control Plane default) along with read-only `defaultFlowDays` and global `auditDays` ([ADR-0039](../adr/0039-per-tenant-retention.md)). |
| `PUT` | `/v1/admin/tenants/{t}/retention` | `admin` | `TenantRetention` -> `TenantRetention` | Yes | Updates per-tenant `flowDays` and `experienceDays` (`0` for the Control Plane default, or `1` to `365`; ignores `defaultFlowDays` and `auditDays`) and returns the updated `TenantRetention`. |

**Branch site (`Site`) notes ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md), [ADR-0060](../adr/0060-forwarding-control.md)):**
- **Fields:** `name`, `subnets`, `mode` (`"nat"` or `"routed"`), optional `connectors` (at most 2 device IDs), optional `mappings` (`subnet` and `mappedTo`), and optional `egress` (`boolean`, default `false`). Read-only fields `id`, `active`, `epoch`, `status`, `createdAt`, and `updatedAt` are populated in responses.
- **Internet exit (`egress`):** When `true`, forwarding rules may target the site with `"via": {"kind": "site", "site": "<site ID>"}` to send allowed TCP and UDP traffic to public addresses out of the site's internet line. When `false`, the Control Plane refuses forwarding rules targeting the site and the connector stops forwarding traffic.

**Per-tenant data retention notes ([ADR-0039](../adr/0039-per-tenant-retention.md)):**
- **Roles:** Every tenant role (`viewer`, `policy-editor`, `admin`) and the super-admin may `GET`; only the tenant `admin` role and the super-admin may `PUT` (`403 Forbidden` for `viewer` and `policy-editor`).
- **Body and validation:** `flowDays` and `experienceDays` must be between `0` (Control Plane `-flow-retention` default, 7 days) and `365`. Out-of-range values return `400 Bad Request` without modifying stored settings. Read-only `defaultFlowDays` and `auditDays` are always populated in responses and ignored in `PUT` request bodies. Unknown or out-of-scope tenants return `404 Not Found`.
- **Enforcement:** The Control Plane maintenance loop runs every 10 minutes and permanently deletes expired flow records and experience samples using each tenant's effective retention; shortening retention deletes older records on the next run.
- **Admin audit retention:** Audit retention (`auditDays`, default 365 days) remains global because the hash-chained audit log spans all tenants and cannot be pruned per tenant.

---

## Local account sign-in endpoints

These endpoints need no Bearer token. Failed attempts count towards the per-address enrolment rate limit (30 a minute by default, `429 Too Many Requests` beyond it). Every refused sign-in answers the same way; the reason (`unknown`, `password`, `code`, `network`, `country`, `locked`, `disabled`, `setup`, `role`) is only in the audit log ([ADR-0061](../adr/0061-local-users.md)).

| Method | Path | Request -> Response | Purpose |
|---|---|---|---|
| `POST` | `/v1/auth/local/setup/info` | `LocalSetupToken` -> `LocalSetupInfo` | Returns the tenant, email and a new authenticator seed (`secret` in base32 and an `otpauth://` `uri`) for a valid setup link. Each call makes a new seed, kept until the setup is confirmed. The token travels in the body, never in a URL. |
| `POST` | `/v1/auth/local/setup` | `LocalSetupRequest` -> `204 No Content` | Sets the password (12 to 128 characters, not the email) and confirms the seed with a code. The link stops working. |
| `POST` | `/v1/auth/local/{tenant}/login` | `LocalLoginRequest` -> `LocalLoginResponse`, or `401 {"error":"sign-in failed"}` | Portal sign-in with email, password and code. Returns a 1-hour `osa_` token and the role. |
| `GET` | `/v1/enroll/local/{tenant}/start?return_to=URL&state=S` | None -> HTML form | Device sign-in page for local users who may enrol devices. `/v1/enroll/oidc/{tenant}/start` shows it when the tenant has such users. |
| `POST` | `/v1/enroll/local/{tenant}` | Form (email, password, code, form token) -> `303 See Other` | Redirects to the return URL with a single-use provisioning key, or shows the form again with "sign-in failed". The form token works once and for 10 minutes. Also used for step-up re-authentication ([ADR-0048](../adr/0048-step-up-auth.md)). |

Example portal sign-in (placeholders, no real secrets):

```http
POST /v1/auth/local/acme/login
Content-Type: application/json

{"email": "alice@example.com", "password": "<password>", "code": "123456"}
```

```json
{"token": "osa_<token>", "expiresAt": "2026-12-22T11:00:00Z", "role": "admin"}
```

Example creation of a local user:

```http
POST /v1/admin/tenants/acme/local-users
Authorization: Bearer <admin-token>
Content-Type: application/json

{"email": "alice@example.com", "name": "Alice", "portalRole": "admin", "devices": false,
 "allowedCidrs": ["203.0.113.0/24"], "allowedCountries": ["IT"], "disabled": false}
```

```json
{"user": {"id": "<user-id>", "email": "alice@example.com", "name": "Alice", "portalRole": "admin",
          "devices": false, "allowedCidrs": ["203.0.113.0/24"], "allowedCountries": ["IT"],
          "disabled": false, "state": "setup-pending", "createdAt": "2026-12-22T10:00:00Z"},
 "setupUrl": "https://cp.example.com/admin/#/local-setup?token=<setup-token>",
 "expiresAt": "2026-12-25T10:00:00Z"}
```

---

## Admin portal

When the Control Plane is started with `-portal-dir` (or `OPENSASE_PORTAL_DIR`), it serves the static Flutter web admin portal on the same HTTPS listener:

- `GET /admin`: Public; redirects (`301 Moved Permanently`) to `/admin/`.
- `GET /admin/*` (and `HEAD`): Public; serves the static admin portal assets, which authenticate API requests to `/v1/admin/` using Bearer tokens.
