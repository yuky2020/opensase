# Control Plane

## Purpose
The Control Plane provides centralized configuration management, identity synchronization, cryptographic trust, and operational visibility across the OpenSASE fabric without forwarding user data plane traffic. It manages tenants, compiles high-level access and security policies into immutable, signed Policy Snapshots, and tracks the health and inventory of all distributed nodes. By maintaining tenant-specific intermediate certificate authorities, it issues short-lived mTLS identities for secure node enrollment and inter-component communication. It delivers real-time configuration updates to Edges and Connectors while supporting both multi-tenant SaaS and air-gapped self-hosted deployments.

## Responsibilities
- Manage multi-tenant organization boundaries, subscriptions, resource quotas, and administrator role-based access control (RBAC).
- Synchronize directory objects, users, and groups from external IdPs using SCIM 2.0 and authenticate administrator and user sessions via OIDC and SAML 2.0.
- Operate an enrollment and PKI service that validates one-time Provisioning Keys and issues short-lived X.509 mTLS certificates with SPIFFE IDs.
- Author, validate, simulate, and compile security rules into versioned, cryptographically signed Policy Snapshots.
- Distribute configuration and Policy Snapshots to data plane entities (Edges, Clients, Connectors, Workload Gateways) using gRPC streaming.
- Maintain an active inventory, version tracking, and liveness heartbeat registry of all connected Edges and Connectors.
- Expose unified REST and gRPC administrative APIs defined by OpenAPI 3.0 specifications.
- Record tamper-evident audit logs for all administrative actions, configuration mutations, and component lifecycle transitions.
- Coordinate dynamic certificate rotation and distribute tenant revocation lists to edge proxies and connector daemons.
- Manage Application Segment definitions, mapping FQDN/IP patterns and port ranges to designated Connector Groups.

## Interfaces
| Peer | Protocol | Direction | Purpose |
|---|---|---|---|
| Admin Portal (Web UI / CLI) | HTTPS / REST / gRPC | Inbound | Tenant administration, policy authoring, node onboarding, and status querying |
| External Identity Provider (IdP) | HTTPS (OIDC / SAML / SCIM) | Inbound / Outbound | User and group directory synchronization (SCIM) and administrative/user authentication |
| Edge (Public / Private) | gRPC over mTLS | Inbound | Dynamic configuration distribution (xDS-like), node heartbeat, and revocation distribution |
| Client | HTTPS / gRPC over mTLS | Inbound | Device enrollment via Provisioning Key, certificate renewal, and steering policy delivery |
| Connector | gRPC over mTLS | Inbound | Provisioning Key exchange, certificate renewal, heartbeat, and Application Segment config fetch |
| Workload Gateway | gRPC over mTLS | Inbound | Provisioning Key exchange, certificate renewal, heartbeat, and workload routing policy fetch |
| PostgreSQL | TCP / PostgreSQL wire protocol | Outbound | Persistent state storage for tenants, configurations, audit trails, and inventory |
| Internal Services / Event Bus | NATS JetStream | Internal | Asynchronous event distribution, policy invalidation, and decoupling internal microservices |
| Telemetry Collector | gRPC / OTel | Inbound / Outbound | Ingest operational health metrics and export aggregated control plane telemetry |

## Key design decisions
- **Service decomposition**: Proposed: Modular monolith packaging tenant, identity, policy, and PKI services in a single Go binary with internal interfaces. Alternative: Microservices deployed independently from day one on distinct container workloads.
- **Configuration distribution protocol**: Proposed: gRPC streaming protocol inspired by Envoy xDS (state-of-the-world and delta) backed by NATS JetStream. Alternative: Periodic HTTP/REST polling with conditional `ETag` validation.
- **PKI and workload identity**: Proposed: In-process tenant intermediate CAs issuing short-lived X.509 certificates carrying SPIFFE IDs (`spiffe://opensase/<tenant-id>/<node-type>/<node-id>`). Alternative: External PKI integration delegating certificate issuance to HashiCorp Vault or cert-manager.
- **Primary storage engine**: Proposed: PostgreSQL with schema-level or row-level tenant isolation and ACID transaction guarantees. Alternative: Distributed key-value stores such as etcd or CockroachDB.
- **API design standard**: Proposed: Protocol Buffers / gRPC service definitions with grpc-gateway generating OpenAPI 3.0-compliant REST endpoints. Alternative: Independent handwritten REST controllers alongside separate gRPC handlers.
- **Administrative audit logging**: Proposed: Append-only PostgreSQL audit log tables with cryptographic hash-chaining to detect tampering. Alternative: Streaming audit events directly to an external immutable SIEM / object storage bucket without local retention.

## Security considerations
- Strict enforcement of tenant isolation across all storage queries, caching tiers, and event topics to prevent cross-tenant data leakage.
- Protection of tenant intermediate CA private keys using hardware security modules (HSM), cloud KMS, or envelope encryption at rest.
- Time-bounded, high-entropy one-time Provisioning Keys with strict expiration windows to prevent unauthorized node enrollment.
- Immutability of administrative audit logs, preventing alteration or truncation even by privileged tenant administrators.
- Mandatory mutual TLS (mTLS) with SPIFFE identity verification across all inter-component control and distribution channels.
- Rate limiting and payload size bounds on all inbound REST/gRPC endpoints to protect against denial-of-service vectors.
- Secure credential management preventing persistent storage of plaintext IdP secrets or administrative tokens.

## Failure modes & HA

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

## MVP scope vs later
### MVP
- Modular monolith Go architecture with embedded or co-located NATS JetStream and PostgreSQL.
- OIDC authentication for administrator login and SCIM 2.0 inbound endpoint for user and group synchronization.
- Tenant intermediate CA issuing short-lived mTLS certificates for node enrollment via Provisioning Keys.
- Streaming gRPC configuration push for Edges, Clients, and Connectors.
- OpenAPI-documented administrative REST API and fundamental audit logging.
- Inventory tracking with periodic heartbeat registration for active data plane entities.
- Kubernetes deployment manifests and Helm charts for self-hosted and single-cluster deployment.

### Later
- Decomposition into independently scalable microservice deployments for hyperscale multi-tenant SaaS.
- SAML 2.0 integration for enterprise identity federation and IdP-initiated single sign-on.
- Hardware Security Module (HSM) and cloud KMS integration for CA private key management.
- Multi-region database replication with active-active cross-region control plane failover.
- Granular attribute-based access control (ABAC) for multi-tier administrative role delegation.
- Automated canary rollouts and phased deployment rings for data plane configuration snapshots.

## Open questions
- Whether to bundle an embedded PostgreSQL engine for single-node air-gapped self-hosted proof-of-concept deployments.
- Balance between short-lived certificates (e.g., 12-24 hours) versus real-time CRL/OCSP stapling for node revocation.
- Optimal sharding and scaling strategy for NATS JetStream consumer groups across tens of thousands of concurrently connected Connectors.
- Database tenancy pattern trade-off: schema-per-tenant versus shared tables with PostgreSQL Row-Level Security (RLS).
- Strategy for syncing dynamic group membership updates from SCIM in near real time without triggering excessive policy re-compilations.
- Mechanism for handling offline Clients that miss multiple sequential configuration versions while powered down.

## Effort drivers
- Designing an xDS-like streaming distribution protocol that handles mass reconnect storms from distributed edges and connectors.
- Handling edge cases and schema inconsistencies across heterogeneous enterprise SCIM 2.0 identity providers.
- Automated certificate lifecycle management, renewal state machines, and non-disruptive CA rotation under load.
- Maintaining operational parity between multi-tenant cloud-native deployments and lightweight self-hosted footprints.
- Preventing noisy-neighbor starvation and ensuring fair resource allocation across tenants on shared control services.
- Building robust transactional rollback mechanisms for failed configuration and policy distribution cycles.
