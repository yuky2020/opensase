# Architecture Decision Records

Status values: Proposed, Accepted, Superseded. Each ADR gets its own file `NNNN-title.md` once discussed.

The early rows without a file are first ideas from before the code. Some were built differently:
the [architecture](../architecture.md#technology) shows what is used today.

| ADR | Decision | Status | Proposal |
|---|---|---|---|
| 0001 | Primary language for control plane, edge and connectors | Proposed | Go |
| 0002 | Client ↔ Edge tunnel protocol | **Accepted** | WireGuard + PQ hybrid PSK (X25519MLKEM768 TLS exporter); MASQUE fallback later |
| 0003 | Connector ↔ Edge tunnel protocol | Proposed | Outbound mTLS (TLS 1.3, X25519MLKEM768 only), multiplexed HTTP/2 (QUIC later) |
| 0004 | Single Edge binary for public, private and broker roles | Proposed | Yes |
| 0005 | Policy language and evaluation model | **Accepted** (2026-11-22) | Structured JSON TenantPolicy validated by policy.Compile; JSON Schema published at docs/schema/tenant-policy.schema.json; no policy language runtime |
| 0006 | Config distribution mechanism | Proposed | gRPC streaming (xDS-like) + NATS JetStream |
| 0007 | Control plane shape | Proposed | Modular monolith first, split later |
| 0008 | Component identity and PKI | Proposed | Per-tenant intermediate CA, SPIFFE IDs, 24h certs; hybrid Ed25519 + ML-DSA-65 signatures |
| 0009 | Log/analytics store | Proposed | ClickHouse via OTel collector |
| 0010 | Licence | **Accepted** (2026-11-20) | Apache-2.0 for the whole repository; see `LICENSE` and `NOTICE` |
| 0011 | MVP scope cut | Proposed | ZTNA only (Phase 0 + 1) |
| 0012 | Android Client first | **Accepted** | Flutter app + Go core, on-device firewall, cloud decisions |
| 0013 | ZTNA private access via Connector | **Accepted** | Synthetic DNS + Edge broker + outbound connector over inverted HTTP/2 |
| 0014 | Private Edge | **Accepted** (2026-11-20) | Edge bound to one tenant by the Control Plane, local state cache for offline start, local flow log |
| 0015 | Workload Gateway, first slice | **Accepted** (2026-11-20) | Linux client in gateway mode: subnet forwarded into the PQ tunnel, NAT, DNS diverted to the Edge, fail closed |
| 0016 | Tenant-scoped admin credentials | **Accepted** (2026-11-21) | Configured token = super-admin; per-tenant `osa_` tokens (hashed, expiring, revocable) scoped by one middleware; other tenants answer 404 (ST-03) |
| 0017 | Web and SaaS control, first slice | **Accepted** (2026-11-21) | Edge reads TLS SNI / HTTP Host of each allowed TCP flow (no decryption) and re-applies DNS, SaaS and domain policy; SaaS catalog compiled into DNS blocklists; flows tagged for discovery |
| 0018 | TLS inspection at the Edge | **Accepted** (2026-11-21) | Opt-in per tenant: separate inspection root per tenant, 7-day per-Edge intermediates from a CSR, URL rules and header injection per request, bypass list, fail closed, QUIC/IPv6 web refused |
| 0019 | DLP on the inspected path, first slice | **Accepted** (2026-11-21) | Request bodies scanned at the Edge (8 MiB): checksum-validated card/IBAN/tax-code detectors, private keys, e-mail thresholds, RE2 patterns; block or record; unscannable bodies blocked on request; counts only, never the data |
| 0020 | Malware scanning on the inspected path | **Accepted** (2026-11-21) | ClamAV `clamd` over INSTREAM; uploads and file downloads (attachments, non-page types) up to 20 MiB; partial, oversized or unscannable content blocked on request; signature names sanitized |
| 0021 | DLP inside documents and on downloads | **Accepted** (2026-11-21) | Content-Encoding decoded; ZIP, Office Open XML, PDF (Flate streams, TJ strings) and gzip extracted within fixed bounds; encrypted or damaged containers count as unscanned; rules can also scan file downloads |
| 0022 | Web categories from UT1 | **Accepted** (2026-11-21) | Control Plane loads and refreshes the UT1 list (CC BY-SA 4.0); snapshots name the blocked categories; Edges fetch only those (64-bit hashes) and enforce them on DNS and on SNI/Host; allowDomains override; fail open |
| 0023 | HTTP/2 on the inspected path | **Accepted** (2026-11-21) | h2 by ALPN to browsers (stdlib, 250 streams), per-stream controls unchanged, 421 for another :authority; HTTP/2 to servers when offered; WebSocket stays HTTP/1.1 |
| 0024 | DLP on legacy Office, RTF and images | **Accepted** (2026-11-21) | OLE2 (.doc/.xls/.ppt/.msg) streams read as 8-bit and UTF-16 text runs; RTF and UTF-16 text; images read by an isolated Tesseract service (ocrd), fail closed on request |
| 0025 | SafeSearch enforcement | **Accepted** (2026-11-21) | Covered search/video names resolve to the providers' safe hostnames; flows to covered names must use a safe address (else reset); safe parameters and YouTube header on the inspected path |
| 0026 | PDF structure for DLP | **Accepted** (2026-11-21) | PDF objects and object streams indexed, PNG predictors, ToUnicode CMaps for CID fonts, text operators interpreted; image XObjects (JPEG, Flate gray/RGB) to OCR; bounded and fuzzed |
| 0027 | Roles inside a tenant | **Accepted** (2026-11-22) | Tenant admin tokens carry admin, policy-editor or viewer; one middleware enforces it by method and exact path; refusals audited; only admins mint tokens |
| 0028 | Tamper-evident admin audit | **Accepted** (2026-11-22) | Audit entries hash-chained (SHA-256), retention anchor, verify endpoint and CLI, head logged every 10 minutes and checkable later |
| 0029 | DLP exact data match and fingerprints | **Accepted** (2026-11-22) | Tenant datasets of values or documents stored as keyed 64-bit HMACs (content discarded); Edges match 1-4 token sequences and 8-token shingles; keys never reach devices |
| 0030 | ECH and HTTP/3 | **Accepted** (2026-11-22) | Strip ECH configs from DNS HTTPS/SVCB answers at the Edge resolver so clients send the real server name in the clear; HTTP/3 refused for inspecting tenants (UDP 443 fallback to TCP) |
| 0031 | Portal OIDC sign-in | **Accepted** (2026-11-22) | Relying party integration for tenant admin portal sign-in: PKCE S256, group role mapping, 1-hour sessions, token in fragment |
| 0032 | Windows client platform layer | **Accepted** (2026-11-24) | Wintun + winipcfg for TUN/routes/DNS, split default routes, bypass host routes, gateway mode Linux-only |
| 0037 | Performance targets | **Accepted** (2026-12-04) | 1.0 Edge targets (2 vCPU, 4 GB RAM: 250 devices, 1 Gbit/s plain / 300 Mbit/s inspected, <5 ms p95); CI benchmark gate (median, >20% fails); pre-release loadgen test |
| 0038 | Release and support policy | **Accepted** (2026-12-04) | SemVer from 1.0.0, release when ready, latest release only (no backports), GitHub Security Advisories, release gate and manual checklist |
| 0039 | Per-tenant data retention | **Accepted** (2026-12-04) | Per-tenant flow and experience retention (0 for default or 1-365 days) via API, portal and opensasectl; audit stays global (365 days) |
| 0040 | Branch Connector packaging | **Accepted** (2026-12-06) | Dedicated release image `opensase-branch` built from `cmd/opensase-client` with an env-driven entrypoint; plain binary and packages remain supported; no new Go component |
| 0041 | Branch sites, connector HA, per-host policy | **Accepted** (2026-12-07) | Site object and API; active/standby connector pair with VRRP and Control Plane route move; `Match.SrcCIDRs` evaluated at the Edge |
| 0042 | Log export to SIEM and webhooks | **Accepted** (2026-12-07) | Up to 4 destinations per tenant: syslog RFC 5424 over TLS or HTTPS NDJSON webhook with HMAC; flows and audit; at-least-once from the leader with per-destination cursors; SSRF guard at dial time |
| 0043 | Client update notice and Windows self-update | **Accepted** (2026-12-07) | Recommended version and release URL in `DeviceEdges`; non-blocking notice on all apps; Windows `opensased` self-update verified with cosign bundle and SHA256SUMS |
| 0044 | Firewall rules by country and ASN | **Accepted** (2026-12-07) | DB-IP Lite CSVs on Control Plane; `Match.Countries` and `Match.ASNs` enforced at Edges via `/v1/edge/geo`; fail open; `FlowRecord.Country` tagging |
| 0045 | Dedicated egress IP per tenant | **Accepted** (2026-12-07) | Super-admin per-Edge egress IP assignment; per-tenant packet mark and `POSTROUTING` SNAT ahead of MASQUERADE; `net.Dialer.LocalAddr` for proxied web and DNS |
| 0046 | Intrusion prevention on the Edge | **Accepted** (2026-12-07) | Suricata sidecars (NFQUEUE IPS with `queue-bypass`, alert-only NFQUEUE IDS); `TenantPolicy.IPS` (`off`, `detect`, `prevent`); ET Open rules; EVE JSON alerts to `FlowRecord.Alert` |
| 0047 | SAML 2.0 sign-in | **Accepted** (2026-12-07) | `crewjam/saml` SP-initiated SAML 2.0 for portal sign-in and enrollment; `TenantSAML` (exclusive with OIDC); per-tenant SP key pair; strict signature and replay checks |
| 0048 | Step-up authentication for sensitive apps | **Accepted** (2026-12-07) | `Match.AuthMaxAge` and `Snapshot.AuthAt` evaluated on Client and Edge; `ActionAsk` with `stepup:<rule id>`; `POST /v1/device/reauth` with IdP forced re-login |
| 0049 | UDP applications through the Connector | **Accepted** (2026-12-07) | `PrivateApp.UDPPorts`; Edge TPROXY listener (`IP_TRANSPARENT`, `IP_RECVORIGDSTADDR`); HTTP/2 `POST /v1/dial-udp` with 2-byte length-framed datagrams up to 8192 bytes |
| 0050 | Edge backbone | **Accepted** (2026-12-08) | Full-mesh userspace WireGuard `osbb0` between Edges with PQ PSK; `EdgePeers.Locations` and `Backbone`; plain IP routing (addresses unique across tenants); re-check on the egress Edge |
| 0051 | Address mapping for overlapping site subnets | **Accepted** (2026-12-08) | `Site.Mappings` LAN to mapped subnet; Control Plane routes and checks mapped subnets; connector `NETMAP` both directions; no Edge change |
| 0052 | Two uplinks on the Branch Connector | **Accepted** (2026-12-08) | `-wan` priority list; route table per uplink for the connector's own traffic; TCP health check per uplink with hysteresis; WireGuard roaming keeps flows |
| 0053 | Reach hosts in a site | **Accepted** (2026-12-08) | `MeshSelector.Sites`; `MeshGrant.Site`; Edge mesh path for routed destinations; connector accepts tunnel flows to routed subnets |
| 0054 | Local networks outside the tunnel | **Accepted** (2026-12-09) | `excludedNetworks` and `enforceFullTunnel`; snapshot `tunnelNetworks`; kill switch permits local networks; Android routes from the core |
| 0055 | iOS client | **Proposed**, deferred (2026-12-08) | Packet tunnel extension running the gomobile core; Flutter UI reused through the same channel; no per-app rules on iOS; organization developer account, TestFlight then App Store; deferred until the project has an Apple Developer account |
| 0056 | WireGuard over TLS on TCP 443 | **Accepted** (2026-12-13) | ALPN `opensase-wg/1` on the Edge session port; length-prefixed WireGuard packets in PQ TLS; automatic fallback when UDP is blocked, UDP probes with back-off; "Always use TCP 443" setting |
| 0057 | Remote browser isolation | Proposed (2026-12-15) | Research and options. Read-only browsing was built as described here; the isolated browser follows [ADR-0059](0059-pixel-streaming-browser-isolation.md) |
| 0058 | Local names while connected | **Accepted** (2026-12-21) | `localDomains` resolve through the LAN resolver (NRPT / resolved routing domains, port 53 only for the OS resolver); optional mDNS; Android unsupported |
| 0059 | Pixel-streaming browser isolation | **Accepted** (2026-12-16) | `isolate` outcome; operator-run isolation node dialling out to the Edge; one network-less Chromium container per session; VP8 over WebRTC relayed by the Edge; viewer page with a single-use ticket and `Clear-Site-Data` |
| 0060 | Forwarding control | **Accepted** (2026-12-21), steps 1-5 implemented | Edge-only forwarding rules (match + users/groups/posture) choose the exit: Edge, an App Connector group (inspected-path dialer and synthetic-address steering, Connector allowlist kept) or a site's Branch Connector (packets wrapped in GENEVE, `Site.Egress`); fallback set per rule (`block` by default, or `edge`); `FlowRecord.Egress` |
| 0061 | Local users | **Accepted** (2026-12-21) | Tenant-local accounts with PBKDF2-SHA256 password and RFC 6238 TOTP (seeds sealed under `ca-kek.key`); 72-hour single-use setup link; 1-hour portal sessions re-checked per request; portal source network and country limits (fail closed); optional device enrolment and ADR-0048 step-up via a script-free HTML form |
| 0062 | Sealed secrets and admin guessing limit | **Accepted** (2026-12-22) | OIDC client secret, SAML SP key and log export credentials sealed in the store with AES-256-GCM under `ca-kek.key` (`sealed:v1:`, purpose/owner AAD); legacy values sealed at start; offline atomic rotation via `opensasectl store rotate-kek`; per-IP limit of 20 refused admin Bearer tokens/min (`429` + `Retry-After: 60`, `-admin-auth-rate`) and startup warning below 32 chars |
| 0063 | Forwarded DNS zones through a Connector | **Accepted** (2026-12-22) | `dns.forwarders[].connectorGroup`: a Connector asks the company DNS servers (`POST /v1/dns`, zone and server allowlist in `ConnectorConfig.DNS`); the Edge itself asks only public servers; no fallback (`SERVFAIL`) |
| 0064 | Terraform provider | **Accepted** (2026-12-23) | Own repository, public Admin API only; the policy as one JSON resource with `If-Match`; destroy leaves the policy in force; no one-time secrets in the state. |
| 0065 | Client updates from the console and the app | **Accepted** (2026-12-24) | Update requests per device in `DeviceEdges`, outcome on `POST /v1/update-status`; postpone up to 24 hours on Windows and Linux; root updater service on Linux; `PackageInstaller` on Android; kill switch held during the installation; extends [ADR-0043](0043-client-updates.md) |
| 0066 | React to identity provider security signals | **Accepted** (2026-12-24) | Shared Signals (SSF/CAEP) Receiver that polls; `session-revoked` asks for a new sign-in on the user's devices, with a safety brake; never a permanent revocation |
| 0067 | Device key in the security hardware | **Accepted** (2026-12-24) | Android Keystore key with attestation at enrolment and at every renewal, no step down to software; software fallback shown as such; TPM later |
| 0068 | Hybrid post-quantum signatures on Policy Snapshots | Proposed (2026-12-24) | Ed25519 and ML-DSA-65 signatures, both required once the ML-DSA key is pinned; signed key lists; waits for the review of issue #117 |
| 0069 | Control of AI agent tools (MCP) | **Accepted** (2026-12-24) | `web.mcp`: per MCP server, allow or block tools by name on the inspected path; log mode first; the Edge decides on a strictly parsed body, not on headers; no arguments in logs |
| 0073 | Safe copy of downloads from isolated sites | **Accepted** (2026-12-24) | `web.isolation.downloads`: off or a PDF that the Edge rebuilds from pixels rendered in a one-shot container; the original never reaches the device |
