# Observability

OpenSASE collects flow records, security detections, digital experience probes, tamper-evident admin audit logs, and Prometheus metrics across the [Control Plane](control-plane.md), [Edges](edge.md), and [Clients](client.md). Events are stored in the Control Plane database (SQLite or PostgreSQL), inspected in the [Admin Portal](admin-portal.md), and optionally streamed to external SIEMs and webhooks.

## Telemetry streams

- **Flow records (`POST /v1/flows`):** Clients and Edges report connection and DNS decisions (`api.FlowRecord`), including firewall, DNS, web category, SaaS, DLP, malware, TLS inspection, IPS alert (`alert`), forwarding exit (`egress`, `forwardRule`), and browser isolation (`where: "isolation"`) records. The Control Plane derives SaaS app IDs, web categories (up to 3), and destination country (`country`) server-side, sanitizes timestamps and byte counts, and stores records per tenant.
- **Digital experience telemetry:** Clients report periodic RTT, packet loss, and tunnel DNS latency samples (`api.ExperienceSample`) alongside flow uploads. The Control Plane aggregates p50/p95 RTT, average loss, and p50 DNS latency per device and Edge (`GET /v1/admin/tenants/{t}/experience`) for the Admin Portal **Experience** screen.
- **Admin audit log:** Every non-GET/HEAD request to `/v1/admin` is recorded with actor, tenant, method, path, and HTTP status in a SHA-256 hash-chained table. The leader replica verifies the chain every 10 minutes and logs the chain head; super-admins can verify the chain (and pin a previously recorded entry hash) via `GET /v1/admin/audit/verify` or the **Audit** screen.
- **Local Edge flow log:** Starting the Edge with `-flow-log PATH` writes a local JSONL copy of every Edge flow record, rotated to `PATH.1` at 64 MiB.
- **Prometheus metrics and health probes:** Both `controlplane` and `edge` accept `-ops-listen ADDR` to serve `/metrics` (Prometheus text format), `/healthz`, and `/readyz` over plain HTTP for operator monitoring. See [Monitoring](../operations/monitoring.md) and [Metrics reference](../reference/metrics.md).
- **Deployment status:** `GET /v1/admin/status` (shown on the super-admin **Status** page) reports leader state, Edges reporting within the last 5 minutes, live sessions, Edge **IPS** state (`up`/`down`), online Connectors, certificate expiry, category and geo database ages, and audit chain status.

## Interfaces
| Peer | Protocol | Direction | Purpose |
|---|---|---|---|
| Client / Edge | HTTPS (PQ mTLS) `POST /v1/flows` | Inbound to Control Plane | Upload flow records and digital experience probes |
| Edge | HTTPS (PQ mTLS) `POST /v1/edge/sessions` | Inbound to Control Plane | Report live sessions, Connectors, Edge IPS state, and isolation nodes |
| Monitoring (Prometheus) | HTTP `GET /metrics`, `/healthz`, `/readyz` | Inbound to `-ops-listen` | Scrape Control Plane and Edge operational metrics and health |
| Admin Portal / `opensasectl` | HTTPS `/v1/admin/...` | Inbound to Control Plane | Query flows, security events, experience, audit logs, and status |
| External SIEM / Webhook | Syslog over TLS / HTTPS NDJSON | Outbound from Control Plane leader | Stream flow and audit events continuously to external systems |

## Retention and privacy
- **Per-tenant retention:** Flow records and experience samples default to the Control Plane `-flow-retention` setting (7 days). Tenant admins can override both independently from 1 to 365 days (`0` uses the server default) via **Settings > Data retention**, `GET`/`PUT /v1/admin/tenants/{t}/retention`, or `opensasectl retention`. The leader replica deletes expired rows every 10 minutes.
- **Audit retention:** Admin audit entries are kept for 365 days by default (`DefaultAuditRetention`).
- **Audited searches:** Event searches about a person or a device are recorded in the audit log with who searched, whose events and which period, without the domain ([ADR-0070](../adr/0070-event-search.md)).
- **No payload storage:** DLP and malware flow records record the matched rule or detector metadata, never the inspected file contents or matched text.
- **Rate limits and bounds:** The Control Plane accepts up to `-flow-rate` flow records per device per minute (default `1000`, max `2000` per batch), clamps timestamps to `[now-24h, now+5m]`, and caps strings and byte counters. On the Edge, unsent flow records are buffered in memory up to `20000` records and flushed in batches of `1000`.

## Security considerations
- Flow and experience queries are strictly scoped to the caller's tenant.
- Event searches run apart from the devices' requests (on SQLite, on their own read-only connections), stop after 5 seconds, and are limited to 4 at once per admin credential.
- Sensitive credentials for log export (`authorization`, `signingSecret`) are write-only, never returned by the API or logged, and stored encrypted with the installation key (`ca-kek.key`).
- Keep `-ops-listen` bound to a private interface or localhost so only operator monitoring can reach `/metrics`, `/healthz`, and `/readyz`.

## Failure modes & HA
- **Control Plane outage:** Edges keep buffering up to `20000` flow records in memory (and keep writing to `-flow-log` if enabled) until the Control Plane returns; once the buffer is full, newer records are dropped while `opensase_edge_flow_backlog` tracks queued records.
- **Multi-replica Control Plane (PostgreSQL):** Only the leader replica runs retention pruning, periodic audit chain verification, and log export shipping; another replica takes over within about 15 seconds if the leader stops.
- **External SIEM outage:** Export shipping backs off exponentially per destination from 5 seconds up to 5 minutes without blocking other destinations or internal storage.

## Log export

Each tenant can stream its security and administrative events continuously from the Control Plane to external SIEMs and webhooks (ADR-0042). Destinations are managed through the Admin API (`/v1/admin/tenants/{t}/exports`), the Admin Portal (**Settings > Log export**), and `opensasectl export list|add|rm|test`. Reading destinations is open to all tenant roles; creating, updating, deleting and testing destinations require the tenant `admin` role and are recorded in the admin audit log.

### What is sent

A destination subscribes to one or both streams:

- `flows`: stored `api.FlowRecord` entries for the tenant (including firewall, DNS, web category, SaaS, DLP, malware, IPS, forwarding, and isolation decisions).
- `audit`: stored `api.AuditEntry` entries for the tenant (actor, method, path, HTTP status).

A background shipper runs on the leader Control Plane replica every 5 seconds, reads unsent rows in ascending ID order per destination and stream (up to 500 per batch, up to 20 batches per stream per tick), and advances the database cursor only after a batch is accepted. A newly created destination (or a newly enabled stream on an existing destination) starts at the current end of the table with no backfill.

### Destination kinds

- **`syslog`**: RFC 5424 messages over TLS 1.2+ with RFC 5425 octet-counting framing (`<byte-length> <message>`) to `host:port`. Plain-text UDP/TCP syslog is not supported. Certificates are verified against the system root CAs or an optional custom PEM bundle (`caPem`) that replaces system roots. Standard Go TLS client defaults are used (not `pqsession.Harden`), since destinations are third-party servers.
  - Facility is `local0` (16); severity is `warning` (4, PRI `<132>`) for blocked flows (`decision.action == "block"`) and failed audit requests (`status >= 400`), and `informational` (6, PRI `<134>`) otherwise.
  - `APP-NAME` is `opensase`, `MSGID` is `flow`, `audit`, or `test`, `TIMESTAMP` is RFC 3339 UTC with milliseconds, and `MSG` is the JSON `ExportEvent`.
- **`webhook`**: HTTPS `POST` of NDJSON batches (`Content-Type: application/x-ndjson`, `User-Agent: OpenSASE-Export/1`), one JSON `ExportEvent` per line terminated by `\n`. Redirects are not followed (any non-2xx response counts as a delivery failure).
  - Optional write-only `Authorization` header (for example `Bearer <token>`).
  - Every request includes `X-OpenSASE-Timestamp` (Unix seconds) and, when a write-only `signingSecret` is configured, `X-OpenSASE-Signature: sha256=<hex>`.

### Event format

Both kinds carry the same JSON envelope (`api.ExportEvent`):

```json
{"type":"flow","tenant":"acme","id":42,"at":"2026-12-07T15:00:00Z","event":{"start":"2026-12-07T15:00:00Z","flow":{"protocol":"tcp","dstIp":"203.0.113.10","dstPort":443,"domain":"bad.example"},"decision":{"action":"block","ruleId":"dns:malware","layer":"dns","log":true},"bytesOut":0,"bytesIn":0,"where":"edge","deviceId":"dev-1"}}
{"type":"audit","tenant":"acme","id":17,"at":"2026-12-07T15:01:02Z","event":{"id":17,"at":"2026-12-07T15:01:02Z","actor":"token:adm-1","tenantId":"acme","method":"PUT","path":"/v1/admin/tenants/acme/policy","status":204}}
{"type":"test","tenant":"acme","id":0,"at":"2026-12-07T15:02:00Z","event":{"message":"OpenSASE log export test"}}
```

### Verifying webhook signatures

`X-OpenSASE-Signature` is the hex-encoded HMAC-SHA256 of `<timestamp>.<raw request body>` keyed by `signingSecret`:

```python
import hashlib, hmac

def verify(secret: bytes, timestamp: str, raw_body: bytes, sig_header: str) -> bool:
    mac = hmac.new(secret, f"{timestamp}.".encode() + raw_body, hashlib.sha256)
    return hmac.compare_digest(f"sha256={mac.hexdigest()}", sig_header)
```

Reject requests whose `X-OpenSASE-Timestamp` is outside an acceptable replay window (for example 5 minutes).

### Delivery guarantees, backoff and deduplication

Delivery is **at least once**: if the Control Plane crashes or loses leadership after a destination accepts a batch and before the cursor update commits, the next tick resends the batch. Receivers should deduplicate events on the tuple `(tenant, type, id)` (row IDs are strictly increasing per stream).

When delivery fails, the cursor does not move, a short sanitised error message (never containing credentials, headers or response bodies) is recorded in destination status, and that destination backs off exponentially from 5 seconds up to 5 minutes until a delivery succeeds. If retention deletes rows before a slow or unreachable destination ships them, those rows are skipped and counted in `status.dropped` and the `opensase_cp_export_events_total` metric.

### Network safety and `-export-allow-private`

Because the Control Plane dials tenant-configured addresses, every resolved IP is checked at connect time (after DNS resolution) and no HTTP proxy is used:

- Loopback (`127.0.0.0/8`, `::1`), link-local (including `169.254.169.254` and `fe80::/10`), IPv6 cloud metadata (`fd00:ec2::254`), unspecified and multicast addresses are **always refused**.
- Private ranges (RFC 1918, RFC 4193 ULA and CGNAT `100.64.0.0/10`) are refused by default. Self-hosted deployments exporting to an internal SIEM can start `controlplane` with `-export-allow-private` to permit private and CGNAT destinations while still blocking loopback, link-local, multicast and cloud metadata addresses.

### Limits and metrics

- At most **4** export destinations per tenant.
- Up to **500** events per delivery batch, **15 seconds** timeout per batch/test send, **5 seconds** shipping interval.
- Field bounds: `name` 1–64 characters; `url` `https://` without credentials, max 2048 characters; `caPem` max 65536 bytes; `authorization` max 4096 bytes (no CR/LF); `signingSecret` 16–256 bytes. Secrets are write-only, stored encrypted with the installation key, and never returned by the API or logged; `opensasectl export add` reads them only from mode `0600` files.
- Prometheus metrics on `-ops-listen`: `opensase_cp_export_events_total{kind,result}` (`sent`, `failed`, `dropped`) and `opensase_cp_export_lag` (largest unsent row count across all enabled destinations).
