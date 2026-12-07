# Observability

## Purpose
The OpenSASE Observability component provides end-to-end telemetry collection, persistent storage, and analytical query capabilities across the Control Plane and Data Plane. It ingests high-volume structured logs, metrics, distributed traces, and security events from Edges, Connectors, and administrative services. Built around OpenTelemetry and ClickHouse, it enables real-time threat investigation, compliance auditing, operational monitoring, and streaming export to external enterprise SIEM systems.

## Responsibilities
- Ingest and normalize structured logs: connection sessions, SWG web transactions, FWaaS drops, DLP incidents, posture updates, and Control Plane audit trails.
- Store multi-tenant event streams in ClickHouse with automated partition management and per-tenant retention policies.
- Collect and aggregate operational metrics from all components using Prometheus exposition formats and OpenTelemetry collectors.
- Trace end-to-end request latency across Control Plane services, Edge proxies, and Connector microtunnels via OpenTelemetry distributed tracing.
- Stream normalized security and audit events to external third-party SIEM and data lakes (Syslog over TLS, AWS S3 / Cloud Storage, Splunk HTTP Event Collector).
- Provide performant, filtered query APIs for the Admin Portal log explorer, analytics dashboards, and compliance reporting tools.
- Monitor data plane health, tunnel connectivity, and policy synchronization latency across all distributed PoPs.
- Ensure cryptographic integrity, non-repudiation, and tamper detection of administrative audit logs.
- Provide data lifecycle management to expire and drop tenant log partitions based on configured compliance limits.
- Expose system health and SLO alerting feeds for infrastructure operators and enterprise tenant administrators.

## Interfaces
| Peer | Protocol | Direction | Purpose |
|---|---|---|---|
| Edge / Connectors | OTLP (gRPC / Protobuf) | Inbound to OTel Collector | Stream raw event logs, connection records, and runtime metrics |
| Control Plane Services | OTLP (gRPC / HTTP) | Inbound to OTel Collector | Ingest administrative audit trails, policy compilation events, and tracing spans |
| ClickHouse Cluster | Native TCP / ClickHouse HTTP | Outbound from OTel Collector | Write structured columnar logs and read analytical queries from Control Plane |
| Prometheus / Grafana | HTTP Pull (/metrics) | Outbound from Collectors | Scrape aggregated infrastructure and operational metrics |
| External SIEM / Storage | Syslog TLS, S3 API, Splunk HEC | Outbound from Exporter | Forward filtered real-time security events to customer security tools |
| Admin Portal (via Public API) | HTTPS / gRPC | Outbound to Admin Portal | Deliver paginated query results, aggregations, and log search filters |

## Key design decisions
- **Proposed:** OpenTelemetry (OTel) Collector agent deployed alongside ClickHouse as the core ingestion pipeline, using ClickHouse's native columnar storage engine for high-compression log analytics.
  *Alternative:* Elastic/OpenSearch stack, which provides rich full-text search but demands significantly higher RAM, disk storage, and indexing overhead for high-volume network flow logs.
- **Proposed:** Unified schema with fixed top-level fields (timestamp, tenant_id, component, user_id, action, rule_id) and typed nested attributes per log category (web, firewall, dlp, audit).
  *Alternative:* Raw JSON schema-less string storage, which offers ingestion flexibility but severely degrades query speed and compression efficiency in ClickHouse.
- **Proposed:** Decentralized streaming buffer on Edge nodes with local disk-backed ring buffers to absorb transient network partitions between Edge and the central OTel Collector.
  *Alternative:* Synchronous remote RPC logging directly from the packet path, which risks blocking or dropping user traffic during telemetry collector outages.
- **Proposed:** Event export router built as an asynchronous worker pipeline in the Control Plane reading from ClickHouse or Kafka/NATS streams to push to customer SIEMs.
  *Alternative:* Configuring each Edge to connect directly to every customer's SIEM endpoint, which creates complex egress firewall rules and unreliable delivery guarantees.
- **Proposed:** Materialized views in ClickHouse to compute hourly and daily rollups for dashboard metric widgets and bandwidth usage counters.
  *Alternative:* Querying raw flow event tables on-demand for dashboards, which causes unacceptable query latencies and CPU spikes over multi-day ranges.

## Security considerations
- Enforce strict tenant isolation in ClickHouse using tenant ID query partitioning and Row-Level Security (RLS) or tenant-specific views.
- Redact or mask sensitive user data (passwords in URLs, PII in query strings, match snippets in DLP) at the collection layer before persistent storage.
- Encrypt all telemetry data in transit via mTLS and at rest using storage encryption.
- Maintain immutable, append-only tables for administrative audit trails to guarantee audit integrity and tamper resistance.
- Restrict SIEM export configurations with scoped permissions so tenant administrators can only export their own tenant's data.
- Enforce rate limits and query timeouts on analytics APIs to prevent denial-of-service through resource-heavy regex or wildcard queries.

## Failure modes & HA
- **ClickHouse node failure:** ClickHouse deployed as a replicated cluster (ClickHouse Keeper / ZooKeeper); ingestion queries automatically fail over to healthy replica nodes.
- **OTel Collector crash or saturation:** Edge local queues buffer up to a configured storage limit; if collectors are unreachable long-term, oldest logs are dropped according to a FIFO drop policy while metrics track dropped counts.
- **External SIEM outage:** Outbound export workers retry with exponential backoff and dead-letter queues, preserving events in ClickHouse without impeding internal analytics.
- **High ingestion spikes:** OTel Collector applies batching, memory limiter processors, and backpressure signaling to throttle collector ingestion gracefully.
- **Disk saturation:** ClickHouse disk monitors trigger automatic eviction of oldest partitions once storage thresholds are crossed, preserving recent operational data.
- **Network partition between PoP and Central Collector:** Local Edge telemetry buffers persist logs until WAN links recover, avoiding telemetry holes.

## MVP scope vs later
### MVP
- OpenTelemetry Collector pipeline routing to single/replicated ClickHouse instance.
- Structured schemas for session logs, SWG web access logs, FWaaS drops, DLP incidents, and audit logs.
- Configurable per-tenant retention period (e.g., 7, 30, 90 days) via ClickHouse TTL policies.
- Prometheus metrics endpoint on all OpenSASE components.
- SIEM export support for Syslog (RFC 5424 over TLS) and AWS S3 / MinIO JSON streaming.
- Basic API query interface for the Admin Portal log explorer.

### Later
- Splunk HTTP Event Collector (HEC) and Azure Sentinel native integration.
- Distributed tracing across Client, Edge, and Connector microtunnels.
- Digital Experience Monitoring (DEM) with synthetic probes, path tracing (hop-by-hop latency), and DNS resolution timing from Clients.
- Real-time streaming anomaly detection and threshold-based alerting engine.
- Pre-built Grafana and Admin Portal executive dashboards for bandwidth, threat trends, and posture compliance.
- Cold tier storage archiving to cloud object stores for multi-year regulatory compliance.

## Open questions
- What is the most cost-effective ClickHouse partitioning key (e.g., `(tenant_id, toYYYYMMDD(timestamp))`) for balancing multi-tenant query speed and disk merging overhead?
- Should SIEM streaming happen directly out of the ingestion pipeline (OTel Collector / Kafka) or via Change Data Capture (CDC) / scheduled batches from ClickHouse?
- How much local disk buffer must be allocated on resource-constrained Private Edge appliances to survive prolonged WAN disconnects?
- How frequently should posture telemetry be pushed by Clients to balance diagnostic fidelity against battery and bandwidth consumption?

## Effort drivers
- Designing an optimized ClickHouse columnar schema that supports high-speed aggregation over billions of daily network flows while minimizing disk consumption.
- Implementing robust, resilient SIEM export pipelines that handle downstream rate limits, network outages, and varied external schema specifications.
- Managing backpressure and buffer memory in the Edge data plane so telemetry collection never impairs network packet forwarding performance.
- Achieving fine-grained, performant multi-tenant query isolation in shared ClickHouse clusters without maintenance overhead for thousands of tenants.
- Handling out-of-order log arrival and clock drift across globally distributed edge nodes and client endpoints.

## Log export

Each tenant can stream its security and administrative events continuously from the Control Plane to external SIEMs and webhooks (ADR-0042). Destinations are managed through the Admin API (`/v1/admin/tenants/{t}/exports`), the Admin Portal, and `opensasectl export list|add|rm|test`. Reading destinations is open to all tenant roles; creating, updating, deleting and testing destinations require the tenant `admin` role and are recorded in the admin audit log.

### What is sent

A destination subscribes to one or both streams:

- `flows`: stored `api.FlowRecord` entries for the tenant (including firewall, DNS, web category, SaaS, DLP and malware decisions).
- `audit`: stored `api.AuditEntry` entries for the tenant (actor, method, path, HTTP status).

A background shipper runs on the leader Control Plane replica every 5 seconds, reads unsent rows in ascending ID order per destination and stream (up to 500 per batch), and advances the database cursor only after a batch is accepted. A newly created destination (or a newly enabled stream on an existing destination) starts at the current end of the table with no backfill.

### Destination kinds

- **`syslog`**: RFC 5424 messages over TLS 1.2+ with RFC 5425 octet-counting framing (`<byte-length> <message>`) to `host:port`. Plain-text UDP/TCP syslog is not supported. Certificates are verified against the system root CAs or an optional custom PEM bundle (`caPem`) that replaces system roots. Standard Go TLS client defaults are used (not `pqsession.Harden`), since destinations are third-party servers.
  - Facility is `local0` (16); severity is `warning` (4, PRI `<132>`) for blocked flows (`decision.action == "block"`) and failed audit requests (`status >= 400`), and `informational` (6, PRI `<134>`) otherwise.
  - `APP-NAME` is `opensase`, `MSGID` is `flow`, `audit`, or `test`, `TIMESTAMP` is RFC 3339 UTC with milliseconds, and `MSG` is the JSON `ExportEvent`.
- **`webhook`**: HTTPS `POST` of NDJSON batches (`Content-Type: application/x-ndjson`, `User-Agent: OpenSASE-Export/1`), one JSON `ExportEvent` per line terminated by `\n`. Redirects are not followed (any non-2xx response counts as a delivery failure).
  - Optional write-only `Authorization` header (for example `Bearer <token>` or `Splunk <hec-token>`).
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

- Loopback (`127.0.0.0/8`, `::1`), link-local (including `169.254.169.254` and `fe80::/10`), AWS IPv6 IMDS (`fd00:ec2::254`), unspecified and multicast addresses are **always refused**.
- Private ranges (RFC 1918, RFC 4193 ULA and CGNAT `100.64.0.0/10`) are refused by default. Self-hosted deployments exporting to an internal SIEM can start `controlplane` with `-export-allow-private` to permit private and CGNAT destinations while still blocking loopback, link-local, multicast and cloud metadata addresses.

### Limits and metrics

- At most **4** export destinations per tenant.
- Up to **500** events per delivery batch, **15 seconds** timeout per batch/test send, **5 seconds** shipping interval.
- Field bounds: `name` 1–64 characters; `url` `https://` without credentials, max 2048 characters; `caPem` max 65536 bytes; `authorization` max 4096 bytes (no CR/LF); `signingSecret` 16–256 bytes. Secrets are write-only and never returned by the API or logged; `opensasectl export add` reads them only from mode `0600` files.
- Prometheus metrics on `-ops-listen`: `opensase_cp_export_events_total{kind,result}` (`sent`, `failed`, `dropped`) and `opensase_cp_export_lag` (largest unsent row count across all enabled destinations).
