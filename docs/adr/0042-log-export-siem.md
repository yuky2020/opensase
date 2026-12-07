# ADR-0042: Log export to SIEM and webhooks

Status: Proposed (2026-12-07). Tracks issue #101. Needs the lead's approval for the contract
changes in `pkg/api/types.go`.

## Context

Flow records (with the DLP, malware, web category and SaaS decisions they carry) and the admin
audit log are stored by the Control Plane and shown in the portal, but they cannot leave it
except through manual API queries. Organisations keep security events in their own SIEM and
expect a SASE service to stream them there continuously. Without that, OpenSASE events are
invisible to the security team's correlation rules, alerting and long-term archive.

## Decision

- **Destinations per tenant.** A tenant can configure up to 4 export destinations. Each has
  an ID, a name, a kind, the streams it receives (`flows`, `audit`, or both) and an enabled
  flag. Two kinds:
  - `syslog`: RFC 5424 messages over TLS (RFC 5425, octet-counting framing) to `host:port`.
    The server certificate is verified against the system roots or an optional CA bundle
    (PEM) stored with the destination. TLS 1.2 minimum. No plain-text UDP or TCP syslog.
  - `webhook`: HTTPS `POST` of NDJSON batches (one event per line,
    `Content-Type: application/x-ndjson`) to a URL. Optional `Authorization` header value
    (for example `Bearer ...` or `Splunk ...`, so HTTP event collectors work as is). Each
    request carries `X-OpenSASE-Timestamp` (Unix seconds) and, when a signing secret is set,
    `X-OpenSASE-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
- **Event format.** One JSON object per event, the same in both kinds:
  `{"type":"flow"|"audit","tenant":"<id>","id":<row id>,"at":"<RFC 3339>","event":{...}}`,
  where `event` is the stored `api.FlowRecord` or the audit entry (actor, method, path,
  status). In syslog the JSON is the MSG part; APP-NAME is `opensase`, MSGID is `flow` or
  `audit`, HOSTNAME is the Control Plane's host name, severity is `warning` (4) for blocked
  flows and failed audit requests and `informational` (6) otherwise, facility `local0`.
- **Delivery.** A shipper runs on the leader replica only (ADR-0033). Every 5 seconds it
  reads, per destination and stream, the rows after the destination's cursor (row IDs are
  monotonic per table), up to 500 per batch, sends them and then advances the cursor in the
  database. Delivery is at least once: a crash between send and cursor update resends the
  batch, and receivers deduplicate on `tenant` + `type` + `id`. A new destination starts at
  the current end of the tables (no backfill). After a failure the destination backs off
  exponentially from 5 seconds to 5 minutes. Rows deleted by retention (ADR-0039) before
  they were sent are skipped and counted as dropped.
- **Status.** Each destination reports the last successful delivery, the last error (a short
  sanitised message, never a secret or a response body), the number of events sent and
  dropped, and the lag (unsent rows). A `test` action sends one synthetic event and returns
  the result synchronously.
- **Network safety.** Destinations are dialled by the Control Plane, so a tenant admin must
  not be able to reach the operator's internal network through them. The address is checked
  at connect time (after DNS resolution, so DNS rebinding does not bypass it): loopback,
  link-local, unspecified, multicast and cloud metadata addresses are always refused;
  private ranges (RFC 1918, RFC 4193, CGNAT) are refused unless the operator starts the
  Control Plane with `-export-allow-private` (self-hosted installations with an internal SIEM).
  Webhooks must use `https`; redirects are not followed.
- **TLS.** Destinations are third-party servers, like the identity provider and the blocklist
  hosts, so the exporter uses the Go standard TLS client defaults (hybrid X25519MLKEM768
  preferred, classic key exchange accepted) and not `pqsession.Harden`, which stays reserved
  for links between OpenSASE components. No HTTP proxy: the address check must see the real
  destination.
- **Secrets.** The `Authorization` value and the signing secret are write-only: the API
  returns only whether they are set. They are stored like the tenant OIDC client secret
  (database column). Encryption at rest of tenant secrets is a separate, later decision.
- **API, CLI, portal.** `GET/POST /v1/admin/tenants/{t}/exports`,
  `GET/PUT/DELETE /v1/admin/tenants/{t}/exports/{id}` and
  `POST /v1/admin/tenants/{t}/exports/{id}/test`. Reading is open to every tenant role;
  changes and tests need the tenant admin role and are recorded in the admin audit. Types
  `ExportDestination`, `ExportStatus` and `ExportTestResult` in `pkg/api/types.go`.
  `opensasectl export list|add|rm|test`. Portal: Settings, Log export.
- **Metrics.** `opensase_cp_export_events_total{kind,result}` (sent, dropped, failed) and
  `opensase_cp_export_lag` (largest lag over all destinations).
- Storage: tables `export_destinations` and `export_cursors`, migration `0023` (SQLite and
  PostgreSQL).

## Consequences

- Events reach the customer's SIEM within seconds, in a format that common collectors accept
  without a custom parser.
- The leader replica opens outbound connections to customer endpoints; operators must allow
  that egress.
- At-least-once delivery means receivers may see duplicates after a Control Plane restart.
- Event volume scales with flow volume; a slow destination only grows its own lag and never
  blocks flow ingestion, because ingestion and export share only the database.

## Not decided here

- Per-destination filters (only blocked flows, only DLP), CEF/LEEF formats, and object storage
  (S3) archiving.
- Encryption at rest of tenant secrets (OIDC client secret, export secrets).
