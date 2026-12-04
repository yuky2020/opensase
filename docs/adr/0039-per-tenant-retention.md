# ADR-0039: Per-tenant data retention

Status: Accepted (2026-12-04). Supersedes the "per-tenant retention is a 1.x item" line of ADR-0036.

## Context

ADR-0036 left flow and experience retention as a single Control Plane flag
(`-flow-retention`, default 7 days) and deferred per-tenant retention to 1.x. Tenants have
different privacy rules and operational needs: some need shorter retention, while others
need longer history up to a year. Admin audit retention is 365 days across all tenants.

## Decision

- Each tenant can set how long its flow records and digital experience samples are kept:
  `FlowDays` and `ExperienceDays`. Each value is `0` (use the Control Plane default, flag
  `-flow-retention`, default 7 days) or `1` to `365` days.
- API: `GET /v1/admin/tenants/{t}/retention` (every tenant role) and
  `PUT /v1/admin/tenants/{t}/retention` (tenant admin role only, recorded in the admin
  audit). The request and response body uses `TenantRetention` in `pkg/api/types.go` with
  `flowDays`, `experienceDays`, and read-only `defaultFlowDays` and `auditDays`.
- Retention settings are also available in the admin portal (Settings, Data retention) and
  in `opensasectl` (`retention get` / `retention set`).
- The Control Plane maintenance loop (every 10 minutes) deletes each tenant's expired
  records using the tenant's effective retention. Shortening retention deletes older records
  permanently at the next run.
- Admin audit retention stays global (365 days): the audit log is one hash chain for all
  tenants and only a prefix of it can be deleted, so it cannot be cut per tenant.
- Stored as two columns on the `tenants` table (migration `0022`, SQLite and PostgreSQL).

## Consequences

- Tenants with stricter privacy rules can keep less data.
- Tenants who need longer history can keep up to a year; storage grows with it, and the
  operator sizes the database accordingly.
