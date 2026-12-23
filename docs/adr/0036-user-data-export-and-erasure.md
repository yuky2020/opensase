# ADR-0036: User data export and erasure

Status: accepted (2026-11-30)

## Context

The v1.0 roadmap (issue #36) lists data protection for flow records and audit as not yet
specified. Retention already exists: flow records and experience samples are deleted after
7 days (`-flow-retention`), admin audit entries after 365 days. Two things were missing:

- An admin could not answer a data subject access request: there was no way to get
  everything the Control Plane stores about one user.
- Deleting a user (SCIM only) removed the user row and, by foreign key, the devices. Flow
  records and experience samples have no foreign key, so they stayed until retention removed
  them, no longer attached to any user.

## Decision

- `POST /v1/admin/tenants/{t}/users/{u}/export` returns `api.UserExport`: the user, groups,
  devices with their latest posture report, the personal rule layer, and the flow records and
  experience samples of the user's devices. It is a POST, not a GET, so that the admin audit
  records who exported whose data and only the admin role may call it (viewers and policy
  editors read flows in aggregate but cannot bulk-export one person's data).
- The export is written in pages while it is read from the database, so its size does not matter
  for the memory of the Control Plane. If reading fails halfway, the connection is cut: a client
  must treat a download that did not end normally as failed. The audit records it either way.
- `DELETE /v1/admin/tenants/{t}/users/{u}` erases the user in one transaction: flow records
  and experience samples of their devices first, then the user row, which cascades to
  devices, posture, routes, mesh candidates, provisioning keys, groups and personal rules.
  It returns `api.UserErased` with the deleted device IDs and record counts.
- SCIM `DELETE /Users/{id}` uses the same erasure, so deprovisioning in the identity provider
  leaves nothing behind.
- Deleted devices stop working at once: the Control Plane authenticates device certificates
  against the devices table, and Edges accept only devices in their peer feed (an allowlist),
  which the Control Plane wakes for every erased device.
- Admin audit entries are kept. They record what admins did (method, path, actor), are
  needed for accountability, and the hash chain (ADR-0028) cannot drop single entries. They
  are removed by the audit retention.
- Export and erasure cover the Control Plane database. Edges hold flow records only in
  memory until they forward them, and keep no per-user store.

## Consequences

- Erasure is irreversible; the portal asks the admin to type the user's email to confirm.
- A user deleted in the portal but still present in the identity provider can enrol again
  through sign-in; deprovision in the identity provider first.
- Flow retention stays a Control Plane flag (`-flow-retention`) and audit retention stays
  365 days; per-tenant retention is a 1.x item. (Superseded by ADR-0039: per-tenant retention is part of 1.0.)
