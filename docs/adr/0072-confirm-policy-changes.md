# ADR-0072: Confirm policy changes

Status: Accepted (2026-12-24). Builds on [ADR-0071](0071-policy-history.md) (policy history),
[ADR-0027](0027-tenant-roles.md) (tenant roles), [ADR-0028](0028-audit-hash-chain.md) (admin audit),
[ADR-0033](0033-postgresql-and-replicas.md) (PostgreSQL and replicas) and
[ADR-0036](0036-user-data-export-and-erasure.md) (user erasure).

## Context

A tenant policy change can cut off the administrator who saved it (for example, by blocking access
to the Control Plane, DNS, or the identity provider) or cut off a whole office behind a Branch
Connector.

Restoring an earlier version from policy history ([ADR-0071](0071-policy-history.md)) recovers from
a bad save, but only when somebody can still reach the Control Plane to run the restore. When a
change cuts off the administrator, OpenSASE needs to undo the change on its own unless someone
confirms that access still works.

## Decision

### Optional confirmation window

- Confirmation is optional on each policy save (`PUT /v1/admin/tenants/{t}/policy?confirmWithin=`)
  and each policy restore (`POST /v1/admin/tenants/{t}/policy/versions/{v}/restore` with
  `confirmWithin` in `PolicyRestore`).
- The window is `60` to `3600` seconds (1 minute to 1 hour), or `0` to turn it off. Values outside
  that range are refused with `400 Bad Request`.
- The new policy takes effect at once and device snapshots are rebuilt immediately, so the
  administrator can verify real access before confirming.
- A save that does not change the stored policy writes no new version and does not wait for
  confirmation.
- A tenant's first policy cannot wait for confirmation (`ErrNoPreviousPolicy`), because there is no
  earlier policy to go back to.

### Database state and leader checks

Migration `0046_policy_pending.sql` adds the `policy_pending` table with at most one row per tenant
(`tenant_id`, `version`, `revert_to`, `deadline`, `reverted`).

- Storing the deadline in the database means Control Plane restarts and multiple replicas do not
  lose track of a waiting change.
- The leader replica runs a background loop (`policyConfirmLoop`) every 5 seconds to find due rows
  (`deadline <= now`) and undo them.
- While a change waits for confirmation, any other policy save or restore for that tenant returns
  `409 Conflict`. Confirming or undoing a version that is not the waiting version also returns
  `409 Conflict`.

### Confirming and undoing

- Any role that may edit the tenant policy (`policy-editor`, `admin`, and `super-admin`) can
  confirm or undo the waiting change, not only the original author. Every tenant role (`viewer` and
  up) can inspect the waiting change via `GET /v1/admin/tenants/{t}/policy/pending`.
- Undoing a waiting change (either by hand through `POST .../revert` or automatically at the
  deadline) writes the previous policy (`revert_to`) as a new version with origin `"revert"` and
  `restoredFrom` set to `revert_to`.
- Unlike a normal restore, the previous policy is not validated again during an undo, because it was
  already in force right before the waiting change and an automatic undo must not get stuck if a
  referenced resource changed meanwhile.
- An interrupted undo is finished later: `RevertPolicy` writes the reverted version and records its
  version number in `policy_pending.reverted` instead of deleting the row right away. The row stays
  until device snapshots are rebuilt and `PolicyRevertDone` deletes it. If the Control Plane stops
  between the database write and snapshot rebuild, the leader picks up the `reverted > 0` row on
  the next 5-second tick and finishes rebuilding the snapshots.

### Audit log

- Manual confirm and revert requests are audited like all other admin writes under `/v1/admin/`.
- An automatic undo at the deadline writes an audit log entry with actor `"system"` and method
  `"policy.revert"`, with the tenant policy path carrying `version`, `sha256`, and `undone` query
  parameters.

### User erasure while a change waits

If a user referenced in the `revert_to` version is erased while a change waits
([ADR-0036](0036-user-data-export-and-erasure.md)):

- The `revert_to` version is marked `erased = 2` (`policyErasedLay`).
- Every reader treats it as erased (`Erased: true`; diff and restore return `410 Gone`), while its
  sealed content stays in the database only until the waiting change is confirmed or undone.
- As soon as the change is settled, that temporary content is wiped (`erased = 1`, empty
  `content`). If the change was undone, the new `"revert"` version also stays marked erased because
  it holds the same policy content.

### Rolling upgrades with older replicas

Queries for waiting changes join `policy_pending` with `tenant_policy` on `(tenant_id, version)`.
If a Control Plane replica running an older release (which does not know `policy_pending`) saves a
newer policy over the waiting one, the join no longer matches: the stale row neither blocks later
saves nor undoes the newer policy, and the next save on a new replica cleans it up.

## Contract changes

In `pkg/api/types.go`:

- `PUT /v1/admin/tenants/{t}/policy?note=&confirmWithin=` accepts `confirmWithin` (`60` to `3600`
  seconds) and returns `409 Conflict` while another change waits.
- `PolicyRestore` gains `confirmWithin`; `POST /v1/admin/tenants/{t}/policy/versions/{v}/restore`
  returns `409 Conflict` while another change waits.
- `GET /v1/admin/tenants/{t}/policy/pending` returns `PolicyPending` (`version`, `revertTo`,
  `deadline`, `seconds`, `actor`, `note`; `version` is `0` when nothing waits). Accessible to every
  tenant role.
- `POST /v1/admin/tenants/{t}/policy/versions/{v}/confirm` returns `204 No Content`, or `409` if
  version `v` does not wait. Accessible to `policy-editor`, `admin`, and `super-admin`; audited.
- `POST /v1/admin/tenants/{t}/policy/versions/{v}/revert` undoes version `v` now and returns the
  new `PolicyVersion`, or `409` if version `v` does not wait. Accessible to `policy-editor`,
  `admin`, and `super-admin`; audited.
- `PolicyOriginRevert` (`"revert"`) is added as a policy version origin.

## Not included

- **Always asking for confirmation as a tenant setting:** confirmation is chosen per save or
  restore, not forced on every policy write for a tenant.
- **Trying a policy on a pilot group:** rolling out a policy change to a subset of devices before
  the rest of the tenant is not part of this change.

## Consequences

- Administrators can make risky policy changes without risking a lasting lockout of themselves or a
  branch office.
- Devices receive the new policy immediately so the change can be tested for real. A device that is
  offline during the waiting window simply receives the policy in force when it connects.
- Other policy saves and restores for the same tenant get `409 Conflict` while a change waits (for
  up to 1 hour), preventing stacked edits on top of an unconfirmed policy.
- Automatic undo survives Control Plane restarts and leader failovers, with at most a few seconds
  of jitter from the 5-second leader check.
- Automatic undos are traceable in both policy history (origin `"revert"`) and the tamper-evident
  audit log (actor `"system"`, method `"policy.revert"`).
