# ADR-0071: Policy history

Status: Accepted (2026-12-24). Builds on [ADR-0005](0005-policy-language.md) (policy language),
[ADR-0027](0027-tenant-roles.md) (tenant roles), [ADR-0028](0028-audit-hash-chain.md) (admin audit),
[ADR-0036](0036-user-data-export-and-erasure.md) (user erasure) and
[ADR-0062](0062-sealed-secrets-and-admin-guessing-limit.md) (sealed secrets).

## Context

The Control Plane kept only the latest `TenantPolicy` per tenant (`tenant_policy`). When a policy
save broke access or turned off a protection, administrators had no way to see what had changed or
go back to a known-good version unless they kept policy files outside OpenSASE.

The admin audit log recorded who called `PUT /v1/admin/tenants/{t}/policy` and when, but not what
changed in the policy or which version was written.

## Decision

### Storage and versions

Migration `0045_policy_versions.sql` adds a `policy_versions` table keyed by `(tenant_id, version)`
with an index on `at`.

- **Same transaction as the save:** `Store.UpdateTenantPolicy` writes the new `policy_versions` row
  in the same database transaction as `tenant_policy`, using `tenant_policy.version` as the version
  number.
- **Identical save writes nothing:** If the marshalled JSON of the submitted policy is identical to
  the stored policy, no new version is written and the current version is returned.
- **Baseline on upgrade:** At startup (`RecordPolicyBaselines`) and before the next write, any
  tenant policy that does not yet have a matching row in `policy_versions` is recorded as a version
  with origin `"baseline"` and no author, so history starts with the policy that was in force before
  the upgrade.
- **Optional note:** Each save or restore accepts an optional note (up to 500 characters, one line
  of printable text) kept with the version metadata.
- **Compressed and sealed:** Each version's JSON is gzip-compressed and sealed with AES-256-GCM
  under the installation key (`ca-kek.key`, [ADR-0062](0062-sealed-secrets-and-admin-guessing-limit.md)),
  with associated data `policy-version:<tenant_id>:<version>` binding the ciphertext to its tenant
  and version number.
- **Fingerprint and audit link:** Each version stores the SHA-256 of its JSON content. Every read
  (`GetPolicyVersion`) checks the decompressed bytes against that SHA-256. Each policy save and
  restore adds `version` and `sha256` to the audit log entry path so the tamper-evident audit chain
  pins the exact policy version that was written.
- **Key rotation:** `opensasectl store rotate-kek` (`Store.RekeySecrets`) re-seals all non-erased
  policy versions one row at a time inside the same rotation transaction.

### Comparison on the server

Versions are never returned as raw policy documents from the history endpoints, because a policy
can contain secrets (HTTP header values and credentials or query tokens in custom blocklist URLs).

Instead, the Control Plane compares two versions on the server (`GET /v1/admin/tenants/{t}/policy/diff`):

- Comparison runs on the JSON structure of `TenantPolicy`, so future policy fields are compared
  automatically.
- Lists of objects are matched by element ID (or by header name and domains, category, zone, or
  DNS record name and type), reporting `added`, `removed`, `changed`, and `reordered` entries.
- Plain lists report up to 100 added and 100 removed values with full counts; one response returns
  up to 1,000 changes plus an `omitted` count.
- Web header values (`web.headers[].value`) and the credentials, query, and fragment of custom
  blocklist URLs (`customLists[].url`) are compared for equality through placeholders and never
  sent in the diff. When they change, the diff sets `hidden: true` without values.

### Restore

Restoring an earlier version (`POST /v1/admin/tenants/{t}/policy/versions/{v}/restore`) runs
through the same path as a normal policy save:

- The older policy is validated again against the tenant as it exists today (for example, sites,
  connectors, isolation nodes, or categories may have been removed since that version was saved).
  If validation fails, the restore returns `400 Bad Request` and changes nothing.
- The endpoint accepts `If-Match` against the current policy's `ETag` and returns `412 Precondition
  Failed` if another administrator changed the policy in the meantime.
- A successful restore creates a new version with origin `"restore"` and `restoredFrom` set to the
  source version number, records an audit entry, and recompiles all device snapshots.

### Retention and user erasure

- **Retention:** The maintenance loop deletes versions older than 365 days, while always keeping at
  least the newest 20 versions of every tenant regardless of age.
- **User erasure:** When a user is erased ([ADR-0036](0036-user-data-export-and-erasure.md)), the
  Control Plane scans that tenant's policy versions and removes the stored content (`erased = 1`,
  empty `content`) of any version whose policy holds the user's email address, user ID, or any of
  their device IDs, and clears any note that names them. Version number, timestamp, author, origin,
  and SHA-256 fingerprint remain for audit continuity. A person's plain name in free text is not
  searched, and the policy currently in force is not modified. Erased versions return `410 Gone` on
  restore and on comparison (except that the policy currently in force can still be compared).

### Access control

- **Viewers**, **policy editors**, **admins**, and the **super-admin** can list policy versions and
  compare versions.
- **Policy editors**, **admins**, and the **super-admin** can restore a version. Restores are
  recorded in the admin audit log.

## Contract changes

In `pkg/api/types.go`:

- `PUT /v1/admin/tenants/{t}/policy?note=` accepts an optional `note` query parameter.
- `GET /v1/admin/tenants/{t}/policy/versions?before=&limit=` returns `PolicyVersions` (newest
  first; `limit` 1 to 200, default 50; `next` cursor for pagination).
- `GET /v1/admin/tenants/{t}/policy/diff?from=&to=` returns `PolicyDiff` (`from`, `to`, `changes`,
  `omitted`), or `404` / `410`.
- `POST /v1/admin/tenants/{t}/policy/versions/{v}/restore` takes `PolicyRestore` (`note`), honors
  `If-Match`, and returns the new `PolicyVersion`, or `400` / `404` / `410` / `412`.
- `UserErased` gains `policyVersions`, counting history versions whose content was erased.

## Not included

- **Automatic revert when a change is not confirmed:** reverting a policy on its own if an
  administrator does not confirm it within a time window is left for a later step.
- **Staged rollout on a pilot group:** testing a new policy version on a subset of devices before
  applying it to the whole tenant is not part of this change.

## Consequences

- Administrators can see what changed between any two kept versions and recover from a bad policy
  save from the portal (**Policy > History**) or with `opensasectl`.
- Secrets stored inside policies (web header values and blocklist URL credentials or tokens) stay
  sealed at rest and are never exposed by history or diff APIs.
- Database size grows modestly with each distinct policy save, bounded by gzip compression and the
  365-day / minimum-20-version retention window.
- Restoring an older version that references deleted sites, connectors, or categories fails safely
  with `400` instead of writing a broken policy.
- Erasing a user removes historical policy snapshots that referenced their identifiers, which means
  those specific versions can no longer be compared or restored afterward.
