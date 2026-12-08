# How to set how long flows and experience data are kept

Configure per-tenant retention for flow records and digital experience samples to meet your privacy rules or compliance needs. You can keep data from `1` to `365` days, or use `0` to follow the Control Plane default.

**Who:** Tenant admin (role: `admin` to change settings; `policy-editor` and `viewer` can view them)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a tenant `admin` token.

!!! warning "Shortening retention permanently deletes older records"
    The Control Plane cleanup loop runs every 10 minutes. Lowering a retention value permanently deletes records older than the new window at the next run.

## Steps

=== "Portal"

    1. Open **Settings** in the navigation menu and scroll to **Data retention**.
    2. Enter **Flow records (days)** (`0` for the Control Plane default, or `1` to `365`).
    3. Enter **Experience samples (days)** (`0` for the Control Plane default, or `1` to `365`).
    4. Click **Save**.

=== "CLI"

    1. View the current retention settings:

        ```sh
        opensasectl retention get -tenant <tenant>
        ```

    2. Set retention for flow records, experience samples, or both (pass `0` to restore the Control Plane default):

        ```sh
        opensasectl retention set -tenant <tenant> -flows 30 -experience 14
        ```

## What cannot be changed per tenant

- **Admin audit:** Kept for `365` days globally across all tenants. The audit log is a single hash chain shared across tenants, so individual tenants cannot shorten or extend it.
- **Control Plane default:** When a tenant sets `0`, the Control Plane uses its `-flow-retention` flag (default `7` days).

## Check that it works

1. In the portal, confirm the **Data retention saved** message appears and the new day counts remain displayed after refreshing.
2. With the CLI, run `opensasectl retention get -tenant <tenant>` and verify `Flow records` and `Experience samples` match your values.
3. Wait about 10 minutes after shortening retention, then check **Activity** or **Experience** to confirm older records were removed.

## If something goes wrong

- **Fields are read-only or API returns HTTP `403`:** Changing data retention requires the tenant `admin` role (`policy-editor` and `viewer` are read-only).
- **Value is rejected:** Enter a whole number from `0` to `365`.
- **Log export reports dropped rows after shortening retention:** If a SIEM destination is lagging and records expire before they are shipped, those rows are skipped and counted as dropped. Export to a SIEM with [How to export flows and audit logs to a SIEM or webhook](export-logs-to-a-siem.md) before shortening retention.

## Related

- [How to export flows and audit logs to a SIEM or webhook](export-logs-to-a-siem.md)
- [How to export or erase a user's data](export-or-erase-user-data.md)
- [ADR-0039: Per-tenant data retention](../adr/0039-per-tenant-retention.md)
