# How to review activity, security events and the audit log

Inspect connection flows, review blocks and detections from web security features, review admin changes, and verify the tamper-evident audit hash chain.

**Who:** Tenant admin (role: `admin`, `policy-editor`, or `viewer`) for activity, security events, and tenant audit; Operator (super-admin) to verify the audit hash chain
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a token for your tenant (or the super-admin token for audit chain verification).

## Steps

### 1. Review flows in Activity

=== "Portal"

    1. Open **Activity** in the navigation menu.
    2. Choose the **Period** and, if needed, the verdict, the kind of event, the device, the user or the domain. These filters search every stored event. A domain includes its subdomains.
    3. Click **Load more** for older events, 100 at a time.
    4. Under **Filter the loaded events**, narrow what is on the page by layer, place (`device`, `device-mesh`, `edge`, `cloud`), IP address, port, app or rule.
    5. Turn on **Auto refresh (10 s)** while testing a new rule. It pauses after **Load more**.

    Searches about a person or a device are recorded in the audit log: who searched, whose events and which period, but not the domain.

=== "CLI"

    ```sh
    opensasectl flows -tenant <tenant> -limit 100
    ```

    Add `-json` for raw JSON output.

### 2. Review Security events

1. Open **Security events** in the navigation menu.
2. Choose the **Period**. The numbers on the chips count every stored event of that period.
3. Click a chip at the top (**All**, **DLP**, **Malware**, **URL rule**, **Category**, **SafeSearch**, **SaaS**, or **Inspection**) to filter events.
4. Check **Time**, **Kind**, **Rule**, **Host**, **Device**, and whether the event was **Blocked** or **Logged** (for allow-and-log rules). Matched sensitive data is never stored.

### 3. Review the Audit log and verify the hash chain

=== "Portal"

    1. Open **Audit** in the navigation menu to view every admin write on the tenant (**Time**, **Actor**, **Action**, **Path**, **Result**).
    2. When signed in as **super-admin**, check the verification card at the top: **Audit chain intact: N entries verified**, with the head entry ID and SHA-256 hash. Copy and store the head hash outside OpenSASE so you can detect history tampering later.

=== "CLI"

    1. List recent admin audit entries:

        ```sh
        opensasectl audit -tenant <tenant> -limit 100
        ```

    2. As **super-admin**, verify the audit hash chain (optionally checking against an earlier saved head):

        ```sh
        opensasectl audit verify
        opensasectl audit verify -id <entry-id> -hash <saved-sha256>
        ```

## Check that it works

1. Trigger a test block or policy edit, then refresh **Activity**, **Security events**, or **Audit** to confirm the new entry appears.
2. Run `opensasectl audit verify` as super-admin and expect `audit chain OK` with exit code `0`.

## If something goes wrong

- **Audit verification card is not visible in the portal (or `audit verify` returns HTTP `403`):** Hash chain verification (`GET /v1/admin/audit/verify`) is super-admin only because the hash chain spans all tenants.
- **`audit chain broken at entry N`:** An audit entry in the database was altered or deleted. Investigate database access immediately and compare against your externally saved head hashes.
- **Allowed DNS queries do not appear in Activity:** Allowed DNS queries are logged only when **Log allowed queries** (`dns.logQueries`) is turned on under **DNS**. Blocked queries are always logged.
- **"Older events are still being indexed":** After the upgrade, the Control Plane indexes the events it already had in the background. Until it ends, a search can miss events older than the time shown.
- **The search took too long:** Choose a shorter period, or add a device, a user or a domain.
- **Older flows are missing:** Flows expire after your tenant's retention window (default 7 days). See [How to set how long flows and experience data are kept](set-data-retention.md).

## Related

- [How to set how long flows and experience data are kept](set-data-retention.md)
- [How to export flows and audit logs to a SIEM or webhook](export-logs-to-a-siem.md)
- [Activity, events and audit](../admin/activity.md)
- [ADR-0028: Audit hash chain](../adr/0028-audit-hash-chain.md)
- [ADR-0070: Event search](../adr/0070-event-search.md)
