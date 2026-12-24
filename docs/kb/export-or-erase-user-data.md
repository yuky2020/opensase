# How to export or erase a user's data

Answer GDPR-style data subject access requests by exporting all data the Control Plane stores for one user, or permanently erase a user and all of their devices and telemetry.

**Who:** Tenant admin (role: `admin` only)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a tenant `admin` token.
- If your tenant uses SSO (OIDC or SAML) or SCIM, remove or disable the user in your identity provider **before** erasing them in OpenSASE. Otherwise, the user can enroll again through sign-in.

!!! warning "Erasure cannot be undone"
    Erasing a user immediately disconnects all of their devices and permanently deletes the user, devices, posture reports, authorized routes, mesh candidates, provisioning keys, group memberships, personal rules, flow records, and experience samples in one transaction.

## Steps

### Export a user's data

=== "Portal"

    1. Open **Users** in the navigation menu.
    2. Find the user row and click the **Export data** (download) icon.
    3. Save the downloaded JSON file (`opensase-user-<userId>-YYYYMMDD.json`).

=== "CLI"

    ```sh
    opensasectl user export -tenant <tenant> -user <user-id> -out user-export.json
    ```

    `opensasectl` writes the file with mode `0600` (or prints to stdout if `-out` is omitted).

The export contains the user record, groups, devices with their latest posture report, personal rule layer, identity at the OpenID provider, security events from the identity provider, flow records, and experience samples stored in the Control Plane database.

### Erase a user and all their data

=== "Portal"

    1. Open **Users** in the navigation menu.
    2. Find the user row and click the **Delete user and data** (trash) icon.
    3. Type the user's email address to confirm, then confirm deletion.

=== "CLI"

    ```sh
    opensasectl user erase -tenant <tenant> -user <user-id> -yes
    ```

## What stays after erasure

- **Policy history versions** that name the user's email address, user ID, or one of their device IDs have their stored content removed (and any note naming them cleared). Their version number, date, author, and SHA-256 fingerprint stay for audit continuity, and the policy currently in force is not changed. A person's name in free text is not searched.
- **Security events** from the identity provider ([article](receive-identity-provider-events.md)) stay until they are 8 days old, without any link to the user.
- **Admin audit entries** are kept for accountability (365 days global retention) because they record admin actions and are part of the tamper-evident hash chain. Both export (`POST`) and erasure (`DELETE`) are recorded in the admin audit log.
- **Edges** hold flow records only in memory until they forward them to the Control Plane and keep no per-user database.

## Check that it works

1. After exporting, open the JSON file and verify it contains the user, devices, flows, and experience sections.
2. After erasing, confirm the portal shows the deletion summary (devices, flow records, and experience samples deleted) and that the user no longer appears under **Users** or **Devices**.
3. Open **Audit** to confirm the export or erasure action was recorded.

## If something goes wrong

- **HTTP `403` when exporting or erasing:** Only the tenant `admin` role (or super-admin) can export or erase user data. `policy-editor` and `viewer` roles are refused.
- **`erasure cannot be undone; pass -yes`:** The CLI requires `-yes` to confirm permanent deletion.
- **Erased user reappears later:** Remove the user in your identity provider (OIDC/SAML/SCIM) so they cannot sign in and re-enroll.

## Related

- [How to set how long flows and experience data are kept](set-data-retention.md)
- [How to review activity, security events and the audit log](review-activity-and-audit.md)
- [ADR-0036: User data export and erasure](../adr/0036-user-data-export-and-erasure.md)
