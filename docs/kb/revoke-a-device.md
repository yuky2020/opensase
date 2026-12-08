# How to revoke a lost or stolen device

Revoke a device when it is lost, stolen, or decommissioned so its certificate is rejected and its active sessions end.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- Identify the device name or **ID** under **Devices** (or with `opensasectl devices -tenant <tenant>`).

## Steps

=== "Portal"

    1. Open **Devices** in the navigation menu.
    2. Find the device row and click **Revoke**.
    3. Confirm the revocation dialog.

=== "CLI"

    1. List the tenant's devices to find the device ID:

        ```sh
        opensasectl devices -tenant <tenant>
        ```

    2. Revoke the device:

        ```sh
        opensasectl revoke -tenant <tenant> -device <device-id>
        ```

### What happens to its sessions

- **Control Plane:** The device certificate is rejected immediately on all mTLS routes (`/v1/snapshot`, `/v1/renew`, `/v1/decide`, `/v1/self/rules`).
- **Edges:** The Control Plane removes the device from the Edge peer list. Edges drop the device's active WireGuard tunnel session on the next peer sync and refuse any new session setup.
- **Direct mesh links:** Any peer with a direct WireGuard link to the revoked device tears the link down at the next peer poll (within about 60 seconds).
- **Permanent:** Revocation cannot be undone. If the device is recovered, unenroll it locally and enroll it again with a new [provisioning key](create-a-provisioning-key.md) or [SSO](enroll-devices-with-sso.md).

!!! note
    To revoke every device of a user at once when an employee leaves, deactivate the user in your identity provider (if [SCIM](sync-users-with-scim.md) is configured) or delete the user on the **Users** screen (**Delete user and data**).

## Check that it works

1. Open **Devices** in the portal and confirm the device's **Status** shows **Revoked**.
2. Or run `opensasectl devices -tenant <tenant>` and verify the `REVOKED` column is `true`.
3. Check **Audit** to confirm the `POST /v1/admin/tenants/<tenant>/devices/<device-id>/revoke` action was recorded.

## If something goes wrong

- **HTTP 403 Forbidden:** Revoking devices requires the tenant `admin` role or super-admin.
- **HTTP 404 Not Found:** Check that the device ID belongs to the selected tenant.
- **User can enroll a new device after revocation:** Revoking one device does not block the user account. To stop the user from enrolling again, remove or deactivate them in your identity provider (and SCIM) or erase the user in **Users**.

## Related

- [How to add users and groups](add-users-and-groups.md)
- [How to sync users and groups with SCIM 2.0](sync-users-with-scim.md)
- [How to create a provisioning key](create-a-provisioning-key.md)
- [CLI reference](../reference/cli.md)
