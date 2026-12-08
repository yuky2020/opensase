# How to sync users and groups with SCIM 2.0

Connect your identity provider's SCIM 2.0 provisioning client to OpenSASE so user accounts, group memberships, and offboarding stay in sync automatically.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- Have a tenant `admin` token (or super-admin token) and the Control Plane root CA certificate (`<root.crt>`).
- Check that your identity provider's SCIM client supports TLS 1.3 with `X25519MLKEM768` post-quantum key exchange.

## Steps

1. Create a SCIM bearer token for your tenant by calling the Admin API. The token (`osscim_...`) is shown only once and replaces any previous SCIM token for that tenant:

    ```sh
    curl --cacert <root.crt> -X POST \
      -H "Authorization: Bearer $OPENSASE_ADMIN_TOKEN" \
      https://<controlplane>:9443/v1/admin/tenants/<tenant>/scim-token
    ```

    The response returns `token` (`osscim_...`) and `baseUrl` (`https://<controlplane>:9443/scim/v2/<tenant>`).

2. In your identity provider's SCIM 2.0 settings, enter:
    - **SCIM base URL:** `https://<controlplane>:9443/scim/v2/<tenant>`
    - **Authentication:** Bearer token (`Authorization: Bearer osscim_...`)
3. Enable provisioning for **Users** and **Groups** in your identity provider and start an initial sync.

### What SCIM changes do in OpenSASE

- **Create or update a user (`POST`/`PUT`/`PATCH /Users`):** Syncs user email, display name, and external ID.
- **Deactivate a user (`active: false`):** Immediately revokes all of the user's devices and blocks new enrollment.
- **Delete a user (`DELETE /Users/{id}`):** Permanently erases the user and all their devices, flow records, experience samples, and personal rules.
- **Update group members (`POST`/`PUT`/`PATCH`/`DELETE /Groups`):** Recompiles policy snapshots for affected members so group-scoped firewall rules update automatically.

!!! warning "Post-quantum TLS"
    The Control Plane accepts only TLS 1.3 with `X25519MLKEM768`. Current Go, Java, and OpenSSL 3.5 SCIM clients support it; many hosted identity providers do not yet.

## Check that it works

1. Trigger a sync in your identity provider and verify it succeeds with HTTP 200/201 responses.
2. Open **Users** in the admin portal and confirm the synced users appear.
3. To test the endpoint directly with your SCIM token:

    ```sh
    curl --cacert <root.crt> \
      -H "Authorization: Bearer osscim_..." \
      https://<controlplane>:9443/scim/v2/<tenant>/Users
    ```

## If something goes wrong

- **TLS handshake failure from the IdP:** Your identity provider's SCIM client does not support `X25519MLKEM768` key exchange or does not trust the Control Plane certificate.
- **HTTP 401 Unauthorized:** The SCIM token is wrong or was replaced by a newer `POST /scim-token` call. Generate a new token and update the identity provider.
- **HTTP 403 when creating the SCIM token:** Only the tenant `admin` role or super-admin can call `POST /v1/admin/tenants/<tenant>/scim-token`.
- **Filter query unsupported:** The SCIM endpoint supports `userName eq`, `externalId eq`, and `displayName eq` filters, plus `startIndex` and `count` pagination.

## Related

- [How to add users and groups](add-users-and-groups.md)
- [How to revoke a lost or stolen device](revoke-a-device.md)
- [Users, sign-in and provisioning](../operations/identity.md)
- [Admin and device API reference](../reference/admin-api.md)
