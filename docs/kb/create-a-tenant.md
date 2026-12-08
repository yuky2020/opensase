# How to create a tenant and its first admin

Create a new isolated tenant on the Control Plane and issue a scoped tenant admin token for its first administrator.

**Who:** Operator (super-admin)
**Before you start:**

- Have a running Control Plane ([How to deploy OpenSASE with Docker Compose](deploy-with-docker-compose.md) or [How to deploy on Kubernetes](deploy-on-kubernetes.md)).
- Have the super-admin bearer token (`OPENSASE_ADMIN_TOKEN`). Tenant admin tokens cannot create tenants and receive HTTP `403`.

## Steps

=== "Portal"

    1. Sign in to the admin portal (`https://<control-host>:9443/admin/`) with the super-admin token.
    2. Open **Tenants** in the left navigation bar.
    3. Click **New tenant**.
    4. Enter the tenant **Name** and an optional **ID** (letters, digits, `.`, `_`, `-`; generated automatically if left empty).
    5. Click **Create**. The new tenant is selected automatically.
    6. Open **Admin tokens** and click **New admin token**.
    7. Enter a **Name** (for example `acme ops`), set **Role** to `admin`, and enter **Valid for (days)** (`1` to `365`).
    8. Click **Create**. Copy the token immediately (it is shown only once) and deliver it securely to the tenant administrator.

=== "CLI"

    1. Create the tenant, an initial user, and a device provisioning key with `bootstrap`:

        ```sh
        opensasectl bootstrap \
          -tenant <tenant-id> \
          -tenant-name "<Tenant Name>" \
          -user-id <user-id> \
          -email <user@example.com> \
          -control-url https://<control-host>:9443
        ```

    2. Issue a scoped `admin` token for the tenant and write it to a mode `0600` file:

        ```sh
        opensasectl admin-token add \
          -tenant <tenant-id> \
          -name "tenant ops" \
          -role admin \
          -valid-for 720h \
          -token-out tenant-admin.token
        ```

    3. Deliver `tenant-admin.token` securely to the tenant administrator and remove your local copy.

!!! note "Tenant isolation"
    A tenant admin token (prefix `osa_`) can manage only its own tenant. Requests to other tenants return HTTP `404`, and super-admin routes return HTTP `403`.

## Check that it works

Test the new tenant admin token with `opensasectl whoami`:

```sh
opensasectl -token-file tenant-admin.token whoami
```

The output shows the tenant ID and the `admin` role. The tenant administrator can also sign in at `https://<control-host>:9443/admin/` with this token and see only their tenant.

## If something goes wrong

- **`HTTP 403 Forbidden` when creating a tenant:** You are authenticated with a tenant admin token instead of the super-admin token.
- **Invalid tenant ID error:** Use only letters, digits, `.`, `_`, and `-`, starting with a letter or digit.
- **Lost token after closing the dialog:** Tenant admin tokens are shown only once. Revoke the lost token under **Admin tokens** (or `opensasectl admin-token revoke -tenant <tenant-id> -id <id>`) and create a new one.

## Related

- [Users, sign-in and admin tokens](../admin/identity.md)
- [CLI reference — bootstrap](../reference/cli.md#bootstrap)
- [CLI reference — admin-token add](../reference/cli.md#admin-token-add)
- [ADR-0016: Tenant admin tokens](../adr/0016-tenant-admin-tokens.md)
- [ADR-0027: Tenant roles](../adr/0027-tenant-roles.md)
