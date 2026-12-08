# How to add users and groups

Add users to your tenant directory so they can own devices and match user-scoped rules, private apps, and mesh rules. Groups come from your identity provider through OIDC, SAML, or SCIM.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- Sign in to the admin portal or set `$OPENSASE_URL`, `$OPENSASE_CA`, and `$OPENSASE_ADMIN_TOKEN` for `opensasectl`.
- If you use an external identity provider, set up [OIDC](set-up-oidc-sign-in.md), [SAML](set-up-saml-sign-in.md), or [SCIM](sync-users-with-scim.md) first so users and groups sync automatically.

## Steps

=== "Portal"

    1. Open **Users** in the navigation menu.
    2. Click **New user**.
    3. Enter the user's **Email** and **Name**.
    4. Click **Save** (the Control Plane generates the user **ID**).

=== "CLI"

    `opensasectl` has no standalone `user add` command. For initial setup, `bootstrap` creates a tenant, one user, and a provisioning key:

    ```sh
    opensasectl bootstrap -tenant <tenant> -user-id <user-id> -email <email> -name "<name>"
    ```

    To add a user directly through the Admin API (requires the `admin` role):

    ```sh
    curl --cacert <root.crt> -X POST \
      -H "Authorization: Bearer $OPENSASE_ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      -d '{"id":"<user-id>","email":"<email>","name":"<name>"}' \
      https://<controlplane>:9443/v1/admin/tenants/<tenant>/users
    ```

    To export or permanently delete a user and all their data (`admin` role required):

    ```sh
    opensasectl user export -tenant <tenant> -user <user-id> -out user-export.json
    opensasectl user erase -tenant <tenant> -user <user-id> -yes
    ```

### How groups work

OpenSASE does not manage groups manually in the portal. Groups arrive from your identity provider in two ways:

- **At sign-in:** When a user enrolls or signs in through OIDC (`groups` claim) or SAML (configured **Group attribute**), the Control Plane creates the user if needed and stores their groups.
- **Through SCIM 2.0:** Your identity provider creates, updates, and deletes `Users` and `Groups` at `/scim/v2/<tenant>`. Every group membership change recompiles the members' policy snapshots.

## Check that it works

1. Open **Users** in the portal and confirm the user appears with their **ID**, **Email**, and **Name**.
2. To verify group-scoped rules, enroll a device for the user and run a check on [Policy test](test-a-policy.md).

## If something goes wrong

- **HTTP 403 Forbidden:** Your token has the `policy-editor` or `viewer` role. Adding, exporting, or deleting users requires the tenant `admin` role or super-admin.
- **HTTP 409 Conflict:** A user with that ID already exists in the tenant.
- **Deleted user reappears:** If SSO or SCIM is active, remove the user in the identity provider first, or they can enroll again on their next sign-in.
- **Group rule does not match:** Confirm the group name in the rule matches the exact string sent by your identity provider.

## Related

- [How to create a provisioning key](create-a-provisioning-key.md)
- [How to sync users and groups with SCIM 2.0](sync-users-with-scim.md)
- [How to write firewall rules](write-firewall-rules.md)
- [Users, sign-in and admin tokens](../admin/identity.md)
- [CLI reference](../reference/cli.md)
