# How to give someone admin access

Grant someone scoped administrative access to your tenant using tenant roles (`admin`, `policy-editor`, or `viewer`) through a tenant admin token or single sign-on.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- Choose the least-privileged role needed:
    - `admin`: full control over this tenant (users, devices, policy, private apps, connectors, admin tokens, SSO, settings). Cannot access other tenants, create tenants, or manage Edges.
    - `policy-editor`: read everything in this tenant, run **Policy test**, and edit the tenant policy (`PUT /v1/admin/tenants/{t}/policy`).
    - `viewer`: read-only access to this tenant, plus **Policy test**.
- If you want administrators to sign in with their directory account instead of a static token, map their IdP groups in [OIDC sign-in](set-up-oidc-sign-in.md) or [SAML 2.0 sign-in](set-up-saml-sign-in.md).

If you do not use an external identity provider, you can create [local users](create-local-users.md) with a password, an authenticator code (TOTP), and optional network or country limits for the portal instead of issuing static tokens.

## Steps

=== "Portal"

    1. Open **Admin tokens** in the navigation menu.
    2. Click **New admin token**.
    3. Enter a **Name** describing who or what uses the token (for example `ops team` or `ci-policy`).
    4. Enter the **Role**: `admin`, `policy-editor`, or `viewer` (default `admin`).
    5. Enter **Valid for (days)** from `1` to `365` (default `90`).
    6. Click **Save**.
    7. Copy the token (`osa_...`) immediately and store it in a password manager. It is shown only once.
    8. Click **Close**.

=== "CLI"

    Create a tenant admin token and write it to a `0600` file (default validity `90d`, maximum 365 days):

    ```sh
    opensasectl admin-token add -tenant <tenant> \
      -name "Security operator" \
      -role policy-editor \
      -valid-for 720h \
      -token-out operator.token
    ```

    To list or revoke tokens:

    ```sh
    opensasectl admin-token list -tenant <tenant>
    opensasectl admin-token revoke -tenant <tenant> -id <token-id>
    ```

### How the recipient uses the token

- **Portal:** Paste the token into **Admin token** on the login page and click **Sign in**.
- **CLI:** Pass `-token-file operator.token` or set `$OPENSASE_ADMIN_TOKEN`. Avoid `-token` on the command line because it appears in process listings.

## Check that it works

1. Open **Admin tokens** in the portal and confirm the new token is listed with status **Active** and the expected **Role**.
2. Have the recipient verify their token and role with:

    ```sh
    opensasectl -token-file operator.token whoami
    ```

    Expected output: `tenant <role> of <tenant> (token <token-id>)`.

## If something goes wrong

- **HTTP 403 Forbidden when creating a token:** Only the tenant `admin` role or super-admin can create or revoke admin tokens.
- **Token cannot see other tenants or Edges:** Tenant admin tokens (`osa_...`) are scoped to one tenant. Accessing another tenant returns HTTP 404; super-admin routes return HTTP 403.
- **Accidental self-revocation:** The token of your current portal session is marked **(this session)**. Revoking it signs you out immediately.
- **Lost token secret:** Raw tokens are never shown again. Revoke the lost token and create a new one.

## Related

- [How to create and manage local users](create-local-users.md)
- [How to set up OpenID Connect sign-in](set-up-oidc-sign-in.md)
- [How to set up SAML 2.0 sign-in](set-up-saml-sign-in.md)
- [Users, sign-in and admin tokens](../admin/identity.md)
- [ADR-0027: Tenant roles](../adr/0027-tenant-roles.md)
