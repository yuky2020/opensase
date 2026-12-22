# How to set up OpenID Connect sign-in

Connect your tenant to an OpenID Connect (OIDC) identity provider so portal administrators can sign in with their organization accounts and users can enroll devices with SSO.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- If SAML is already configured for this tenant, remove it first. A tenant uses either OIDC or SAML, not both.
- Register a web application in your identity provider with the redirect URL `https://<controlplane>:9443/v1/auth/oidc/callback` and note its **Issuer URL**, **Client ID**, and **Client secret**.
- If your identity provider is on a private address (for example `10.0.0.5`), ask the operator to start the Control Plane with `-oidc-allow-private` (or `OPENSASE_OIDC_ALLOW_PRIVATE=1`; Helm: `oidcAllowPrivate: true`). By default only public addresses are allowed.
- Configure your identity provider to include a `groups` claim in the ID token (signed with `RS256` or `ES256`). In Keycloak, add a **Group Membership** mapper to the client with the claim name `groups` and **Full group path** off.

## Steps

=== "Portal"

    1. Open **Single sign-on** in the navigation menu and select the **OIDC** tab.
    2. Click **Configure SSO** (or **Edit** to change an existing setup).
    3. Enter the **Issuer URL** (must use `https://`; `http://` is allowed on `localhost` for testing).
    4. Enter the **Client ID** and **Client secret**. (When editing, leave **Client secret** empty to keep the stored secret.)
    5. Under **Group to role mapping**, add at least one mapping from an **Identity provider group** to a **Tenant role** (`admin`, `policy-editor`, or `viewer`). Click **Add group mapping** for more rows.
    6. Click **Save**.
    7. Copy the **Redirect URL** shown on the screen and verify it is registered in your identity provider.

=== "CLI"

    Save the client secret to a `0600` file, then run `opensasectl oidc set`:

    ```sh
    opensasectl oidc set -tenant <tenant> \
      -issuer https://idp.example.com \
      -client-id <client-id> \
      -client-secret-file /path/to/client-secret \
      -group "sase-admins=admin" \
      -group "sase-editors=policy-editor" \
      -group "sase-viewers=viewer"
    ```

    To inspect or remove the configuration:

    ```sh
    opensasectl oidc get -tenant <tenant>
    opensasectl oidc delete -tenant <tenant>
    ```

!!! warning "Post-quantum TLS"
    The Control Plane accepts only TLS 1.3 with `X25519MLKEM768`, also when the identity provider sends the browser back to it. Verify that your administrators' browsers support it before relying on SSO. The identity provider itself needs only ordinary TLS.

## Check that it works

1. Open the admin portal login page in a private browser window.
2. Under **Sign in with your organisation**, enter your **Tenant ID** and click **Sign in with your organisation**.
3. Sign in at your identity provider. Confirm the portal opens with the highest role mapped to your groups (`admin` > `policy-editor` > `viewer`). Sessions last 1 hour.
4. Or run `opensasectl oidc get -tenant <tenant>` and verify `has secret` is `true` and the group mappings match.

## If something goes wrong

- **HTTP 409 ("Remove the SAML configuration first"):** Delete the tenant's SAML configuration before saving OIDC.
- **Sign-in refused after IdP authentication:** The user's ID token `groups` claim did not match any mapped group. Check the **Audit** page for the refused sign-in and verify the exact group name.
- **"The identity provider refused the sign-in (`invalid_scope`)":** The provider does not know a scope that OpenSASE asks for: `openid`, `email`, `profile`, and `groups` if the provider lists it. Allow them for the client. Release 1.0 always asks for `groups`: there, also create a `groups` client scope in Keycloak.
- **Invalid signature or token rejected:** The Control Plane accepts only `RS256` and `ES256` ID token signatures and verifies issuer, audience, and nonce.
- **"identity provider is not on a public address" when saving, or sign-in fails with a provider error after an upgrade to 1.1:** The provider is on a private address. The operator must turn on `-oidc-allow-private` and restart the Control Plane.
- **HTTP 403 Forbidden:** Changing OIDC settings requires the tenant `admin` role or super-admin.

## Related

- [How to let users enroll devices with SSO](enroll-devices-with-sso.md)
- [How to set up SAML 2.0 sign-in](set-up-saml-sign-in.md)
- [How to give someone admin access](give-admin-access.md)
- [Users, sign-in and admin tokens](../admin/identity.md)
- [ADR-0031: Portal OIDC sign-in](../adr/0031-portal-oidc-sign-in.md)
