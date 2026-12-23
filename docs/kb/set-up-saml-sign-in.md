# How to set up SAML 2.0 sign-in

Connect your tenant to a SAML 2.0 identity provider for portal sign-in and SSO device enrollment.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- If OIDC is already configured for this tenant, remove it first. A tenant uses either OIDC or SAML, not both.
- Obtain your identity provider's metadata HTTPS URL or metadata XML file, and the name of the SAML assertion attribute that carries group memberships (for example `groups`).

## Steps

### 1. Register OpenSASE in your identity provider

Open **Single sign-on** in the portal and select the **SAML** tab. Under **Service Provider (give to your IdP)**, copy these values into your identity provider (or click **Download metadata**):

- **Entity ID:** `https://<controlplane>:9443/v1/auth/saml/<tenant>/metadata`
- **ACS URL:** `https://<controlplane>:9443/v1/auth/saml/<tenant>/acs` (HTTP-POST binding)
- **Metadata URL:** `https://<controlplane>:9443/v1/auth/saml/<tenant>/metadata`

Configure your identity provider to sign the SAML `Response` or `Assertion` with RSA-SHA256 or stronger (SHA-1 is refused) and to send the user's groups in a SAML attribute.

### 2. Configure the identity provider in OpenSASE

=== "Portal"

    1. On the **SAML** tab under **Identity Provider**, select **Metadata URL** or **Paste metadata XML**.
    2. Enter the **IdP metadata URL** (must start with `https://`) or paste the **IdP metadata XML**. Prefer the URL: the Control Plane reads it again every 6 hours and follows a change of signing certificate. Pasted XML must be replaced by hand.
    3. Enter the **Group attribute** name (default `groups`).
    4. Under **Group to role mapping**, map at least one **Identity provider group** to a **Tenant role** (`admin`, `policy-editor`, or `viewer`).
    5. Click **Test** to see what the metadata says: entity ID, sign-in address and certificates with their expiry date. Nothing is saved.
    6. Click **Save**.

=== "CLI"

    Provide either `-metadata-url` or `-metadata-file` (not both):

    ```sh
    opensasectl saml set -tenant <tenant> \
      -metadata-url https://idp.example.com/metadata.xml \
      -group-attribute groups \
      -group-role "sase-admins=admin" \
      -group-role "sase-viewers=viewer"
    ```

    To inspect or remove the configuration:

    ```sh
    opensasectl saml get -tenant <tenant>
    opensasectl saml delete -tenant <tenant>
    ```

## Check that it works

1. On the **SAML** tab, confirm **IdP Entity ID** is populated, or run `opensasectl saml get -tenant <tenant>`.
2. Open the portal login page in a private browser window, enter your **Tenant ID** under **Sign in with your organisation**, and sign in. Confirm the portal opens with a 1-hour session token and the expected tenant role.

## If something goes wrong

- **HTTP 409 ("Remove the OIDC configuration first"):** Delete the tenant's OIDC configuration before saving SAML.
- **Metadata URL rejected:** The Control Plane fetches metadata URLs over HTTPS on public IP addresses only. For private IdPs, download the XML and use **Paste metadata XML** or `-metadata-file`.
- **Assertion rejected at sign-in:** OpenSASE supports SP-initiated sign-in only (IdP-initiated responses are refused), allows 2 minutes of clock skew, and refuses SHA-1 signatures.
- **Sign-in refused after IdP authentication:** Verify the **Group attribute** name matches the SAML assertion and at least one group is mapped to a tenant role.

## Related

- [How to set up OpenID Connect sign-in](set-up-oidc-sign-in.md)
- [How to let users enroll devices with SSO](enroll-devices-with-sso.md)
- [How to give someone admin access](give-admin-access.md)
- [ADR-0047: SAML 2.0 sign-in](../adr/0047-saml.md)
