# How to let users enroll devices with SSO

Let users enroll their own Android, Windows, or Linux devices by signing in with your identity provider instead of using a static provisioning key.

**Who:** Tenant admin (role: `admin`)
**Before you start:**

- Configure either [OIDC sign-in](set-up-oidc-sign-in.md) or [SAML 2.0 sign-in](set-up-saml-sign-in.md) for your tenant.
- Get your pinned Control Plane URL (`https://<host>:9443#sha256=<root-sha256>`) with `opensasectl info` and your **Tenant ID**.

## Steps

1. Confirm your identity provider is active under **Single sign-on** in the portal.
2. Give your users two values:
    - The pinned Control Plane URL (`https://<host>:9443#sha256=<root-sha256>`).
    - Your **Tenant ID** (for example `acme`).
3. Have users enroll on their platform:
    - **Android and desktop app:** On the **Enroll this device** screen, enter the **Control Plane URL**, enter the **Organization ID** (your Tenant ID) under **Sign in with your organization**, and tap **Sign in**.
    - **Linux or Windows CLI** (requires root or Administrator privileges):

        ```sh
        opensase enroll -control "https://<host>:9443#sha256=<root-sha256>" -sso <tenant>
        ```

### What the user sees

1. The app or CLI opens (or prints) a sign-in URL on the Control Plane: `/v1/enroll/oidc/<tenant>/start` (if the tenant uses SAML, the Control Plane redirects automatically to `/v1/enroll/saml/<tenant>/start`).
2. The browser redirects to your identity provider. The user signs in with their organization account.
3. The Control Plane creates the user on first sign-in from their email and stores their identity provider groups.
4. The Control Plane issues a single-use provisioning key valid for 5 minutes and redirects back to the client:
    - Desktop: `http://127.0.0.1:<port>/callback`
    - Android: `opensase://enroll`
5. The client completes enrollment automatically, stores its 24-hour device certificate, and downloads the user's signed policy snapshot.

!!! note
    Keep static [provisioning keys](create-a-provisioning-key.md) for headless servers, Workload Gateways, Connectors, and kiosks that have no interactive user.

## Check that it works

1. Open **Users** in the portal and confirm the user was created automatically.
2. Open **Devices** in the portal and confirm the user's device appears with status **Active**.

## If something goes wrong

- **Sign-in expires before enrollment finishes:** The short-lived enrollment key expires after 5 minutes. Start the SSO enrollment again.
- **Browser shows TLS handshake error to Control Plane:** The Control Plane requires TLS 1.3 with `X25519MLKEM768` post-quantum key exchange. Ensure the user's browser supports it.
- **CLI enrollment fails with permission denied:** Device enrollment writes certificates and keys. Run `opensase enroll` with `sudo` on Linux or in an elevated Administrator prompt on Windows.
- **User deactivated in SCIM cannot enroll:** A user deactivated through SCIM (`active: false`) is blocked from enrolling until reactivated in the identity provider.

## Related

- [How to set up OpenID Connect sign-in](set-up-oidc-sign-in.md)
- [How to set up SAML 2.0 sign-in](set-up-saml-sign-in.md)
- [How to create a provisioning key](create-a-provisioning-key.md)
- [Users, sign-in and provisioning](../operations/identity.md)
