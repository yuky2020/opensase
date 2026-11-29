# Users, sign-in and admin tokens

This page is for tenant admins who manage tenant users, administrator single sign-on, and scoped
admin tokens. It covers the **Users**, **Sign-in (SSO)** and **Admin tokens** portal screens. How
users enrol with the identity provider, user and group rules, and SCIM provisioning are in
[Users, sign-in and provisioning](../operations/identity.md).

## Users

**Users** lists the tenant's users. A user owns devices and is what user rules, private app
entitlements and mesh rules refer to.

- **New user** creates a user by ID, for example an email address. With an identity provider
  configured, users are also created on their first sign-in and kept in sync by SCIM, so you
  rarely create them by hand.
- **Provisioning key** issues a single-use key for one of the user's devices, valid 24 hours
  and shown only once, with an enrolment QR code and deep link for the apps. See
  [Onboarding](onboarding.md) for the full enrolment flow.

Revoking a device, or deactivating the user through SCIM, ends its access at once: the device's
certificate is no longer accepted and its sessions are dropped.

## Single sign-on for administrators

**Sign-in (SSO)** connects the portal to the tenant's OpenID Connect identity provider, so
administrators sign in with their directory account instead of a token
([ADR-0031](../adr/0031-portal-oidc-sign-in.md)). Only the `admin` role can change it.

1. In the identity provider, register a web application and add the **Redirect URL** shown on
   the screen (`<control URL>/v1/auth/oidc/callback`) as its callback.
2. Click **Configure SSO** and enter:
    - **Issuer URL**: must be HTTPS (HTTP only on localhost, for testing).
    - **Client ID** and **Client secret**. The secret is write-only: the screen shows only
      **Client secret configured**, and leaving the field empty keeps the stored one.
    - **Group to role mapping**: at least one identity provider group, each mapped to a tenant
      role (`admin`, `policy-editor` or `viewer`).
3. Save. Administrators now open the portal login page, enter the **Tenant ID** under
   **Sign in with your organisation**, and sign in at the identity provider.

At sign-in the Control Plane checks the ID token (signature, issuer, audience, nonce; RS256 or
ES256 only) and reads its `groups` claim. The highest mapped role wins
(`admin` > `policy-editor` > `viewer`). A user in no mapped group is refused, and the refusal is
recorded in the audit log. A successful sign-in creates a session token valid for one hour.

Removing the configuration (**Delete**) stops sign-in through the identity provider; existing
one-hour sessions run out on their own.

!!! warning "Post-quantum TLS"
    The Control Plane accepts only TLS 1.3 with X25519MLKEM768, also for the identity
    provider's calls during sign-in. Check that the provider's endpoints can be reached that
    way before relying on SSO.

## Admin tokens

**Admin tokens** creates and revokes tokens scoped to this tenant, for automation and for
administrators without SSO ([ADR-0016](../adr/0016-tenant-admin-tokens.md),
[ADR-0027](../adr/0027-tenant-roles.md)).

- **New admin token** asks for a name (who or what uses it), a **Role** and how many days it
  is valid (1 to 365).
    - `admin`: everything in the tenant.
    - `policy-editor`: read everything, edit the policy.
    - `viewer`: read only.
- The token is shown only once. Store it in a password manager. Use it to sign in to the
  portal, or with `opensasectl` (`-token-file` or `$OPENSASE_ADMIN_TOKEN`).
- Revoking a token takes effect immediately. The token of your own session is marked
  **(this session)**; revoking it signs you out.

The same operations from the command line:

```bash
opensasectl admin-token add -tenant <tenant> -name "Security operator" -role policy-editor -valid-for 720h -token-out operator.token
```

Every token creation, revocation and SSO change is recorded in the [audit log](activity.md#audit).

**See also:** [Onboarding wizard](onboarding.md), [Activity, events and audit](activity.md#audit), and [Users and provisioning operations](../operations/identity.md).
