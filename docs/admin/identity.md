# Users, sign-in and admin tokens

This page is for tenant admins who manage tenant users, administrator single sign-on, and scoped
admin tokens. It covers the **Users**, **Single sign-on** and **Admin tokens** portal screens. How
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

## Export or delete a user's data

Tenant administrators with the `admin` role (or a super-admin) can export everything the Control
Plane stores about a user or erase the user and all of their data
([ADR-0036](../adr/0036-user-data-export-and-erasure.md)). Other roles (`policy-editor`, `viewer`)
receive HTTP 403.

On the **Users** screen, each user row has two actions:

- **Export data** downloads a JSON file (`opensase-user-<id>-<yyyymmdd>.json`) containing the
  user record, group memberships, devices with their latest posture report, personal rule layer
  (if set), and the flow records and digital experience samples of the user's devices. Exports
  are recorded in the [audit log](activity.md#audit).
- **Delete user and data** opens a confirmation dialog that requires typing the user's email
  address verbatim. Confirmed erasure runs in one transaction and deletes the flow records and
  experience samples of the user's devices, then the user record, cascading to devices (which
  disconnect at once because their certificates are no longer accepted and Edges drop their
  sessions), posture reports, device routes, mesh candidates, provisioning keys, group
  memberships and personal rules. Erasure cannot be undone.

The same operations from the command line:

```bash
# Export to a mode-0600 file (omit -out to write JSON to stdout)
opensasectl user export -tenant <tenant> -user <id> -out user-export.json

# Permanently erase the user and all their data (-yes is required)
opensasectl user erase -tenant <tenant> -user <id> -yes
```

- **Identity providers (single sign-on, SCIM):** If SSO or SCIM is used, remove the user in the identity
  provider first; otherwise the user can enrol again on their next sign-in. SCIM `DELETE
  /Users/{id}` runs the same full erasure.
- **Audit entries are kept:** Admin audit entries record what administrators did (method, path,
  actor), are needed for accountability, and belong to the tamper-evident hash chain, so they
  are neither included in a user export nor removed on erasure. They are pruned only by audit
  retention (365 days).

## Single sign-on for administrators

**Single sign-on** connects the portal to the tenant's OpenID Connect identity provider, so
administrators sign in with their directory account instead of a token
([ADR-0031](../adr/0031-portal-oidc-sign-in.md)). Only the `admin` role can change it.

1. In the identity provider, register a web application and add the **Redirect URL** shown on
   the screen (`<control URL>/v1/auth/oidc/callback`) as its callback.
2. Click **Configure SSO** and enter:
    - **Issuer URL**: must be HTTPS (HTTP only on localhost, for testing). A provider on a private
      address works only if the operator started the Control Plane with `-oidc-allow-private`.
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
    The Control Plane accepts only TLS 1.3 with X25519MLKEM768, also when the identity provider
    sends the browser back to it. Check that your administrators' browsers support it before
    relying on SSO. The identity provider itself needs only ordinary TLS.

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
