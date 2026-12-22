# ADR-0061: Local users

Status: Accepted (2026-12-21). Builds on ADR-0016 (tenant admin tokens), ADR-0027 (tenant roles),
ADR-0044 (country geolocation data) and ADR-0048 (step-up authentication).

## Context

Tenants that do not run an identity provider (OIDC or SAML) only had static tenant admin tokens
for the portal and provisioning keys for devices. Static tokens have no second factor, live for
months, and work from any network.

OpenSASE needs tenant-local accounts that exist only in the Control Plane:

- administrators and users can sign in with a password and a TOTP authenticator code, without an
  identity provider;
- each local account can restrict portal access to chosen source networks (CIDRs) or countries;
- the same account can enrol devices, but only when an administrator turns that on.

The super-admin token does not change and stays the break-glass credential of the installation.

## Decision

### Data and credentials

A new `local_accounts` table holds one row per local user, linked 1:1 to `users(id)` (`ON DELETE
CASCADE`), and `admin_tokens` gains a `local_user_id` column (empty for tokens not tied to a local user).

Each `local_accounts` row stores:

- `portal_role` (`""` for no portal access, `viewer`, `policy-editor` or `admin`);
- `devices` (off by default);
- `allowed_cidrs` and `allowed_countries` (JSON arrays; empty means any; portal only);
- `password_hash`, `totp_secret`, `totp_pending` and `totp_last_step`;
- `setup_hash` and `setup_expires` for the one-time setup link;
- `failed`, `locked_until`, `disabled` and timestamps (`created_at`, `updated_at`, `last_login`).

All cryptography uses the Go standard library only:

- **Passwords:** 12 to 128 characters, not equal to the email address, no other composition rules.
  Hashed with PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte random salt, 32-byte key), stored
  as `pbkdf2-sha256$<iterations>$<salt>$<hash>` so the iteration count can be raised later.
- **TOTP:** RFC 6238 HMAC-SHA1, 20-byte random seed, 6 digits, 30-second step, one step of clock
  skew either way. `totp_last_step` is updated atomically on success so each code works only once.
- **No password-only accounts:** a local account cannot sign in until both password and TOTP are
  set up.

### Sealing TOTP seeds

TOTP seeds (`totp_secret` and `totp_pending`) are sealed with AES-256-GCM under the installation's
key encryption key (`ca-kek.key` in the PKI directory, shared by every Control Plane replica;
`pkg/pki/castore.go`). The additional authenticated data is `opensase-secret:totp:<user id>`, which
separates sealed seeds from CA keys and prevents moving a sealed seed to another user. Passwords
and setup tokens are stored as hashes and need no encryption key.

### Creation, setup and reset

- A tenant `admin` (or the super-admin) creates a local user in the portal or with
  `opensasectl local-user add`. An existing tenant user with that email is reused; otherwise a
  user is created. Listing and managing local users requires the `admin` role (`viewer` and
  `policy-editor` receive `403`).
- The Control Plane returns a one-time setup link (`/admin/#/local-setup?token=…`) valid for 72
  hours and stores only its SHA-256 hash. The token stays in the URL fragment, never in an HTTP
  request URL.
- The setup page sends the token in the request body to `POST /v1/auth/local/setup/info` (which
  returns a fresh TOTP seed sealed as `totp_pending`) and then sends the token, chosen password
  and confirmation code to `POST /v1/auth/local/setup`. On success, the password hash and sealed
  seed are stored and the setup link stops working.
- **Reset:** `POST /v1/admin/tenants/{t}/local-users/{id}/reset` (or `opensasectl local-user reset`)
  clears the password and TOTP seed, revokes open portal sessions and returns a new 72-hour setup
  link. The super-admin can reset any tenant's local user so a locked-out tenant stays recoverable.
- **Delete:** `DELETE /v1/admin/tenants/{t}/local-users/{id}` removes the local account and signs
  out its sessions while keeping the user's directory entry.

### Portal sign-in and per-request checks

- `POST /v1/auth/local/{tenant}/login` takes `{email, password, code}` in one request.
- Failed attempts count towards the per-address rate limit of enrolment (30 per minute by default;
  an IPv6 source counts as its /64).
- One address can start 60 browser sign-ins per minute. A tenant keeps at most 2,000 started
  sign-ins and drops its oldest ones beyond that, so a flood cannot affect other tenants.
- Password hashes run in a limited number of slots (half the CPUs). A sign-in that gets no slot
  within 5 seconds is answered 503.
- The Control Plane always computes a PBKDF2 hash, including for unknown emails, so timing does
  not reveal whether an account exists.
- Source address limits are checked against the TCP peer (`r.RemoteAddr`, never `X-Forwarded-For`).
  Country limits look up the address in the Control Plane's geolocation data (ADR-0044) and fail
  closed: without geolocation data, or for an unknown address, sign-in is refused.
- A user that SCIM marked inactive is refused like a disabled account, on the portal and for
  devices.
- Every refusal returns `401 {"error":"sign-in failed"}`. The audit log records the real reason
  (`unknown`, `password`, `code`, `network`, `country`, `locked`, `disabled`, `setup` or `role`)
  without any secret.
- Five wrong passwords or codes in a row lock the account for 15 minutes. An attempt is counted
  before its result is used, so parallel attempts get no more than five answers. Refusals for network or
  country do not count towards the lockout, so an outsider on another network cannot lock a user
  out.
- Success resets the failure counter and mints a 1-hour `osa_` portal token linked to the account
  via `local_user_id`.
- **Per-request checks:** when `requireAdmin` authenticates a token with `local_user_id`, it loads
  the local account on every request and rejects the request if the account is disabled, deleted,
  deactivated by SCIM, reset, has no portal role, or no longer matches `allowed_cidrs` or
  `allowed_countries`. The request uses the account's current `portal_role`, not the role
  recorded at sign-in.

### Device enrolment and step-up

- A local user may enrol devices only when `devices` ("Can enrol devices") is on. Network and
  country limits apply to the portal only, not to devices.
- When a tenant has at least one local user with `devices` on, `GET /v1/enroll/oidc/{tenant}/start`
  (the URL existing apps already open) serves a plain HTML sign-in form from the Control Plane with
  no script and a 10-minute single-use form token. When OIDC or SAML is also configured, the page
  includes a link to sign in with the company account instead.
- `POST /v1/enroll/local/{tenant}` verifies the form token and credentials (without portal network
  or country checks), then finishes enrolment through the existing SSO redirect with a single-use
  provisioning key and `authAt` set to now.
- Step-up re-authentication (ADR-0048) serves the same HTML form at `/v1/device/reauth/start` for
  devices owned by a local user with `devices` enabled.
- Disabling a local user signs out their portal sessions and blocks new sign-ins, but does not
  revoke already enrolled devices; admins revoke devices on the **Devices** page.

## Alternatives considered

- **Bundled identity provider (for example Keycloak) connected via OIDC.** MFA would come ready,
  but it adds another service for small deployments to operate and update, and per-user portal
  network and country limits do not exist there and would still need to be built in the Control
  Plane.
- **TOTP and IP limits on existing `osa_` admin tokens.** Less code, but unusable for device
  enrolment and keeps admins on long-lived static tokens instead of passwords and 1-hour sessions.
- **Argon2 password hashing.** Rejected because Argon2 is not in the Go standard library
  (`golang.org/x/crypto` is outside the standard library crypto constraint); PBKDF2-HMAC-SHA256 at
  600,000 iterations uses only the standard library and records the iteration count per hash.

## Consequences

Good:

- Tenants without an identity provider get individual accounts with mandatory TOTP MFA and 1-hour
  portal sessions.
- Administrators can limit portal access by source network and country, enforced on every request
  so a stolen session token cannot be reused from elsewhere.
- Role changes, source limit changes, disabling and resetting take effect on open sessions on the
  next request.
- Device enrolment and step-up re-authentication work with existing client apps without protocol
  changes.

Trade-offs and limits:

- TOTP seeds are sealed with the same installation key (`ca-kek.key`) as CA private keys. Losing
  `ca-kek.key` means stored TOTP seeds cannot be opened and every local user must be reset.
- Other stored secrets (OIDC and SAML client secrets, log export credentials) are not yet sealed
  with that key, and rotation of `ca-kek.key` is not yet implemented; both are tracked in the
  [project map](../project-map.md).
- Local portal sessions add one indexed database lookup per request to re-check account state and
  source limits.
- Self-service password reset, passkeys/WebAuthn and local groups are not included.
- Disabling a local user does not revoke their existing devices; administrators must revoke them
  separately.
