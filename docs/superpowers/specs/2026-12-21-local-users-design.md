# Local users with TOTP — design

Status: approved by the lead on 2026-12-21 (option 1, PBKDF2, TOTP seeds sealed with the installation key). Decision record to write: ADR-0061.

## Intent

A tenant can have users that exist only in OpenSASE, created one by one from the console,
without an identity provider (OIDC or SAML). They sign in with a password and a TOTP code from a
standard authenticator app. The lead wants this for administrators above all: for each local
user the console can say from which IP networks or countries they may use the portal, to narrow
who can reach it. The same users may also enrol devices, but only when that is switched on for
them at creation.

The super-admin token does not change: it stays the break-glass key of the installation.

## Goals

- A tenant admin (or the super-admin) creates a local user of the tenant and chooses:
  - a portal role: none, `viewer`, `policy-editor` or `admin` (ADR-0027);
  - whether the user may enrol devices (off by default);
  - for the portal only: allowed source networks (CIDRs) and allowed countries. Empty means any.
- Sign-in always needs the password and a TOTP code (RFC 6238). There is no local user without
  TOTP.
- Portal limits apply at sign-in and on every later request of that session, so a stolen
  session cannot be used from another network.
- A local user with devices enabled enrols with the same app flow as "Sign in with your company
  account", and can answer step-up re-authentication (ADR-0048).
- Every sign-in, refusal, lockout, reset and change is in the audit log, without secrets.

## Non-goals

- IP or country limits for devices or for the tunnel. A phone changes network all the time.
- Limits on the super-admin token or on `osa_` tokens created by hand. That is separate work
  (admin network allowlist, failed-attempt limit, weak super-admin token check), not decided.
- Self-service password reset by email, WebAuthn or passkeys, SMS. Possible later.
- Local users that span tenants or administer the installation.
- Local groups. A local user has no IdP groups; rules can name the user by ID or email.

## Anti-goals

- A sign-in that works without the second factor, or a way to skip it on "trusted" networks.
- An error that tells an attacker whether an email exists, or which factor was wrong.
- The admin learning or choosing the user's password.
- Any secret (password, TOTP seed, setup link, session token) in logs, audit entries or
  responses after the first display.

## Constraints

- Crypto from the Go standard library only (CLAUDE.md): `crypto/pbkdf2`, `crypto/hmac`,
  `crypto/sha1` (TOTP needs it), `crypto/sha256`, `crypto/rand`, `crypto/subtle`.
- All TLS stays post-quantum (`pqsession.Harden`). The Control Plane terminates TLS itself, so
  `r.RemoteAddr` is the real client address. Do not trust `X-Forwarded-For`.
- Contract file `pkg/api/types.go` may change (lead approval given for this work). `mobile/api.go`
  must not change. The app already opens `/v1/enroll/oidc/{tenant}/start`; it needs no change.
- SQLite and PostgreSQL migrations, numbered 0036.
- Countries come from the Control Plane's geo data (ADR-0044), which an operator may not load.

## Approaches

1. **Local sign-in built into the Control Plane (chosen).** Credentials in their own table, linked
   1:1 to a tenant user. The portal session is the same 1-hour `osa_` token as OIDC, linked to the
   local user so its limits are checked on every request. Devices use a login page of the Control
   Plane behind the existing enrolment URL.
2. A bundled identity provider (for example Keycloak) connected with OIDC. MFA comes ready, but it
   is another service to run and update, and per-user source limits do not exist there: they
   would have to be built here anyway.
3. TOTP and IP limits on today's `osa_` tokens. Least work, but useless for devices and it keeps
   admins on long-lived tokens instead of passwords.

The lead chose 1, with PBKDF2 (Argon2 would need `golang.org/x/crypto`, outside the standard
library rule).

## Design

### Data

New table `local_accounts` (one row per local user):

| Column | Meaning |
|---|---|
| `user_id` | primary key, references `users(id)` on delete cascade |
| `tenant_id` | the user's tenant (redundant, for scoped queries) |
| `portal_role` | `""` (no portal), `viewer`, `policy-editor`, `admin` |
| `devices` | may enrol devices |
| `allowed_cidrs`, `allowed_countries` | JSON arrays; empty = any |
| `password_hash` | `pbkdf2-sha256$<iter>$<salt b64>$<hash b64>`, empty until setup |
| `totp_secret` | 20 random bytes sealed with the installation key, empty until setup |
| `totp_pending` | seed offered by the setup page (sealed the same way), kept until the user confirms a code |
| `totp_last_step` | last accepted time step, to refuse a replayed code |
| `setup_hash`, `setup_expires` | SHA-256 of the one-time setup token, and its expiry |
| `failed`, `locked_until` | consecutive failures and lockout end |
| `disabled` | the admin turned the account off |
| `created_at`, `updated_at`, `last_login` | |

`admin_tokens` gets a nullable `local_user_id`: set on tokens minted by a local sign-in.

TOTP seeds are sealed with AES-256-GCM under the key that already seals CA private keys
(`ca-kek.key` in the PKI directory, created at installation and shared by every replica,
`pkg/pki/castore.go`), with `opensase-totp:<user id>` as additional data, so a sealed seed cannot
be moved to another user. Passwords are hashes and setup tokens are stored as SHA-256, so they need
no key. Other stored secrets (OIDC and SAML client secrets, log export credentials) stay as they
are: sealing all of them, and rotating that key, is a separate task in the project map.

### Creating a user and first setup

1. The admin creates the local user in **Users** (or `opensasectl local-user add`): email, name,
   portal role, devices on or off, networks, countries. A tenant user with that email is reused,
   otherwise created.
2. The Control Plane returns a one-time setup link (`/admin/#/local-setup?token=…`), shown once
   and valid 72 hours. Only its hash is stored. The admin passes it to the user.
3. The user opens the link: sets a password, scans a QR code (`otpauth://totp/…`, issuer
   `OpenSASE (<tenant>)`), and confirms with a code. Only then are the hash and seed stored; the
   setup token is cleared. The page also works for users without portal access: after setup it
   says to enrol from the app.
4. **Reset:** the admin can issue a new setup link (clears password and seed, signs out every
   session of the user). That is also how a lost phone is handled. The super-admin can do it for
   any tenant, so a tenant whose only admin is locked out is recoverable.

Password rule: 12 to 128 characters, not equal to the email, no other composition rules
(NIST SP 800-63B).

### Signing in to the portal

- Portal login page: a third way, **Local account**: tenant, email, password, code.
- `POST /v1/auth/local/{tenant}/login` with JSON `{email, password, code}`, one request.
- Order: rate limit by source IP (the existing failed-attempt limiter of enrolment, ST-05); find
  the account by email, case-insensitive (on a miss, still compute a PBKDF2 hash so timing is
  the same); always compute the password hash; then refuse, in this order: source address not
  in `allowed_cidrs` or `allowed_countries` (not counted as a failure, so an outsider on another
  network cannot lock the user out); disabled, locked, not set up or no portal role; wrong
  password (constant-time compare); wrong TOTP (±1 step, step greater than `totp_last_step`).
- Every refusal answers the same `401 {"error":"sign-in failed"}`. The audit entry records the
  real reason (`unknown`, `password`, `code`, `network`, `country`, `locked`, `disabled`, `setup`).
- A wrong password or code counts as a failure; at 5 in a row the account is locked for 15
  minutes. A network or country refusal does not count (the user cannot fix it by retrying, and
  it must not let an outsider lock a user out from a network that is not allowed).
- Success: failures reset, `last_login` set, a 1-hour `osa_` token minted with the user's portal
  role and `local_user_id`, returned in the JSON body. The portal stores it like a pasted token.

### Every later request

`requireAdmin` loads the token; when it has `local_user_id`, it loads the account and refuses
with 401 if it is disabled, reset, its role changed to none, or the source address no longer
matches. The role on the token is the account's current role, not the one at sign-in. This
costs one indexed lookup per request for local sessions only.

### Countries

The Control Plane looks up the source address in its geo data. If a user has
`allowed_countries` and no geo data is loaded, or the address is not found, sign-in is refused
(fail closed). The portal warns when saving countries while no geo data is loaded.

### Devices

- `GET /v1/enroll/oidc/{tenant}/start` (the URL the apps already open) shows a login page served
  by the Control Plane when the tenant has at least one local user with devices on. When the
  tenant also has OIDC or SAML, the page offers both: the local form and a "company account"
  button. Without local device users, the behaviour stays as it is today.
- The page is plain HTML with a form and no script. It posts to
  `/v1/enroll/local/{tenant}` with a one-time form token (stored like OIDC pending state, 10
  minutes), the return address and the client state. Same checks as the portal sign-in, except
  network and country, and the account needs `devices` on.
- Success goes through `finishEnrollSSO` (single-use provisioning key, `authAt` = now) and the
  existing redirect to the app.
- Step-up re-authentication (ADR-0048): `/v1/device/reauth/start` shows the same form for
  devices of a local user; the user must be the device owner.
- Disabling a local user does not revoke their devices; the admin revokes devices as today.

### API and tools

- `pkg/api/types.go`: `LocalUser` (email, name, portalRole, devices, allowedCidrs,
  allowedCountries, disabled, state `setup-pending`/`active`/`locked`, lastLogin), create and
  update requests, `LocalUserSetup` (the link, shown once), `LocalLoginRequest`,
  `LocalLoginResponse`, `LocalSetupInfo`, `LocalSetupRequest`.
- Admin routes, tenant role `admin`: `GET/POST /v1/admin/tenants/{t}/local-users`,
  `GET/PUT/DELETE …/local-users/{id}`, `POST …/local-users/{id}/reset`.
- Public routes: `POST /v1/auth/local/{tenant}/login`, `GET /v1/auth/local/setup?token=`
  (returns issuer, account name and a fresh TOTP seed bound to the token), `POST
  /v1/auth/local/setup`, `GET`/`POST` enrolment pages.
- `opensasectl local-user add|list|set|reset|rm`.
- Emails are unique per tenant, compared case-insensitively, as `UserByEmail` does today.
- Portal: **Users** gets a local account section per user; the login page gets **Local account**;
  a setup page at `#/local-setup`.

## What is left to the builder

- Exact layout of portal and HTML pages, texts in both languages.
- The QR code: generated in the portal with `qr_flutter`, already a dependency, from the
  `otpauth://` URI; the Control Plane never renders it. The setup page also shows the seed as
  text for manual entry.
- PBKDF2 iteration count stored per hash so it can be raised later.
- Tests: TOTP vectors from RFC 6238, PBKDF2 round trip, replay, lockout, every refusal reason,
  per-request checks after changes, the enrolment page with and without OIDC, tenant isolation,
  role checks, and that no secret reaches logs or audit.
