# ADR-0066: React to identity provider security signals

Status: Accepted (2026-12-24), with the recommended option of each open decision and the contract
changes below. Built in the steps of the rollout section. Builds on [ADR-0035](0035-device-posture.md) (device posture, restricted snapshot),
[ADR-0048](0048-step-up-auth.md) (step-up sign-in),
[ADR-0062](0062-sealed-secrets-and-admin-guessing-limit.md) (sealed secrets) and
[ADR-0061](0061-local-users.md) (local users).

## Context

When an identity provider ends a user's session or sees a stolen credential, OpenSASE does not
learn about it until SCIM removes the user or a policy rule asks for a new sign-in. Device
certificates last 24 hours and renew by themselves.

OpenID Shared Signals Framework (SSF) 1.0 and CAEP 1.0 are final specifications. Events are
Security Event Tokens (SET, RFC 8417), which are signed JWTs. Delivery is push (RFC 8935) or poll
(RFC 8936). The CAEP interoperability profile is still a draft (`1_0-01`). It defines push or poll
delivery, OAuth 2.0 access tokens, the scopes `ssf.read` (read stream configuration and status)
and `ssf.manage` (also create, delete and verify streams), `RS256` with keys of at least 2048
bits, one event per SET, and the subject formats `email` and `iss_sub`. Its use cases are
`session-revoked`, `credential-change` and `device-compliance-change`.

Provider support varies:

- Okta documents a Transmitter with `session-revoked` and `credential-change`. Which delivery
  methods it supports is not verified.
- Keycloak has an experimental Transmitter, not for production, with push and poll. It is good for
  tests.
- We found no documentation that Microsoft Entra transmits signals to third parties.

Two pieces are missing in the Control Plane today:

- The Control Plane stores users by ID, tenant, email and name (`pkg/store/store.go`). It does not
  store the identity provider's issuer and subject; device enrolment (`finishEnrollSSO`) and
  step-up sign-in (`finishReauthSSO`) match users by email.
- Clearing a device's last sign-in time (`SetDeviceAuthAt`, [ADR-0048](0048-step-up-auth.md))
  only affects rules with a maximum sign-in age (`Match.AuthMaxAge`). `revokeUser`
  (`internal/controlplane/scim.go`) revokes the user's devices for good. A state meaning "sign in
  again before you get access back" does not exist yet.

## Decision

```text
Control Plane leader -> poll (HTTPS) -> Identity provider (SSF Transmitter)
Control Plane leader -> Policy Snapshot -> Client and Edge
```

### Stream setup and polling

- The Control Plane runs as an SSF Receiver that polls (RFC 8936). Each tenant has at most one
  stream per identity provider, off by default.
- Polling opens only outbound connections, adds no public endpoint to the Control Plane, and works
  behind NAT.
- Only the leader replica polls, like log export ([ADR-0042](0042-log-export-siem.md),
  [ADR-0033](0033-postgresql-and-replicas.md)).
- Outbound calls use the OIDC address guard (`newOIDCClient` in
  `internal/controlplane/oidcdial.go`). The client secret is sealed in the store as in
  [ADR-0062](0062-sealed-secrets-and-admin-guessing-limit.md).
- The tenant admin creates the stream at the identity provider and enters its details in OpenSASE,
  or lets the Control Plane create the stream when given `ssf.manage`. Prefer the smaller
  `ssf.read` scope whenever manual stream setup is possible.
- The Control Plane polls every 30 seconds by default, with back-off on errors. Reaction time is
  the poll interval plus the Policy Snapshot push (long-poll wake-up and Edge sync); it is delayed
  by those steps, not immediate.

### Token checks and acknowledgement

Every received SET must pass all of these checks before any action is taken:

- `typ` is `secevent+jwt` and algorithm is `RS256` only (never `none`, never taken from the token
  header alone), verified with a key of at least 2048 bits from the issuer's JWKS over TLS;
- `iss` and `aud` match the configured stream exactly;
- the token carries exactly one event, `iat` is not in the future, and its raw size is within a
  fixed limit;
- `iat` is not older than the time that seen `jti` values are kept (proposed: 7 days), so that an
  old token cannot come back after its `jti` was forgotten.

A SET that fails any check is recorded and reported as an error to the Transmitter (`setErrs`), and
is never acted on. A valid SET is acknowledged only after its effect and its `jti` are stored in
one database transaction.

A valid SET whose `jti` was already stored for that issuer has no second effect and is
acknowledged again. It is not an error: it is what happens when the leader stops between storing
and acknowledging, and the Transmitter sends the event once more.

### Subject mapping

- Subject mapping runs only inside the tenant that owns the stream.
- `iss_sub` is checked first against a new stored `(issuer, subject)` pair on the user, saved at
  the next successful identity provider sign-in (`finishEnrollSSO` and `finishReauthSSO`).
- `email` is used only if the tenant admin allows it, and only on an exact match with one user.
- When no user matches, the Control Plane records the event and does nothing.
- Tenants that sign in with SAML have no OIDC subject. Whether a provider's SAML name identifier
  equals the subject in its events is not verified, so in the first version they need email
  matching.
- Local users ([ADR-0061](0061-local-users.md)) are never matched and never store an external
  `(issuer, subject)` pair.

### Device state and reactions

- Devices gain a "sign-in required" state carrying the event time (`signInRequiredSince`).
- While that state is active, snapshot compilation (`internal/controlplane/snapshot.go`) gives the
  device the restricted Policy Snapshot of [ADR-0035](0035-device-posture.md) (default-block
  firewall, DNS and Control Plane allowed, no private apps or mesh grants), extended so that the
  identity provider's sign-in pages stay reachable. Both the Client and the Edge enforce it.
- The state stays set until the user signs in again with the identity provider
  (`POST /v1/device/reauth` and `finishReauthSSO`, [ADR-0048](0048-step-up-auth.md)) with a
  sign-in time later than the event. The step-up flow already forces a real sign-in at the
  provider and does not accept a silent one.
- A sign-in time (`AuthAt`) that is already later than the event's `event_timestamp` wins, so late
  events do not lock users out.
- Existing connections that the restricted Policy Snapshot does not allow are cut as in any policy
  change. The implementer must verify this at the Edge.
- Default reactions by event type:
  - `session-revoked`: set sign-in required on all of the user's devices.
  - `credential-change`: record by default; set sign-in required only for `change_type` `revoke`
    or `delete`, if the admin turns it on. Enrolling a new passkey must not lock the user out.
  - `device-compliance-change` and `risk-level-change`: record only in the first version, because
    there is no safe mapping from the identity provider's device to an OpenSASE device.
- Permanent device revocation (`revokeUser`) stays with SCIM and the tenant admin.

### Safety brake, health and audit

- **Safety brake.** When a stream asks for sign-in of more than a set share of the tenant's users
  in an hour (default 20 %, at least 5 users), the events are not dropped: the Control Plane keeps
  the events, pauses automatic reactions on that stream, and alerts the admin to decide.
  Trade-off: an attacker who controls the identity provider could trigger the brake to delay
  reactions.
- **Stream health.** The Control Plane exposes the last successful poll and the last error. A
  stream that is silent or failing raises a warning, and access continues as before (fail open),
  because a down identity provider must not stop the network.
- **Audit.** Each reaction writes an entry to the admin audit log
  ([ADR-0028](0028-audit-hash-chain.md)) with the event type, user, issuer and `jti`. The raw
  token is never written to logs or audit entries.

## Limits

- Coverage depends on what events and delivery methods the identity provider sends.
- The event stream can only take access away. A stolen event signing key can force repeated
  sign-ins, but cannot grant access. A compromised identity provider can already sign in as any of
  its users, and this ADR does not change that.
- Servers and Connectors without a user are not covered.
- An event is lost if the identity provider drops it after its retention period before the next
  poll.

## Approaches considered

1. **Polling Receiver in the Control Plane (chosen).** Outbound-only connections, no new public
   endpoint, works behind NAT, and reuses leader election and `newOIDCClient`.
2. **Push Receiver (RFC 8935).** Faster reaction time, but adds a public endpoint on the Control
   Plane that parses tokens from the Internet. Possible to add later.
3. **Short sign-in age for everyone ([ADR-0048](0048-step-up-auth.md)).** Works today with
   `Match.AuthMaxAge`, but bothers all users and still leaves a window between sign-ins.
4. **Revoke devices on an event (`revokeUser`).** Forces a new enrolment for what may be a false
   alarm or routine session end.

## Contract changes

- `pkg/api/types.go`:
  - tenant signal stream config: issuer, client ID, write-only client secret (omitted on read,
    like `TenantOIDC`), allowed events, and email matching flag;
  - stream status: last successful poll, last error, and safety-brake pause state;
  - device field `signInRequiredSince` (currently `AdminDevice` lives in
    `internal/controlplane/handlers.go`, so exposing it adds the field to the API device contract).
- `pkg/policy/types.go`: no change is expected, because the restricted Policy Snapshot is an
  ordinary Policy Snapshot.
- Store (`pkg/store`, SQLite and PostgreSQL): user issuer and subject, seen `jti` per issuer with
  expiry, device `signInRequiredSince` state, plus stream config (secret sealed under
  [ADR-0062](0062-sealed-secrets-and-admin-guessing-limit.md)) and stream status.

## Rollout

1. Store `(issuer, subject)` on each user at the next successful identity provider sign-in.
2. Add the polling Receiver, full SET checks, stream status and event recording only.
3. Enable sign-in required for `session-revoked` and verify at the Edge that disallowed live
   connections are cut.
4. Add optional event reactions (`credential-change` for `revoke` and `delete`; recording for
   `device-compliance-change` and `risk-level-change`).
5. Add push delivery (RFC 8935) later if wanted.

## Tests

- Integration tests against Keycloak's experimental Transmitter using poll delivery.
- Control Plane tests with an in-process fake Transmitter for: forged signature, `alg: none`,
  wrong `aud`, repeated `jti` (acknowledged, no second effect), token older than the `jti`
  retention, wrong tenant, late event (`event_timestamp` earlier than `AuthAt`),
  flood triggering the safety brake, and leader change between storing the effect and `jti` and
  acknowledging the SET.
- Edge test confirming that existing connections disallowed by the restricted Policy Snapshot are
  cut when the new Policy Snapshot arrives.

## Open decisions

1. **What should the default reaction to `session-revoked` be?** Options: require a new sign-in or
   revoke devices permanently. Recommended: require sign-in, because a false alarm or routine
   session end should not force a new enrolment while SCIM and admins own permanent revocation.
2. **Should subject matching by `email` be allowed?** Options: off by default (opt-in, exact match
   with one user) or on by default. Recommended: off by default, because emails get reused.
3. **How should the safety brake act above its limit?** Options: pause reactions with an alert
   (keeping the events) or always apply every event. Recommended: pause with an alert, because a
   burst or provider fault must not lock out a whole tenant at once.
4. **Should push delivery (RFC 8935) be in the first version?** Options: poll only first or push
   and poll together. Recommended: no, because polling avoids adding a public token-parsing
   endpoint on the Control Plane in the first version.
5. **What should happen when the stream fails or goes silent?** Options: keep access and warn
   (fail open) or restrict devices (fail closed). Recommended: keep access and warn, because an
   identity provider outage must not stop the tenant's network.

## Consequences

- Tenants with an SSF-capable identity provider can require a fresh sign-in after a revoked
  session within one poll interval plus Policy Snapshot delivery, instead of waiting for SCIM or
  24-hour certificate renewal.
- Users who have not signed in since rollout step 1 lack a stored `(issuer, subject)` pair; their
  `iss_sub` events are recorded without action unless the admin allows email matching.
- The Control Plane leader opens periodic outbound HTTPS connections to each configured identity
  provider, so operators must permit that egress (and set `-oidc-allow-private` for internal
  providers).
- Failing open on stream errors and pausing at the safety brake protect network availability at
  the cost of delayed reactions during provider outages or deliberate floods.
- Keeping the identity provider's sign-in pages reachable inside the restricted Policy Snapshot
  requires deriving those domains from the tenant's identity provider configuration during
  snapshot compilation.

## Sources

- OpenID SSF 1.0 (Final): https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html
- OpenID CAEP 1.0 (Final): https://openid.net/specs/openid-caep-1_0-final.html
- OpenID CAEP Interop 1.0: https://openid.net/specs/openid-caep-interoperability-profile-1_0.html
- RFC 8417 (SET): https://www.rfc-editor.org/rfc/rfc8417
- RFC 8936 (SET Poll Delivery): https://www.rfc-editor.org/rfc/rfc8936
