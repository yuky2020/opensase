# ADR-0048: Step-up authentication for sensitive apps

Status: Accepted (2026-12-07). Tracks issue #107. Contract changes approved by the lead
(`pkg/policy/types.go`, `pkg/api/types.go`, `mobile/api.go`).

## Context

Once a device enrolls, it keeps access until revoked because device certificates renew
automatically. Some sensitive applications require proof that the user authenticated recently
at the identity provider.

## Decision

- **Rule condition.** Add `Match.AuthMaxAge` (seconds, minimum 300) to firewall rules.
- **Last sign-in timestamp.** The Control Plane stores per device the time of the user's last
  identity provider sign-in:
  - For OIDC (`pkg/oidc/oidc.go`), the `auth_time` claim from the ID token, required when
    step-up is used and requested with `max_age`.
  - For SAML (ADR-0047), `AuthnInstant` from the assertion.
  The Control Plane writes this timestamp into the device's signed Policy Snapshot as
  `Snapshot.AuthAt`.
- **Policy evaluation.** When a flow matches a rule whose `AuthMaxAge` is exceeded, or when the
  device has no recorded user sign-in (for example, a device enrolled with a static
  provisioning key), evaluation returns `policy.ActionAsk` with `Decision.RuleID` set to
  `"stepup:<rule id>"`. The Client and the Edge evaluate this condition the same way.
- **Re-authentication flow:**
  - The Client app shows a notification `"Sign in again to open <app>"`.
  - The Client calls `POST /v1/device/reauth` (device mTLS), which returns an identity
    provider URL: OIDC with `prompt=login` and `max_age=0`, or SAML with `ForceAuthn`.
  - The user completes sign-in through the same loopback (desktop) or deep link
    (`opensase://enroll` on Android, `internal/controlplane/enroll_oidc.go`) flow used for SSO
    enrollment.
  - The Control Plane verifies that the signed-in user matches the device's owner, updates the
    device's last sign-in time, and compiles and pushes a new Policy Snapshot with the updated
    `Snapshot.AuthAt`.
  - **Completion by the client** (2026-12-25, with [ADR-0074](0074-return-with-an-expired-certificate.md)).
    A client that sends `code: true` gets a one-time code through the browser
    (`result=ok&code=...`, valid for 5 minutes and for that device only) and completes the sign-in
    with `POST /v1/device/reauth/complete` (device mTLS). Only then does the Control Plane update
    the last sign-in time. After the first completion it accepts only sign-ins with a code for
    that device. Older clients work as before.
- **Contract changes (need the lead's approval):**
  - `pkg/policy/types.go`: add `Match.AuthMaxAge` (seconds, minimum 300) and `Snapshot.AuthAt`.
  - `pkg/api/types.go`: add `POST /v1/device/reauth` and its request and response types.
  - `mobile/api.go`: add the step-up event delivered to the app via `Platform.OnEvent`.

## Consequences

- Devices enrolled with static provisioning keys cannot pass `AuthMaxAge` rules until the user
  completes an identity provider sign-in.
- Because `Snapshot.AuthAt` lives in the signed Policy Snapshot, the Client and the Edge
  enforce the same freshness window without an extra per-flow check after re-authentication.
- Re-authenticating recompiles the snapshot for that single device and delivers it over the
  existing `/v1/snapshot` long-poll and Edge peer sync.

## Not decided here

- Phishing-resistant factor requirements (`acr` values).
- Step-up authentication on the admin portal.
