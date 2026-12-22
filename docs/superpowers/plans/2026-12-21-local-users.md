# Local users with TOTP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Tenant-local users who sign in with password and TOTP, with per-user network and country limits on the portal and optional device enrolment.

**Architecture:** Credentials live in a new `local_accounts` table linked to `users`. A portal sign-in mints the usual 1-hour `osa_` token, linked to the account, and `requireAdmin` re-checks the account and source address on every request. Devices use a Control Plane HTML login page behind the enrolment URL the apps already open.

**Tech Stack:** Go standard library crypto, chi, SQLite and PostgreSQL migrations, Flutter admin portal (Riverpod, go_router, qr_flutter).

**Spec:** `docs/superpowers/specs/2026-12-21-local-users-design.md`

## Global Constraints

- Crypto only from the Go standard library: `crypto/pbkdf2`, `crypto/hmac`, `crypto/sha1`, `crypto/sha256`, `crypto/rand`, `crypto/subtle`, AES-GCM through `pkg/pki`.
- PBKDF2-SHA256, 600000 iterations, 16-byte salt, 32-byte key, stored as `pbkdf2-sha256$<iter>$<salt b64>$<hash b64>` (raw std base64).
- TOTP RFC 6238: SHA-1, 6 digits, 30 s steps, window ±1 step, seed 20 bytes, a step is accepted only if greater than `totp_last_step`.
- Password 12 to 128 characters (Unicode code points), not equal to the email (case-insensitive).
- Lockout: 5 consecutive password or code failures lock the account for 15 minutes. Network and country refusals do not count.
- Setup link: 32 random bytes, base64url, valid 72 hours, stored as SHA-256. Enrolment form token: 10 minutes, single use.
- Portal session: 1 hour, `osa_` token, `admin_tokens.local_user_id` set.
- Every sign-in refusal answers `401 {"error":"sign-in failed"}`; the audit entry carries the reason: `unknown`, `password`, `code`, `network`, `country`, `locked`, `disabled`, `setup`, `role`.
- Source address is `r.RemoteAddr`, never `X-Forwarded-For`.
- No secret (password, seed, setup token, form token, `osa_` token) in logs, audit entries, or any response except where the spec shows it once.
- `mobile/api.go` and `pkg/pqsession` do not change. `pkg/api/types.go` may change. No `go mod tidy`.
- Migrations numbered 0036 in `pkg/store/migrations/` and `pkg/store/migrations/postgres/`.
- Agy writes store, tooling, portal, HTML templates and docs (CLAUDE.md, `.agy/run.sh`); the lead's agent writes crypto, TOTP, sign-in and authorization checks, and reviews every agy file.

## Review Focus

- Clock skew: a code from the previous or next 30 s step is accepted, from two steps away refused (Task 2 test `TestTOTPWindow`).
- A code replayed within its window after a successful sign-in is refused (Task 6 test `TestLocalLoginReplay`).
- An IPv4-mapped IPv6 source (`::ffff:203.0.113.5`) matches an IPv4 CIDR (Task 6 test `TestLocalLoginNetworks`).
- An admin lowers a user's role or narrows its networks while a session is open: the next request uses the new values (Task 6 test `TestLocalSessionFollowsAccount`).
- A user with country limits when no geo data is loaded cannot sign in (Task 6 test `TestLocalLoginCountries`).

---

### Task 1: Sealing secrets with the installation key

**Files:**
- Modify: `pkg/pki/dir.go` (Authority), `pkg/pki/castore.go`
- Test: `pkg/pki/castore_test.go`

**Interfaces:**
- Produces: `func (a *Authority) SealSecret(aad string, pt []byte) ([]byte, error)` and `func (a *Authority) OpenSecret(aad string, ct []byte) ([]byte, error)`; AES-256-GCM with `a.kek`, output nonce || ciphertext, `aad` used as additional data. Error when no key is set.

- [ ] **Step 1: Test `TestSealSecret`:** round trip; opening with another `aad` fails; flipping a byte fails; an Authority without key returns an error.
- [ ] **Step 2:** Run `go test ./pkg/pki -run TestSealSecret`; expect FAIL (undefined).
- [ ] **Step 3:** Implement with the existing `newGCM`.
- [ ] **Step 4:** Run again; expect PASS. Commit `feat(pki): seal secrets with the installation key`.

### Task 2: Password hashing and TOTP

**Files:**
- Create: `internal/localauth/password.go`, `internal/localauth/totp.go`
- Test: `internal/localauth/password_test.go`, `internal/localauth/totp_test.go`

**Interfaces:**
- Produces:
  - `func HashPassword(pw string) (string, error)`
  - `func CheckPassword(encoded, pw string) bool` (constant-time compare; false on any parse error)
  - `func DummyCheck(pw string)` (same cost as a check, for unknown users)
  - `func ValidPassword(pw, email string) error`
  - `func NewTOTPSecret() ([]byte, error)`
  - `func TOTPCode(secret []byte, step int64) string`
  - `func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (step int64, ok bool)`
  - `func TOTPURI(secret []byte, issuer, account string) string` (`otpauth://totp/<issuer>:<account>?secret=<base32 no padding>&issuer=<issuer>&algorithm=SHA1&digits=6&period=30`, path and query escaped)

- [ ] **Step 1: Tests.** `TestPasswordRoundTrip` (hash, check right and wrong, encoded prefix `pbkdf2-sha256$600000$`), `TestCheckPasswordMalformed` (table of broken encodings → false), `TestValidPassword` (11 chars, 12 chars, 129 chars, equal to email in another case, 12 emoji). `TestTOTPRFC6238` with the SHA-1 vectors of RFC 6238 appendix B truncated to 6 digits (secret `12345678901234567890`; T=59 → `287082`, 1111111109 → `081804`, 1111111111 → `050471`, 1234567890 → `005924`, 2000000000 → `279037`). `TestTOTPWindow` (steps −1, 0, +1 accepted, ±2 refused, step ≤ lastStep refused, non-digit or 5-digit code refused). `TestTOTPURI` (exact string for a fixed secret, issuer `OpenSASE (acme)`, account `ana@acme.example`).
- [ ] **Step 2:** Run `go test ./internal/localauth`; expect FAIL.
- [ ] **Step 3:** Implement. `ValidPassword` counts runes.
- [ ] **Step 4:** Run with `-race`; expect PASS. Commit `feat(localauth): PBKDF2 passwords and RFC 6238 codes`.

### Task 3: Store (agy)

**Files:**
- Create: `pkg/store/migrations/0036_local_accounts.sql`, `pkg/store/migrations/postgres/0036_local_accounts.sql`, `pkg/store/localaccounts.go`
- Modify: `pkg/store/admintokens.go` (column `local_user_id`, field `LocalUserID string`, included in insert and scans)
- Test: `pkg/store/localaccounts_test.go`

**Interfaces:**
- Produces (`pkg/store`):
  - `type LocalAccount struct { UserID, TenantID, PortalRole string; Devices bool; AllowedCIDRs, AllowedCountries []string; PasswordHash string; TOTPSecret, TOTPPending []byte; TOTPLastStep int64; SetupHash []byte; SetupExpires time.Time; Failed int; LockedUntil time.Time; Disabled bool; CreatedAt, UpdatedAt, LastLogin time.Time }`
  - `CreateLocalAccount(ctx, LocalAccount) error`, `GetLocalAccount(ctx, tenantID, userID string) (LocalAccount, error)`, `LocalAccountByUser(ctx, userID string) (LocalAccount, error)`, `LocalAccountBySetupHash(ctx, hash []byte, now time.Time) (LocalAccount, error)` (only when not expired), `ListLocalAccounts(ctx, tenantID string) ([]LocalAccount, error)`, `UpdateLocalAccountSettings(ctx, LocalAccount) error` (role, devices, CIDRs, countries, disabled), `SetLocalSetup(ctx, userID string, hash []byte, expires time.Time) error` (also clears password, secrets, last step, failures, lock), `SetLocalPending(ctx, userID string, sealed []byte) error`, `CompleteLocalSetup(ctx, userID, passwordHash string, sealed []byte, step int64) error` (clears setup and pending), `RecordLocalFailure(ctx, userID string, now time.Time, max int, lock time.Duration) error`, `RecordLocalSuccess(ctx, userID string, step int64, now time.Time) error`, `DeleteLocalAccount(ctx, tenantID, userID string) error`, `RevokeLocalSessions(ctx, userID string) error` (revokes every admin token with that `local_user_id`), `TenantHasLocalDeviceUsers(ctx, tenantID string) (bool, error)`.
  - `ErrNotFound` for every missing row; deleting a user cascades.

- [ ] **Step 1:** Agy prompt `.agy/prompts/local-users-store.md` with the table from the spec and this interface; tests table-driven for each function, both dialects through the existing test helper.
- [ ] **Step 2:** Run `go test -race ./pkg/store`; expect PASS. Review the SQL by hand: tenant filter in every tenant query, `RecordLocalFailure` atomic (single UPDATE).
- [ ] **Step 3:** Commit `feat(store): local accounts`.

### Task 4: API types

**Files:**
- Modify: `pkg/api/types.go` (endpoint list comment and types)

**Interfaces:**
- Produces: `LocalUser{ID, Email, Name, PortalRole string; Devices bool; AllowedCIDRs, AllowedCountries []string; Disabled bool; State string /* setup-pending, active, locked */; LastLogin time.Time}`, `LocalUserRequest` (same settable fields), `LocalUserSetup{User LocalUser; SetupURL string; ExpiresAt time.Time}`, `LocalLoginRequest{Email, Password, Code string}`, `LocalLoginResponse{Token string; ExpiresAt time.Time; Role string}`, `LocalSetupInfo{Tenant, Email, Issuer, Secret, URI string}`, `LocalSetupRequest{Token, Password, Code string}`. JSON names in camelCase as in the spec.

- [ ] **Step 1:** Add types and the endpoint list lines. `go build ./...`. Commit with Task 5.

### Task 5: Managing local users (agy draft, reviewed)

**Files:**
- Create: `internal/controlplane/localusers.go`
- Modify: `internal/controlplane/server.go` (routes under `/tenants/{t}`; `roleAllows` already gives these to `admin` only because they write, and GET is a read: restrict GET of local users to `admin` too)
- Test: `internal/controlplane/localusers_test.go`

**Interfaces:**
- Consumes: Task 3 store, Task 4 types.
- Produces: handlers for `GET/POST /v1/admin/tenants/{t}/local-users`, `GET/PUT/DELETE …/local-users/{id}`, `POST …/local-users/{id}/reset`; `func (s *Server) newSetupLink(ctx, userID string) (url string, expires time.Time, err error)`.

- [ ] **Step 1: Tests.** `TestLocalUsersCRUD` (create returns setup URL once, list and get never contain it, state `setup-pending`); `TestLocalUsersValidation` (bad role, bad CIDR, bad country code, duplicate email → 409, more than 64 CIDRs or 300 countries → 400); `TestLocalUsersRoles` (viewer and policy-editor get 403 on every route including GET; other tenant 404); `TestLocalUserResetRevokesSessions` (reset and disable revoke tokens with that `local_user_id`); `TestLocalUsersAudit` (entries exist, none contains the setup token).
- [ ] **Step 2:** Agy writes handlers and tests from `.agy/prompts/local-users-admin.md`; run `go test -race ./internal/controlplane -run LocalUser`.
- [ ] **Step 3:** Review by hand: tenant scope, role check, setup token never logged. Commit `feat(controlplane): manage local users`.

### Task 6: Setup, portal sign-in and per-request checks

**Files:**
- Create: `internal/controlplane/locallogin.go`
- Modify: `internal/controlplane/admin.go` (`requireAdmin`), `internal/controlplane/server.go` (public routes with `limitEnroll`)
- Test: `internal/controlplane/locallogin_test.go`

**Interfaces:**
- Consumes: Tasks 1-5.
- Produces: `GET /v1/auth/local/setup?token=`, `POST /v1/auth/local/setup`, `POST /v1/auth/local/{tenant}/login`; `func (s *Server) checkLocalSource(a store.LocalAccount, remote string) (reason string)` (`""` when allowed, else `network` or `country`); `func (s *Server) localAuthenticate(ctx, tenant, email, password, code, remote string, portal bool) (store.LocalAccount, store.User, string /* refusal reason */, error)` shared with Task 7 (portal false skips source and role checks, requires `Devices`).

- [ ] **Step 1: Tests.** `TestLocalSetup` (GET gives a seed sealed into `totp_pending`, a second GET gives a new one; POST with wrong code fails and keeps the link; right code completes, link dead); `TestLocalLogin` (success returns token usable on `/v1/admin/whoami` with the role); `TestLocalLoginRefusals` (table per reason: same 401 body, audit reason as listed); `TestLocalLoginLockout` (5 wrong codes then right one refused, after 15 minutes accepted; network refusals do not count); `TestLocalLoginReplay`; `TestLocalLoginNetworks`; `TestLocalLoginCountries` (with test geo data: allowed and refused country; without geo data refused); `TestLocalSessionFollowsAccount` (role change, network change, disable, reset: next request 401 or new role); `TestLocalLoginTiming` is not needed, but `TestLocalLoginUnknownUserHashes` checks `DummyCheck` runs (counter in a test hook); `TestLocalSecretsNotLogged` (captured slog and audit contain none of password, seed base32, token).
- [ ] **Step 2:** Run; expect FAIL.
- [ ] **Step 3:** Implement. `requireAdmin`: after `AuthAdminToken`, when `LocalUserID != ""` load the account, refuse when disabled, locked does not matter, role empty, password hash empty (reset), or `checkLocalSource` refuses; use the account's current role.
- [ ] **Step 4:** Run `-race`; expect PASS. Mutation check by hand: drop the source check in `requireAdmin`, drop the last-step check, drop the tenant filter; each must fail a test. Commit `feat(controlplane): local sign-in with TOTP`.

### Task 7: Device enrolment and step-up

**Files:**
- Create: `internal/controlplane/localenroll.go`, `internal/controlplane/localenroll.html` (embedded `html/template`, written by agy, no script, no external resources)
- Modify: `internal/controlplane/enroll_oidc.go` (`handleEnrollOIDCStart`), `internal/controlplane/reauth.go` (`handleDeviceReauthStart`), `internal/controlplane/server.go`
- Test: `internal/controlplane/localenroll_test.go`

**Interfaces:**
- Consumes: `localAuthenticate`, `finishEnrollSSO`, OIDC pending store for the form token (`Purpose: "local-enroll"` / `"local-reauth"`).
- Produces: `POST /v1/enroll/local/{tenant}` (form), and the start page.

- [ ] **Step 1: Tests.** `TestEnrollStartShowsLocalForm` (no local device users → today's behaviour; local device users only → form; with OIDC too → form plus company-account link); `TestEnrollLocal` (success redirects to return URL with a provisioning key that enrols a device owned by the user, `AuthAt` set); `TestEnrollLocalRefused` (no `devices`, bad code, reused or expired form token, return URL changed in the form → refused); `TestReauthLocal` (owner passes and snapshot `AuthAt` moves; another local user refused). Page headers: `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`, `X-Frame-Options: DENY`.
- [ ] **Step 2:** Implement; agy writes the HTML template from `.agy/prompts/local-users-html.md`.
- [ ] **Step 3:** Run `-race`; expect PASS. Commit `feat(controlplane): enrol and re-authenticate devices with a local account`.

### Task 8: opensasectl (agy)

**Files:**
- Create: `cmd/opensasectl/localusers.go`, `cmd/opensasectl/localusers_test.go`
- Modify: `cmd/opensasectl/main.go` (command list)

- [ ] **Step 1:** `local-user add -tenant -email -name [-role] [-devices] [-cidrs] [-countries]` (prints the setup link once), `list`, `set -id …` (keeps unspecified values), `reset -id` (prints the new link), `rm -id`. Tests in the style of `sites_test.go`.
- [ ] **Step 2:** `go test ./cmd/opensasectl`; review; commit.

### Task 9: Portal (agy)

**Files:**
- Modify: `clients/admin/lib/src/api/admin_api.dart`, `admin_models.dart`, `ui/login_screen.dart`, `ui/users_screen.dart`, `app.dart` (route `/local-setup`), `l10n/app_en.arb`, `l10n/app_it.arb`
- Create: `clients/admin/lib/src/ui/local_setup_screen.dart`, tests `clients/admin/test/local_users_test.dart`

- [ ] **Step 1:** Login: a **Local account** card (tenant, email, password, code) calling the login API, storing the token like a pasted one. Setup screen: reads `token` from the URL fragment, shows QR (`qr_flutter`) and the seed as text, password twice, code; success says "sign in" or, without portal role, "enrol from the app". Users: per user a local account section (create, edit role, devices, networks, countries with a warning when no geo data is loaded, disable, reset with the link in a copy dialog shown once, state chip).
- [ ] **Step 2:** `flutter analyze` and `flutter test`; review the token never reaching `localStorage`; commit.

### Task 10: Docs, map, changelog (agy)

**Files:**
- Create: `docs/adr/0061-local-users.md`, `docs/kb/create-local-users.md`, `docs/kb/sign-in-with-a-local-account.md`
- Modify: `docs/adr/README.md`, `mkdocs.yml`, `docs/kb/index.md`, `docs/reference/admin-api.md`, `docs/kb/give-admin-access.md`, `docs/kb/enroll-with-your-company-account.md`, `THREAT_MODEL.md` (T2 mitigations), `CHANGELOG.md`, `docs/project-map.md` (row to ✅ next 1.1)

- [ ] **Step 1:** Agy writes from the spec; review facts against the code. `mkdocs build --strict` runs in CI.
- [ ] **Step 2:** Commit; push; PR; CI and e2e on the branch; merge when green.
