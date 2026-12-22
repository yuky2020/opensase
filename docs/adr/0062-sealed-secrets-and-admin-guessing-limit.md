# ADR-0062: Sealed secrets and admin guessing limit

Status: Accepted (2026-12-22). Builds on ADR-0016 (tenant admin tokens), ADR-0031 (portal OIDC
sign-in), ADR-0033 (PostgreSQL and replicas), ADR-0042 (log export), ADR-0047 (SAML 2.0 sign-in)
and ADR-0061 (local users).

## Context

The installation key `ca-kek.key` (32 bytes in the PKI directory, shared by every Control Plane
replica) already sealed tenant CA keys, web inspection CA keys and local users' TOTP seeds in the
database.

Three gaps remained:

- Other secrets in the database were still stored in plain text in the database and its backups:
  the tenant OIDC client secret, the SAML service provider private key, and the log export
  `Authorization` header and webhook signing secret.
- There was no way to rotate `ca-kek.key` after a suspected leak or a staff change.
- Guessing admin Bearer tokens on `/v1/admin/` had no per-source rate limit, and the Control
  Plane did not warn when the super-admin token was shorter than 32 characters.

## Decision

### Sealing stored secrets in the store

The Control Plane wires its `pki.Authority` into `store.Store` via `Store.UseSealer`
(`pkg/store/seal.go`, `internal/controlplane/server.go`). The store seals four columns with
AES-256-GCM before writing and opens them on read:

- `tenant_oidc.client_secret` with AAD `oidc-client-secret:<tenant>`;
- `tenant_saml.sp_key` with AAD `saml-sp-key:<tenant>`;
- `export_destinations.auth_header` with AAD `export-auth:<destination id>`;
- `export_destinations.signing_secret` with AAD `export-signing:<destination id>`.

`Authority.SealSecret` (and `pki.KeySealer.SealSecret` in `pkg/pki/castore.go`) prepends
`opensase-secret:` to the AAD string, separating these values from CA private keys sealed with the
same installation key and binding each ciphertext to its purpose and owner so a sealed value
cannot be copied to another row.

Sealed values in these columns start with `sealed:v1:` followed by raw base64 of
`nonce || ciphertext`. Reads fail closed whenever a `sealed:v1:` value cannot be decoded or
opened (wrong key, tampered row, or no sealer configured).

At startup, `Server.Serve` runs `Store.SealLegacySecrets` in one database transaction to seal any
non-empty plain-text values left from earlier installations and logs how many values were sealed. On SQLite it also zeroes the replaced values in the database
pages (`secure_delete`) and truncates the write-ahead log, which otherwise keeps older page versions.

### Offline key rotation

`opensasectl store rotate-kek` rotates `ca-kek.key` offline:

1. Stop every Control Plane replica.
2. Run `opensasectl store rotate-kek -db DSN -kek OLD -new-kek NEW`. The old key file must exist
   and be 32 bytes; the new key file is loaded or created with mode `0600` (`pki.LoadOrCreateKEK`).
   The command refuses if both keys are equal.
3. `Store.RekeySecrets` re-seals every stored secret in a single database transaction using two
   `pki.KeySealer` instances (`pki.NewKeySealer`) and `pki.RekeyCAKey`: tenant and inspection CA
   private keys, local account TOTP seeds (`totp_secret` and `totp_pending`), and the four OIDC,
   SAML and log export columns (also sealing any remaining plain-text values). Any failure rolls
   back the entire transaction.
4. Put the new key file in place of `ca-kek.key` (mode `0600`) on every Control Plane replica and
   start them.

Backups taken before the rotation still need the old key. Keep the old key only with those
backups, nowhere else.

### Admin credential guessing limit and token length warning

`requireAdmin` (`internal/controlplane/admin.go`) enforces a per-source-IP limit on refused admin
Bearer tokens using the TCP peer address (`r.RemoteAddr`):

- After `DefaultAdminAuthRate` (20) refused credentials in one minute from a source IP, every
  admin API request from that IP gets `429 Too Many Requests` with `Retry-After: 60` until the
  minute ends, including requests with a valid token, so a guess cannot be confirmed by a
  different answer.
- An IPv6 source counts as its /64, since one host can use any address of it.
- Requests without a Bearer credential do not count towards the limit.
- Control Plane flag `-admin-auth-rate N` or variable `OPENSASE_ADMIN_AUTH_RATE` (default `20`, `DefaultAdminAuthRate` in
  `internal/controlplane/server.go`) configures the limit. The dev stack sets `1000` so the
  security suite can take its timing samples; check `SEC-AUTH-006` in
  `test/security/go/zz_ratelimit_test.go` verifies the limit.
- At startup, the Control Plane logs a warning when `OPENSASE_ADMIN_TOKEN` is shorter than 32
  characters (the hard minimum stays 16 characters).

## Alternatives considered

- **Seal secrets in the Control Plane HTTP handlers instead of the store.** Rejected because every
  reader and writer (handlers, background log exporter, migration helpers) would have to remember
  to seal and open each column, making it easy to miss a code path.
- **Online key rotation with per-value key IDs.** Rejected for now because it adds key-ring
  management and state across replicas for little gain when rotations are rare.
- **A global admin guessing limit across all sources.** Rejected because a few sources sending
  bad tokens could lock out every administrator.

## Consequences

Good:

- Database files and backups no longer store OIDC client secrets, SAML SP private keys, or log
  export credentials in plain text.
- Existing installations seal plain-text secrets automatically on first start.
- Operators can replace `ca-kek.key` in one atomic transaction without leaving half-migrated rows.
- Online guessing of admin tokens is throttled per source IP without allowing a global denial of
  service.

Trade-offs and limits:

- Losing `ca-kek.key` now also loses stored OIDC, SAML and log export secrets (in addition to CA
  private keys and TOTP seeds); they have to be re-entered, and restoring an older backup needs
  the key that was active when that backup was taken.
- Every Control Plane replica must share the same `ca-kek.key`.
- Key rotation requires downtime while all Control Plane replicas are stopped.
- A NAT shared by administrators and a guesser can block those administrators from the admin API
  for up to a minute.
- Plain-text copies of CA keys in the PKI directory are not covered by `ca-kek.key`.
