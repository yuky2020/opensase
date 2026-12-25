# ADR-0067: Device key in the security hardware

Status: Accepted (2026-12-24), with the recommended option of each open decision and the contract
changes below. Built in the steps of the rollout section. Builds on [ADR-0002](0002-client-tunnel-wireguard-pq-psk.md) (PQ tunnel),
[ADR-0012](0012-android-client-first.md) (Android first) and [ADR-0035](0035-device-posture.md)
(posture; it leaves attestation for 1.x).

## Context

The Client's device identity is an ECDSA P-256 key stored in a file in the app's private directory
(`device.key`, mode `0600`, and `device.pem` after renewal). That key signs the mutual TLS
handshakes with the Control Plane and with the Edge, including each new PQ PSK epoch every 10
minutes ([ADR-0002](0002-client-tunnel-wireguard-pq-psk.md)). Anyone who copies the file is the
device until it is revoked. A device certificate lasts 24 hours, but it can be renewed with the
key.

At half its life, the Client generates a new P-256 key and renews the certificate over mutual TLS
(`POST /v1/renew`). The Control Plane refuses a renewal with the same key (`handleRenew` in
`internal/controlplane/hardening.go`). Binding only the first key to hardware would be worthless,
because the next renewal could move the identity to a software key.

Posture ([ADR-0035](0035-device-posture.md)) is self-reported by the Client over mutual TLS. It is
advisory evidence, not attestation, and [ADR-0035](0035-device-posture.md) leaves attestation for
1.x.

Existing platform mechanisms differ in maturity:

- **Android Keystore.** Key material does not enter the app process. Keys can live in the TEE or
  in StrongBox, which is slower and more limited. Key attestation gives a certificate chain that
  says how the key is stored and contains the server's challenge, the app's identity and the
  verified boot state. The server must check that the chain ends in a Google attestation root
  (more than one is current), check the revocation status list, and read the security level
  (`Software`, `TrustedEnvironment`, `StrongBox`). Remote key provisioning means that a device may
  need the Internet to get attestation certificates.
- **ACME device attestation.** `draft-ietf-acme-device-attest-10` (`device-attest-01`) carries a
  WebAuthn attestation object over ACME and leaves verification to the CA's policy.
- **TPM 2.0.** Go libraries exist (`google/go-tpm`, `google/go-attestation`).
  `google/go-attestation` says that its API may change and that Windows support is relatively
  immature.

## Decision

```text
Client (Go core) -> gomobile Platform -> Android Keystore (create with challenge / sign digest)
Client -> Control Plane (challenge, then CSR + attestation chain on enroll and every renew)
```

### Android Keystore and bridge

- **Android first.** Following [ADR-0012](0012-android-client-first.md), new enrolments on Android
  create the device key in the Android Keystore: ECDSA P-256, purpose sign only, not exportable,
  no user presence required (the tunnel reconnects in the background) and usable for the
  pre-hashed SHA-256 signatures of Go's `crypto.Signer`.
- **TEE by default.** Keys live in the TEE by default. StrongBox is an option only after measuring
  its latency and battery impact on real hardware.
- **Signing through `crypto.Signer`.** The Go core signs CSRs and mutual TLS handshakes through a
  `crypto.Signer` that calls the native app, replacing the `*ecdsa.PrivateKey` assumption in
  `mobile/engine.go`, `mobile/renew.go` and `mobile/state.go`. `gomobile` `Platform` in
  `mobile/api.go` gets methods to create a key with a challenge and to sign a digest with a named
  key. The private key never crosses the bridge. On Android, `stateDir` keeps only the key
  reference and certificate chain rather than writing a private key to `device.key` or
  `device.pem`. Host platforms without support say so.

### Attestation at enrolment and renewal

- **Enrolment.** The Client asks the Control Plane for a challenge (random, single use, valid for
  5 minutes, bound to the provisioning flow), creates the hardware key with it, and sends the
  attestation chain with the CSR in `POST /v1/enroll`.
- **Control Plane checks.** The Control Plane verifies all of the following:
  - the chain ends in a pinned Google attestation root;
  - no certificate in the chain is revoked on the revocation status list;
  - the challenge matches the issued challenge (which is consumed on use);
  - the attested public key equals the CSR's public key;
  - the key was generated in the hardware;
  - the key purpose is sign only;
  - the security level is at least `TrustedEnvironment` for both attestation and key;
  - the app package name and signing certificate are in the operator's allowed list;
  - the verified boot state is recorded.
- **Every renewal.** Because `POST /v1/renew` requires a new key, each renewal fetches a new
  challenge over mutual TLS, generates a new hardware key with it and sends a new attestation.
- **No step down.** A device marked hardware-bound can never renew with a key without valid
  attestation. If attestation fails for a temporary reason, the old certificate stays valid until
  it ends and the Client retries; after that, the device returns as in
  [ADR-0074](0074-return-with-an-expired-certificate.md), which needs a valid attestation too.
  Renewal starts at half of the 24 hours, so a device has about 12 hours to get a valid
  attestation. How often real phones miss that window is not verified and must be measured before
  the tenant requirement ships.
- **Storage transaction.** The attestation state is stored with the device record together with
  the hash of the current public key, in the same transaction as the certificate update.

### Software fallback, existing devices and policy

- **Software fallback.** A device without hardware support still enrols, unless the tenant forbids
  it. It is shown as "software key" and is never shown as hardware-bound.
- **Existing devices.** Devices already enrolled stay on software keys until they enrol again, or
  move once through a renewal that carries a valid attestation. That one step up proves only that
  the identity is in hardware from then on, not that the old key was never copied; the device is
  shown as moved from a software key.
- **Tenant posture.** Tenant posture gets a "hardware key" requirement that works like the other
  posture checks in [ADR-0035](0035-device-posture.md): refuse enrolment, warn or restrict via the
  Policy Snapshot. The Control Plane computes it only from what it verified at enrolment and
  renewal, never from the self-reported Posture.

### Privacy, roots and revocation list

- **Privacy.** Do not request device ID attestation (serial number or IMEI). Store only the
  security level, verified boot state, current key hash, attestation time and verification result.
  Do not store or log the attestation chain. Other fields of the leaf certificate are not kept.
- **Roots and revocation list.** Attestation roots are pinned in the release. The revocation
  status list is fetched by the Control Plane from Google and cached. An operator without Internet
  access can load it from a file. If the list is too old, new enrolments that require hardware
  fail closed and existing devices keep working. The exact cache refresh interval and maximum list
  age are not verified here and must be set during implementation.

## Limits

- **No protection against live device compromise.** Hardware binding stops copying the identity.
  It does not stop malware with control of the device from using the key while it is there.
- **WireGuard private key stays in software.** The session WireGuard key in `mobile/session.go`
  stays in software. A copied WireGuard key alone does not open a new PQ PSK epoch, which needs
  the device key. The exact exposure within one 10-minute epoch is not verified here and must be
  checked during implementation.
- **Vendor trust.** Verification relies on the vendor's attestation keys and firmware. The
  revocation list exists because attestation keys can be compromised.
- **Not post-quantum.** P-256 is not post-quantum. Go's TLS and Android hardware support for
  ML-DSA client keys is not verified yet and is a later step; see
  [ADR-0068](0068-hybrid-snapshot-signatures.md).
- **Custom ROMs.** The verified boot state is self-signed or unverified. The Control Plane records
  it and the tenant decides.

## Approaches considered

1. **Android Keystore with attestation at enrolment and every renewal (chosen).** Keeps the device
   identity in hardware across its life, preserves key rotation and gives the Control Plane
   verifiable proof instead of taking the Client's word.
2. **Android Keystore without attestation.** Easy to build and stops simple copying of
   `device.key`, but the Control Plane only has the Client's word that the key is in hardware.
3. **One long-lived hardware key reused for all certificates.** Needs fewer attestations, but the
   Control Plane refuses key reuse on purpose (`handleRenew`), and reusing a key weakens rotation.
4. **ACME with `device-attest-01`.** Standard format (`draft-ietf-acme-device-attest-10`), but it
   needs an ACME server flow that OpenSASE does not have and still leaves verification to CA
   policy. We reuse its verification ideas without adding ACME.
5. **TPM 2.0 first.** Covers desktops and servers, but the scope is larger and Windows support in
   `google/go-attestation` is relatively immature.

## Contract changes

Approved by the lead:

- **`pkg/api/types.go`.** Add the challenge endpoint (for enrolment bound to the provisioning flow
  without a client certificate, and for renewal over device mutual TLS) and its response type. Add
  optional `Attestation` fields (format name and certificate chain) to `EnrollRequest` and
  `RenewRequest`; Connectors also send `RenewRequest` on `POST /v1/connector/renew`, so keeping it
  optional leaves Connectors unchanged. Add the "hardware key" requirement to `PosturePolicy`,
  which lives in `pkg/api/types.go` rather than `pkg/policy/types.go` (`Snapshot.PostureFailing`
  in `pkg/policy/types.go` is already `[]string` and needs no type change). Add `keyProtection`
  (`software` | `tee` | `strongbox`) and verified boot fields to the device views
  (`ExportedDevice` in `pkg/api/types.go` and `AdminDevice` in
  `internal/controlplane/handlers.go`).
- **`mobile/api.go`.** Add `Platform` methods for creating a key with a challenge and signing a
  digest with a named key, within `gomobile`'s primitive and `[]byte` types.
- **Compatibility.** An older Client sends no attestation and is a software key device. An older
  Control Plane has no challenge endpoint: the Client then uses the Keystore key without
  attestation, and says so.

## Rollout

1. Add the `crypto.Signer` abstraction in the Go core backed by the file key, with no behaviour
   change.
2. Add Android Keystore key support without attestation.
3. Add challenge issuance, attestation verification, atomic storage and no-step-down renewal.
4. Add the tenant posture requirement for hardware-bound keys.
5. Design TPM 2.0 support for Linux and Windows in its own ADR.

## Tests

- **Verifier table tests.** Test with recorded attestation chains covering valid chains, wrong
  challenge, wrong key, `Software` security level, revoked certificate, wrong app, refused renewal
  step down and replayed challenge.
- **Real phone.** The emulator has no real hardware attestation, so one real phone is required for
  end-to-end tests.
- **StrongBox measurements.** Measure battery use and signing latency with StrongBox on real
  hardware (checking against `mobile/api.go`'s short-callback expectation) before offering it.

## Open decisions

1. **Tenant default for software fallback.** Should tenants allow software fallback or require
   hardware by default? Options: allow software fallback and show key state, or require hardware
   keys by default. Recommended: allow and show, because desktops and older Clients without
   attestation still need to enrol.
2. **StrongBox or TEE by default.** Should Android use StrongBox when available or default to TEE?
   Options: prefer StrongBox automatically, or use TEE first and add StrongBox later. Recommended:
   TEE first, StrongBox after measuring, because StrongBox is slower and more limited and its
   latency and battery cost are not verified yet.
3. **Unlocked bootloaders and custom ROMs.** Should enrolment accept and record an unlocked or
   custom ROM boot state, or refuse it? Options: accept and record, or refuse globally.
   Recommended: accept and record so the tenant can refuse, because some tenants permit custom
   ROMs or test devices.
4. **Upgrading existing devices.** Should existing devices step up through renewal or enrol again?
   Options: one-time step up on renewal, or re-enrolment. Recommended: step up through renewal,
   marked as moved from software, because it avoids re-enrolling every user while keeping the
   earlier software key visible.
5. **Revocation status list source.** Should the Control Plane depend on Google's revocation list
   online or load it offline? Options: online only, file only, or online with cache and a file
   option. Recommended: online with cache and a file option for isolated installations, because
   online refresh catches revocations quickly while file loading keeps offline deployments
   working.

## Consequences

- Copying `device.key` or `device.pem` can no longer clone an attested Android device, neither
  immediately nor across 24-hour renewals.
- Android enrolment and renewal add a challenge round trip and may need Internet access for remote
  key provisioning. TLS handshake signatures cross the `gomobile` bridge into Android Keystore.
- The Control Plane depends on pinned Google attestation roots (updated with releases) and on
  Google's revocation status list (cached, with a local file fallback).
- Tenants that enable the hardware-key requirement block or restrict older Clients, desktops and
  Android devices without TEE attestation until other platforms are covered.
- Older Clients and older Control Planes keep working together: older Clients stay software-key
  devices, and a newer Android Client talking to an older Control Plane uses an unattested
  Keystore key and says so.

## Sources

- https://developer.android.com/privacy-and-security/security-key-attestation
- https://source.android.com/docs/security/features/keystore/attestation
- https://developer.android.com/privacy-and-security/keystore
- https://datatracker.ietf.org/doc/draft-ietf-acme-device-attest/
- https://github.com/google/go-attestation
- https://github.com/google/go-tpm
