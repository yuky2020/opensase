# ADR-0068: Hybrid post-quantum signatures on Policy Snapshots

Status: Proposed (2026-12-24). Nothing is implemented. The contract changes below need the lead's
approval. Builds on [ADR-0002](0002-client-tunnel-wireguard-pq-psk.md) (PQ tunnel) and
[ADR-0014](0014-private-edge.md) (offline cache, Private Edge). ADR-0008 is only a row in
[docs/adr/README.md](README.md) (Proposed, no file): this ADR takes over its Policy Snapshot part.

## Context

OpenSASE uses a hybrid post-quantum key exchange (`X25519MLKEM768` in TLS 1.3), but its signatures
are still classic. The Control Plane signs each Policy Snapshot with Ed25519
(`internal/controlplane/snapshot.go`, `pkg/policy/evaluate.go`) so that an Edge or anything on the
path cannot change a device's policy. A future quantum computer that breaks Ed25519 could forge
Policy Snapshots.

Unlike encryption, signatures have no "record now, decrypt later" problem: the risk starts when
such a computer exists. Devices and keys live for years, so the change must be ready before then.

Platform and repository facts that shape this design:

- Go 1.27 adds `crypto/mldsa` in the standard library (FIPS 204), with support in `crypto/x509`
  and `crypto/tls` (TLS 1.3). It is not available with the FIPS module v1.0.0, but is with v1.26.0
  or later.
- Repository rules allow only standard library crypto.
- Measured on one desktop CPU (Ryzen 9 9900X) with a 20 kB payload, ML-DSA-65 has a 3309-byte
  signature and a 1952-byte public key, signs in about 0.39 ms and verifies in about 0.13 ms,
  against about 0.04 ms for Ed25519 signing. It is not measured on Android.
- RFC 9881 defines ML-DSA in X.509. RFC 10073 defines composite ML-DSA signatures in X.509, with
  Ed25519 combinations. Use of composites in TLS is not verified.
- Clients (`mobile/loops.go`, `snapshotKeys`) and Edges (`internal/edge/cpclient.go`,
  `parseBundle`) skip published signing keys whose algorithm they do not know. `policy.Verify`
  (`pkg/policy/evaluate.go`) refuses an envelope whose `alg` is not `"ed25519"`.

## Decision

### Dual signatures in the envelope

- **Two signatures, both required.** `policy.Envelope` keeps `keyId`, `alg` (`"ed25519"`),
  `payload` and `signature` unchanged, and adds an optional field `pq` with `keyId`, `alg`
  (`"ml-dsa-65"`) and `signature`. Both signatures cover the same `payload` bytes.
- **Context string.** ML-DSA signs with the context `"opensase/snapshot/v1"`, so a Policy Snapshot
  signature cannot be reused for another purpose.
- **ML-DSA-65.** Use ML-DSA-65 rather than 44 or 87: it gives security category 3, the same
  category as ML-KEM-768 in `X25519MLKEM768`.
- **Compatibility.** Old Clients ignore `pq` and check Ed25519 as today.

### Verification and downgrade protection

- **Both-required verification.** A new verification function in `pkg/policy` takes trusted keys
  of both kinds. If the verifier trusts any ML-DSA key for this Control Plane, both signatures
  must be valid. A missing or bad second signature is an error, and the last good Policy Snapshot
  stays in force (as today in `mobile/loops.go` and `internal/edge/registry.go`). Only a verifier
  that has never learned an ML-DSA key accepts Ed25519 alone.
- **Pinning.** The fact "this Control Plane signs with ML-DSA" is stored on the Client with its
  enrolment (`enrollment.json`) and on the Edge with its trust state (persisted in `-state-dir`
  when set). A key list without ML-DSA keys must not remove that pin or drop trusted ML-DSA keys.
- **Signed key lists.** Today the Client replaces its trusted keys with the list from
  `GET /v1/pki/ca` (`mobile/loops.go`), and the Edge replaces its bundle on each peer sync
  (`internal/edge/cpclient.go`). That list must no longer remove or replace an ML-DSA key by
  itself: a new ML-DSA key is accepted only when the list is signed by a trusted ML-DSA key. The
  list is signed with its own context, `"opensase/keylist/v1"`, so a snapshot signature can never
  pass as a key list or the other way round.
- **First learning.** First learning is trust on first use over the verified TLS connection to the
  Control Plane, at enrolment (`POST /v1/enroll`) or at the first refresh after updating.

### Key storage, rotation and loss

- **Key storage.** The ML-DSA seed is stored next to the Ed25519 key (`snapshot.key`, `pkg/pki`
  `LoadOrCreateSigningKey`) with the same protection (mode `0600`), and never logged. With several
  replicas it is one more shared file, like the snapshot signing key today
  ([ADR-0033](0033-postgresql-and-replicas.md)): a replica that would create a different key of its
  own must refuse to start instead. On Kubernetes that directory is a Secret, so the operator adds
  the seed there before the upgrade. Whoever steals the Control Plane's key files gets both keys:
  hybrid signing does not help there.
- **Rotation.** Publish the new ML-DSA key in a key list signed by the old ML-DSA key, wait until
  devices have had time to learn it, then sign Policy Snapshots with it. The signed key list
  carries a monotonic counter so that an old list cannot be replayed. A device that was offline
  for the whole overlap enrols again.
- **Lost or stolen ML-DSA key.** There is no automatic way back. Because pinned verifiers refuse
  unsigned key changes, every pinned device must enrol again (and Edges with persisted trust state
  must reset their pinned key state), unless an optional offline recovery key is adopted under
  Open decision 3. That operational cost is high and must be planned for before enabling ML-DSA.

### Offline cache

- The Client (`snapshot.json`) and Private Edge (`state.json`, [ADR-0014](0014-private-edge.md))
  cache the full `Envelope` with both signatures and check both again at start.

## Limits

- **Policy Snapshots only.** This first phase protects Policy Snapshots only. The certificates of
  the Control Plane, the Edge, the Connector and the device, and so the authentication of TLS,
  stay ECDSA/classic.
- **Quantum impersonation at enrolment.** An attacker with a quantum computer who can also
  impersonate the Control Plane in TLS can still enrol a new device to itself. Devices that
  already pinned the ML-DSA key refuse its Policy Snapshots and key lists.
- **Edges without a state directory.** They keep the pin only in memory, and learn the key again
  on first use after each restart.
- **Compromised Control Plane.** This change does not protect against a compromised Control Plane.
- **Phase two is not decided here.** ML-DSA or hybrid certificates for devices, Edges and the
  Control Plane (RFC 9881, RFC 10073), with `pkg/pqsession` and the size of TLS handshakes, belong
  in a later ADR.

## Approaches considered

1. **Second detached signature in the envelope (chosen).** Old Clients keep working because they
   ignore `pq`, and the rule is simple to reason about.
2. **Replace Ed25519 with ML-DSA alone.** Breaks old Clients and relies on one young algorithm and
   implementation.
3. **Composite signature as one algorithm.** Cannot be stripped by design, but is defined for
   X.509 (RFC 10073), is not in Go's standard library, and breaks old Clients.
4. **SLH-DSA (hash-based).** Conservative security basis, but much larger signatures and slower
   signing. Go 1.27 has no package for it in the standard library.
5. **Start from certificates.** Larger change that touches `pkg/pqsession` and makes every TLS
   handshake larger.

## Contract changes

- `pkg/policy/types.go`: add `PQ *PQSignature` (`json:"pq,omitempty"`) to `Envelope`, where
  `PQSignature` holds `KeyID`, `Algorithm` (`json:"alg"`) and `Signature`, plus the dual-signature
  sign and verify function signatures in `pkg/policy`.
- `pkg/api/types.go`: `api.SigningKey` already carries `alg` and can publish ML-DSA keys. Add a
  new field in `PKIBundle` for the signed key list (keys, counter and ML-DSA signature).
- `pkg/pqsession`: none in this phase.

## After the review of issue #117

Issue #117 asks for a review of the post-quantum session and PSK handling. Its outcome may change
where keys are stored, how they are wiped, the rotation procedure and the order of phase two. The
`Envelope` format and the "both required" rule do not depend on it. This ADR should not be accepted
before that review is read.

## Rollout

Pinning must ship in the same release as the first use of published ML-DSA keys, otherwise
stripping works. Steps 1 and 3 stay consistent with this rule:

1. Release dual-signature verification, ML-DSA pinning and signed key-list verification in Client
   and Edge first. A Client or Edge starts to pin as soon as it can verify: while the Control
   Plane publishes only Ed25519 keys, it keeps accepting Ed25519 alone, and pins as soon as it
   sees an ML-DSA key.
2. Release the Control Plane change: it creates the ML-DSA-65 seed next to `snapshot.key`,
   publishes the key with the signed key list (counter 1), and signs every new Policy Snapshot
   with both Ed25519 and ML-DSA-65. Old Clients ignore `pq` and the unknown key algorithm.
3. Pinning and signed key lists take effect on updated Clients and Edges as they enrol or refresh
   `GET /v1/pki/ca` and receive dual-signed Policy Snapshots; once pinned, stripping `pq` or
   sending an unsigned key list fails closed.
4. After all supported Clients have the step 1 code, a new Client refuses to enrol with a Control
   Plane that publishes no ML-DSA key.
5. Handle phase two (certificates and `pkg/pqsession`) in its own ADR.

## Tests

- Known answer tests from the standard library's `crypto/mldsa` use.
- Stripped `pq` signature rejected when ML-DSA is pinned.
- Swapped signatures (Ed25519 and ML-DSA from different snapshots) rejected.
- Wrong context string (anything other than `"opensase/snapshot/v1"`) rejected.
- Unknown Ed25519 or ML-DSA key ID rejected.
- Key list from `GET /v1/pki/ca` without ML-DSA keys refused once ML-DSA is pinned.
- Replayed signed key list with an equal or lower counter refused.
- Old Client with a new Control Plane (ignores `pq` and unknown key, checks Ed25519).
- New Client (unpinned) with an old Control Plane (accepts Ed25519 alone).
- Offline cache reload on Client (`snapshot.json`) and Private Edge (`state.json`): full envelope
  checked again at start, stripped or tampered cache refused.
- Snapshot and key-bundle size with the 3309-byte signature and 1952-byte public key.
- Verification time measured on a real Android phone.

## Open decisions

1. **ML-DSA-65 or ML-DSA-87?** Options: ML-DSA-65, ML-DSA-87. Recommended: ML-DSA-65, because it
   matches security category 3 of ML-KEM-768 in `X25519MLKEM768`.
2. **Require both signatures or accept either one?** Options: both required, either one accepted.
   Recommended: both required, because accepting either one gives an attacker the weaker of the
   two.
3. **How is a lost ML-DSA key recovered?** Options: new enrolment for every device, or an offline
   recovery key made at installation. Recommended: an offline recovery key as an option for
   operators, otherwise new enrolment, because it avoids re-enrolling every device when an
   operator keeps offline key material while leaving the default setup simple.
4. **When does Ed25519-only stop being accepted for new enrolments?** Options: immediately at step
   3, two minor releases after step 3, or never. Recommended: two minor releases after step 3,
   because it gives operators time to update Clients and Edges without leaving the downgrade path
   open indefinitely.
5. **Start before or after the review of issue #117?** Options: before the review, after the
   review is read. Recommended: after, because the review may change key storage, wiping, rotation
   and the order of phase two.

## Consequences

- Each Policy Snapshot envelope grows by the 3309-byte ML-DSA-65 signature (plus base64 and JSON
  overhead), and `PKIBundle` and `EnrollResponse` grow by the 1952-byte public key and signed key
  list.
- Signing on the Control Plane adds about 0.39 ms per snapshot on the measured desktop CPU
  (compared with about 0.04 ms for Ed25519), and verification adds about 0.13 ms there. Android
  verification time is not verified and must be measured on a real phone.
- Deployments running with Go's FIPS module v1.0.0 cannot use `crypto/mldsa`.
- Rotating the ML-DSA key requires an overlap long enough for offline devices to refresh; devices
  offline for the whole overlap, and all devices if the key is lost or stolen without an offline
  recovery key, must enrol again.
- Old Clients keep checking Ed25519 during rollout, while updated Clients and Edges gain hybrid
  post-quantum integrity on Policy Snapshots once pinned.

## Sources

- Go 1.27 release notes: https://go.dev/doc/go1.27
- NIST FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final
- RFC 9881 (ML-DSA in X.509): https://www.rfc-editor.org/rfc/rfc9881
- RFC 10073 (Composite ML-DSA in X.509): https://www.rfc-editor.org/rfc/rfc10073
