# ADR-0074: Return of a device that was off for a long time

Status: Accepted (2026-12-24), with the recommended options and the contract changes below. Builds
on [ADR-0002](0002-client-tunnel-wireguard-pq-psk.md) (PQ tunnel),
[ADR-0013](0013-ztna-connector.md) (Connector), [ADR-0048](0048-step-up-auth.md) (sign-in from a
device), [ADR-0059](0059-pixel-streaming-browser-isolation.md) (isolation nodes) and
[ADR-0067](0067-hardware-bound-device-key.md) (device key in hardware).

## Context

Device, Connector and isolation node certificates last 24 hours and renew at half their life. If a
device is off for longer, for example over a weekend, its certificate expires, the Control Plane
refuses it in the TLS handshake, and the device must be enrolled again. It then has a new ID and a
new address, and its history, routes and site membership stay with the old one. A Connector or a
node needs an administrator and a new key.

The short life of a certificate is worth keeping: an Edge accepts a certificate without asking the
Control Plane.

## Decision

A client whose certificate has expired can ask for a new one, for the same identity, on a
connection that serves only for that.

### The connection

- The client offers `opensase-return/1` as its **first ALPN protocol**, followed by `http/1.1`,
  which the Control Plane selects. TLS stays 1.3 with X25519MLKEM768 only (`pqsession.Harden`).
- For such a connection the Control Plane requires a client certificate but does not verify it in
  the handshake, which still proves that the client **has the key**. Session tickets are off.
- The connection has no verified chain, and every other route that needs a certificate requires
  one. It therefore reaches only `POST /v1/device/return`, `/v1/device/return/challenge`,
  `/v1/device/return/sign-in`, `/v1/connector/return` and `/v1/isolation/return`, besides the
  routes that need no certificate. Those return routes are closed on a normal connection.
- Edges change nothing: they never accept an expired certificate.

### The checks

The return routes make the same checks as a renewal, except for the end of validity: the chain up
to the organisation's CA and the provider root, both still valid; the client authentication usage;
the identity; the **last serial issued**, or the one before if the last was never used (a lost
response); no revocation; an active user; a **new key**; and, for a device whose key is in
hardware, a new attestation (ADR-0067).

### When a return is allowed

| Time since the expiry | Device of a user who can sign in | Other devices, Connectors, isolation nodes |
|---|---|---|
| Within the window | Returns by itself | Returns by itself |
| After the window | The user signs in | An administrator readmits it |

- **Window.** 0 to 90 days per organisation, 30 by default. With 0 a return always needs a sign-in
  or a readmission. Isolation nodes belong to no organisation and have a window of 30 days.
- **Sign-in.** The client asks for a sign-in on the return connection and opens the browser, as for
  ADR-0048. After the sign-in of the device's owner, the browser goes back to the client with a
  **one-time code**, valid for 5 minutes and for that device only. The client sends it with the
  return. The sign-in alone changes nothing.
- **Readmission.** An administrator presses *Readmit*. It is valid for 24 hours and one return.
- **Lost response.** The certificate whose return a sign-in or a readmission allowed may ask again
  for one hour, until the new certificate is used.
- **Superseded certificate.** A certificate that was replaced by one already in use is refused, and
  the audit log gets an entry (`return.superseded`, at most one per day and identity). Either the
  machine was restored from an old backup or its key was copied.
- **Many at once.** After an outage a whole office returns from one address. Only certificates that
  are not ours count towards the limit of failed attempts per address. Refused returns have a
  limit per identity (30 per hour). Clients wait a random time before they try.

After a return the client downloads the current policy before it opens the tunnel.

## Limits

- A copied key of a device that is off can be used until the window ends, and not only until the
  certificate expires. If the real device returns first, the copy is dead. If the copy returns
  first, the real device is refused and the audit log shows it. Revoking the device still blocks
  both at once. Organisations that do not accept this set the window to 0.
- The client must be recent enough. The Control Plane must be upgraded before the clients: with an
  older one the client says that it must be enrolled again, as before, but asks again about every
  15 minutes, so it returns after the upgrade.
- The client's clock decides when it asks for a return. A return with a certificate that is still
  valid is allowed, with the same checks.

## Approaches considered

1. **A separate connection for the return (chosen).** Normal connections keep the check of the
   validity in the TLS library, and an expired certificate reaches one handler.
2. **Certificates that last 30 days.** No new protocol, but an Edge would accept a copied
   certificate for 30 days.
3. **Accepting expired certificates on every connection**, with a check on each route. One route
   that forgets the check is a hole.
4. **A signature over HTTP with the old key**, without a client certificate. A protocol of our own
   for what TLS already proves.

## Contract changes

Approved by the lead:

- **`pkg/api/types.go`.** The return routes and `DeviceReturnRequest`, `ReturnRefused` and
  `ReturnALPN`; the readmit routes for devices, Connectors and isolation nodes;
  `GET` and `PUT /v1/admin/tenants/{t}/device-return` (`DeviceReturnSettings`); `ReturnInfo` in the
  admin views.
- **`mobile/api.go`.** A field of the status that says that a sign-in is needed, and the methods to
  start it and to complete it with the code.

## Rollout

1. Control Plane.
2. Go clients: device core, Connector and isolation node.
3. Apps, console and guides.

## Tests

Expired certificate on a normal connection and on every other route; another organisation's CA; a
certificate without its key; same key; lost response; superseded and revoked certificates; inactive
user; window of 0; readmission over, used and lost; codes of another device, expired, replaced and
used; hardware key without an attestation; 100 devices from one address; parallel returns.

## Consequences

- A device that was off for a weekend or a holiday connects again without anybody's help and keeps
  its ID, address, routes and history.
- `devices`, `connectors` and `isolation_nodes` rows are not enough to know if an identity can
  still connect: administrators see when it last asked to return.
