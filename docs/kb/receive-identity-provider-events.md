# Receive security events from your identity provider

The Control Plane polls your identity provider's OpenID Shared Signals Framework (SSF) stream every 30 seconds over outbound HTTPS using poll delivery (RFC 8936). It checks each event token and records the event.

You choose what follows. By default events are only recorded. With `-sign-in-on`, a revoked session also takes access away from the user's devices until the user signs in again.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)

## Before you start

- Your identity provider must send SSF events with poll delivery (RFC 8936).
- Event tokens must be signed with `RS256`.
- Create a client at your identity provider that can get an access token with the client credentials grant and the `ssf.read` scope.
- Create the poll stream at your identity provider first. OpenSASE does not create it.
- If your identity provider is on a private address, the operator must start the Control Plane with `-oidc-allow-private`.

## Steps

1. Save the client secret to a `0600` file.
2. Configure the event stream with `opensasectl signals set`:

    ```sh
    opensasectl signals set -tenant <tenant> \
      -issuer https://idp.example.com \
      -client-id <client-id> \
      -client-secret-file /path/to/client-secret
    ```

3. Add optional flags only when needed:
    - `-stream-id <id>`: needed only if the client has several poll streams.
    - `-token-url <url>`: needed only if the issuer has no OpenID discovery document.
    - `-match-email`: also accept events that name a user by email address (see below).
    - `-sign-in-on <events>`: require a new sign-in after these events (see below).

To change the settings later, run `signals set` again with all the flags. You can leave out
`-client-secret-file` to keep the stored secret, if the issuer and the token URL stay the same.
If you leave out `-sign-in-on`, events are only recorded again, and devices that wait for a sign-in
get their access back.

To remove the stream later:

```sh
opensasectl signals delete -tenant <tenant>
```

## Require a new sign-in

Start with recording only for some days, and look at the events that arrive. A provider may also send `session-revoked` when a user signs out normally. Then add the events that should have an effect:

```sh
opensasectl signals set -tenant <tenant> \
  -issuer https://idp.example.com \
  -client-id <client-id> \
  -sign-in-on session-revoked,credential-change
```

| Event | What it does with `-sign-in-on` |
|---|---|
| `session-revoked` | Requires a new sign-in on all devices of the user. |
| `credential-change` | The same, but only when a credential was revoked or deleted. A new passkey has no effect. |

The tenant must use [OpenID Connect](set-up-oidc-sign-in.md) or [SAML](set-up-saml-sign-in.md) sign-in.

**What the user sees.** Within about a minute the device can reach only DNS, the Control Plane, the sign-in page of the identity provider and the remediation domains of the [device posture](../operations/posture.md) settings. Open connections to anything else are cut, also at the Edge. The app asks the user to sign in, and a sign-in later than the event restores access on that device. Each device needs its own sign-in.

**What is left out.** Site connectors and gateways keep working, because a whole network depends on them and nobody signs in there. Local users are never matched.

**Pages from other hosts.** Only the host of the issuer (OpenID Connect) or of the sign-in address (SAML) is open. If your provider loads parts of its sign-in page from other hosts, add those to the remediation domains first, or users cannot sign in.

### When reactions pause

If the events of one hour would reach more than 20 % of the tenant's active users, and at least 5 users, OpenSASE stops reacting, so that a mistake at the provider does not lock everyone out. Further events are kept with the result `held`. `opensasectl signals get` shows `PAUSED`, and the audit log has an entry `signals.paused`.

Look at the events. To continue, run `signals set` again with all the flags. This does not apply the held events: if they were real, [revoke the devices](revoke-a-device.md) of those users.

## How users are matched

By default, OpenSASE matches events by issuer and subject. The Control Plane saves a user's issuer and subject when the user signs in with OpenID Connect to enrol a device or to confirm their sign-in. A user who has not signed in since the upgrade is not matched yet.

Pass `-match-email` to also accept events that name an email address. This option is off by default because email addresses can be reused. Turn it on if your tenant uses SAML sign-in.

Local users are never matched.

## Check that it works

1. Check the stream status:

    ```sh
    opensasectl signals get -tenant <tenant>
    ```

    Check `last success` and `last error` to confirm polling works.

2. List received events:

    ```sh
    opensasectl signals events -tenant <tenant>
    ```

Each event has one of these results:

| Result | Meaning |
|---|---|
| `recorded` | The event matched a known user. Access did not change. |
| `sign-in-required` | At least one device of the user needs a new sign-in. |
| `held` | It would need one, but reactions are paused. |
| `no-user` | The event was valid, but no tenant user matched it. |
| `ignored` | The event type has no use in OpenSASE. |

## Event types

OpenSASE recognizes these security event types:

- `session-revoked`
- `credential-change`
- `device-compliance-change`
- `risk-level-change`

## Limits

- Recorded events are kept for 8 days.
- If the identity provider is down or refuses the connection, nothing changes for users: they keep the access they have. The Control Plane retries with growing pauses up to 5 minutes.
- A refused event token is reported back to the provider and counted under `refused tokens` in `opensasectl signals get`.

## If something goes wrong

| Error or refusal | Likely cause and fix |
|---|---|
| `access token: HTTP 401` | The client ID or client secret is wrong. Check the client credentials and update the secret file. |
| `stream configuration: there is no such stream with poll delivery (RFC 8936)` | The client has no matching poll stream at the provider. Create a poll delivery stream at the provider, or check `-stream-id`. |
| `invalid_audience` refusal | The token names an audience that is not in the stream's configuration (`aud`). Check the audience of the stream at the provider. The Control Plane reads the configuration again every hour and after an error. |
| `invalid_key` refusal | The token names a signing key that the provider does not publish. Check the `jwks_uri` in the provider's SSF configuration. |
| `invalid_request` refusal | The text after the code says which check failed, for example that the algorithm is not `RS256` or that the token is older than 7 days. |

## Related

- [How to set up OpenID Connect sign-in](set-up-oidc-sign-in.md)
- [How to set up SAML 2.0 sign-in](set-up-saml-sign-in.md)
- [How to sync users and groups with SCIM 2.0](sync-users-with-scim.md)
- [CLI reference](../reference/cli.md)
- [Admin and device API reference](../reference/admin-api.md)
