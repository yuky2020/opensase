# Receive security events from your identity provider

The Control Plane polls your identity provider's OpenID Shared Signals Framework (SSF) stream every 30 seconds over outbound HTTPS using poll delivery (RFC 8936). It checks each event token and records the event.

For now, events are only recorded. They do not sign anyone out and do not change access. A later version will be able to ask users for a new sign-in.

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

To change the settings later, run `signals set` again with all the flags. You can leave out
`-client-secret-file` to keep the stored secret, if the issuer and the token URL stay the same.

To remove the stream later:

```sh
opensasectl signals delete -tenant <tenant>
```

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
| `recorded` | The event matched a known user and was recorded. |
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
- If the identity provider is down or refuses the connection, nothing changes for users. The Control Plane retries with growing pauses up to 5 minutes.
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
