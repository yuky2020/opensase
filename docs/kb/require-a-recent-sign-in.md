# How to require a recent sign-in for sensitive apps

Require users to re-authenticate with your identity provider before accessing sensitive apps or domains by adding a sign-in freshness window (`authMaxAge`) to an allow rule.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Configure [OIDC sign-in](set-up-oidc-sign-in.md) or [SAML 2.0 sign-in](set-up-saml-sign-in.md) for your tenant. Step-up authentication requires an identity provider.
- For OIDC, verify your identity provider returns the `auth_time` claim in ID tokens when `max_age` is requested.

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu and stay on the **Form** tab.
    2. In **Tenant rules**, click **Add** (or edit an existing allow rule).
    3. Set **Action** to **Allow** (the freshness field appears only on allow rules).
    4. Enter **Require sign-in within** and choose **Unit** (**Minutes** or **Hours**). Allowed range: 5 minutes to 30 days.
    5. Fill the **Match** fields for the sensitive app (for example **Domains** and **Destination ports**).
    6. Click **Save** in the dialog. The rule row shows a chip such as **Sign-in ≤ 1h** or **Sign-in ≤ 30m**.
    7. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Export the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add `authMaxAge` (in seconds, minimum `300`, maximum 30 days) inside `match` on an `allow` rule:

        ```json
        {
          "id": "allow-admin-app",
          "source": "tenant",
          "priority": 50,
          "action": "allow",
          "match": {
            "domains": ["vault.example.com"],
            "ports": [{"from": 443, "to": 443}],
            "authMaxAge": 3600
          },
          "log": true
        }
        ```

    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### What the user sees and static provisioning keys

- When a device opens a matching flow and its last sign-in (`Snapshot.AuthAt`) is older than `authMaxAge`, the policy decision carries the rule ID `stepup:<rule-id>` and both the Client and the Edge block the flow until the user signs in again.
- The client app displays a banner: **Sign in again to open \<target\>** with a **Sign in** button.
- Clicking **Sign in** calls `POST /v1/device/reauth` and opens the identity provider with forced sign-in (OIDC `prompt=login` and `max_age=0`, or SAML `ForceAuthn`).
- After the user signs in, the Control Plane verifies that the account matches the device's owner and sends the browser back to the app with a one-time code. The app completes the sign-in with it; then the Control Plane updates `Snapshot.AuthAt` and pushes a new snapshot.
- **Devices enrolled with static provisioning keys** have no recorded sign-in time (`AuthAt` is unset). They cannot pass `authMaxAge` rules until the user completes an identity provider sign-in on that device.

## Check that it works

1. On an enrolled device whose last sign-in is older than your configured window (or enrolled with a static key), connect to the protected domain.
2. Confirm the client app shows the **Sign in again to open \<target\>** prompt.
3. Complete sign-in and confirm the app shows **Signed in** and access succeeds.

## If something goes wrong

- **HTTP 409 from `POST /v1/device/reauth`:** The tenant has no OIDC or SAML provider configured, or the device has no owning user. With the message "update the client to sign in on this device", the device runs an older app than before: update it.
- **"Sign-in did not match this device's user":** The user signed in at the identity provider with a different account than the device owner. Sign in with the device owner's account.
- **Re-authentication link expired:** The URL returned by `POST /v1/device/reauth` is valid for 10 minutes. Click **Sign in** again to start a new flow.

## Related

- [How to set up OpenID Connect sign-in](set-up-oidc-sign-in.md)
- [How to set up SAML 2.0 sign-in](set-up-saml-sign-in.md)
- [How to write firewall rules](write-firewall-rules.md)
- [ADR-0048: Step-up authentication](../adr/0048-step-up-auth.md)
