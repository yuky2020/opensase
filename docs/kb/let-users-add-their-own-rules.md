# How to let users add their own rules

Allow end users to add personal firewall rules and per-app network settings in their OpenSASE app without weakening your mandatory tenant policy.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Review your **Tenant rules** and **Per-app policies** so mandatory blocks are defined in the tenant layer.

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu.
    2. Under **General**, turn **Allow user rules** on (or off to forbid personal rules).
    3. Click **Save** at the top of the page.

=== "CLI"

    1. Fetch the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Set `"allowUserRules": true` (or `false` to disable):

        ```json
        "allowUserRules": true
        ```

    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### What users can and cannot override

When **Allow user rules** is enabled, users manage their own rules on the **Rules**, **Apps**, and **DNS** (**My domains**) tabs of the client app. Saving calls `PUT /v1/self/rules` and recompiles snapshots for all of that user's devices.

- **Users CAN:**
    - Add personal allow or block firewall rules (`source: "user"`), evaluated **after** all tenant rules.
    - Block or allow domains in **My domains** (stored as personal rules).
    - Set per-app network access (Wi-Fi, Mobile data, Roaming) for apps that do not have a tenant per-app policy.
- **Users CANNOT:**
    - Override any matching rule in **Tenant rules** (tenant rules always run first).
    - Override any tenant **Per-app policy** entry.
    - Allow unlisted apps when **Lockdown** is enabled (in Lockdown mode, user rules can only block).
    - Change DNS blocklists, web categories, SaaS controls, TLS inspection, DLP, malware scanning, SafeSearch, or device posture rules.

When **Allow user rules** is disabled, `PUT /v1/self/rules` returns HTTP 403 and the client app shows **Your organization does not allow personal rules.**

## Check that it works

1. On an enrolled client device, open **Settings** and confirm **Personal rules** shows **Allowed by your organization** (or **Not allowed by your organization** when off).
2. Add a test rule in the client app's **Rules** tab and confirm it saves and issues a new policy snapshot version.
3. In the portal, open [Policy test](test-a-policy.md) for that device and confirm a flow matching the user's rule returns **Layer** `user`.

## If something goes wrong

- **User gets HTTP 403 when saving rules:** **Allow user rules** is turned off in the tenant policy. Enable it and save.
- **User's allow rule has no effect:** A tenant rule matched first, a tenant per-app policy is set for that app, or **Lockdown** is enabled. Run [Policy test](test-a-policy.md) to see which layer decided the flow.
- **Toggles on the Android Apps tab are read-only:** **Allow user rules** is disabled, or the specific app is locked by a tenant per-app policy.

## Related

- [How to write firewall rules](write-firewall-rules.md)
- [How to control apps per network on Android](control-apps-per-network.md)
- [How to test a policy](test-a-policy.md)
- [Policy editor](../admin/policy.md)
