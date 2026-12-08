# How to control apps per network on Android

Set mandatory per-app network rules for Android packages across Wi-Fi, mobile data, and roaming, and optionally turn on Lockdown mode to block unlisted apps.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Collect the Android package names you want to control (for example `com.example.app`).
- Note that per-app policies apply on Android devices only; Edges ignore app and network attributes.

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu.
    2. In the **Per-app policies** section, click **Add**.
    3. Enter the **Package name** (for example `com.example.app`).
    4. Set a verdict (**Allow**, **Block**, **Ask cloud**, or **Not set**) for each network:
        - **Wi-Fi**
        - **Mobile data**
        - **Roaming**
    5. Click **Save** in the dialog.
    6. Optional: under **General**, turn on **Lockdown** to block every app that does not have a tenant per-app policy.
    7. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Fetch the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add package entries under `apps` and optionally set `"lockdown": true`:

        ```json
        "lockdown": false,
        "apps": {
          "com.example.app": {
            "wifi": "allow",
            "cellular": "block",
            "roaming": "block"
          }
        }
        ```

    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### How Lockdown and user rules interact

- **Without Lockdown:** An app with **Not set** (or no entry) falls through to the user's per-app setting (if **Allow user rules** is on) and then to **Default action**.
- **With Lockdown enabled:** Apps without a tenant per-app policy are blocked with layer `lockdown`. User rules can only block; users cannot allow an unlisted app.
- Tenant per-app policies always override user per-app settings for that package.

## Check that it works

1. Open [Policy test](test-a-policy.md), select an Android device, and leave **Evaluate as the Edge** off.
2. Enter the **Application package** and pick a **Network type** (**Wi-Fi**, **Mobile data**, or **Roaming**), then click **Test**.
3. Confirm the result shows **Layer** `app` with **Rule ID** `app:<package>` (or `lockdown` for an unlisted app when Lockdown is on).
4. On the Android device, open the **Apps** tab and verify the app shows **Set by your company policy**.

## If something goes wrong

- **App policy does not trigger in Policy test:** Make sure **Evaluate as the Edge** is turned off; Edge mode ignores app and network fields.
- **Tenant firewall rule overrides the app policy:** Tenant firewall rules run before per-app policies. Check if a higher-layer rule in **Tenant rules** matched the flow first.
- **Users complain all apps are blocked:** Check whether **Lockdown** is turned on under **General**. In Lockdown mode, you must explicitly allow every needed app in **Per-app policies**.

## Related

- [How to let users add their own rules](let-users-add-their-own-rules.md)
- [How to write firewall rules](write-firewall-rules.md)
- [How to test a policy](test-a-policy.md)
- [Policy editor](../admin/policy.md)
