# How to test a policy

Evaluate a sample network flow against a device's signed policy snapshot without sending real traffic or writing flow logs.

**Who:** Tenant admin (role: `admin`, `policy-editor`, or `viewer`) or Operator (super-admin)
**Before you start:**

- Have at least one enrolled device in the tenant.
- Save any pending changes on the **Policy** page first; **Policy test** evaluates the device's compiled snapshot on the Control Plane.

## Steps

=== "Portal"

    1. Open **Policy test** in the navigation menu.
    2. Select an enrolled **Device** (shown with its user).
    3. Enter the sample flow:
        - **Protocol:** `TCP`, `UDP`, or `ICMP`.
        - **Destination IP:** IPv4 or IPv6 address (required).
        - **Destination port:** `0` to `65535` (required).
        - **Domain:** optional hostname (for example `api.example.com`).
        - **Application package:** optional Android package name (available when **Evaluate as the Edge** is off).
        - **Network type:** **Any**, **Wi-Fi**, **Mobile data**, **Roaming**, **Ethernet**, or **Unknown** (available when **Evaluate as the Edge** is off).
    4. Optional: turn on **Evaluate as the Edge** to simulate Edge evaluation (ignores device-only fields like app and network).
    5. Click **Test**.

=== "API"

    `opensasectl` has no `policy-test` subcommand; call `POST /v1/admin/tenants/<tenant>/policy-test` directly (any tenant role):

    ```sh
    curl --cacert <root.crt> -X POST \
      -H "Authorization: Bearer $OPENSASE_ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      -d '{
        "deviceId": "<device-id>",
        "edge": false,
        "flow": {
          "protocol": "tcp",
          "dstIp": "203.0.113.10",
          "dstPort": 443,
          "domain": "api.example.com",
          "app": "com.example.app",
          "network": "wifi"
        }
      }' \
      https://<controlplane>:9443/v1/admin/tenants/<tenant>/policy-test
    ```

### Reading the evaluation result

The **Evaluation result** card shows **Action** (`allow` or `block`), **Layer**, **Rule ID**, **Reason** (if present), and **Snapshot version**:

| Layer | Meaning |
|---|---|
| `tenant` | Matched a tenant firewall rule (`Rule ID` is the rule ID, or `stepup:<rule-id>` for step-up). |
| `user` | Matched a user's personal firewall rule. |
| `app` | Matched a per-app policy (`Rule ID` is `app:<package>`). |
| `lockdown` | Blocked because **Lockdown** is enabled and the app has no tenant app policy. |
| `ztna` | Allowed by an entitled private app (`Rule ID` is `ztna:<app-id>`). |
| `cloud` | Rule or default returned `ask` and the Control Plane cloud decision lists resolved it. |
| `default` | No rule matched; fell back to **Default action**. |

## Check that it works

1. Verify **Snapshot version** matches the device's latest compiled snapshot.
2. Run both an allowed flow and a blocked flow and confirm **Action** and **Layer** match your expectations.

## If something goes wrong

- **"No enrolled devices found in this tenant":** Enroll at least one device before running **Policy test**.
- **Rule with app or network does not match:** Check that **Evaluate as the Edge** is turned off.
- **Policy test does not reflect recent edits:** Return to **Policy** and click **Save** so the Control Plane recompiles the device snapshot.
- **User- or group-scoped rule missing:** Pick a device owned by a user who matches that rule's `users` or `groups` condition.

## Related

- [How to write firewall rules](write-firewall-rules.md)
- [How to control apps per network on Android](control-apps-per-network.md)
- [Policy editor](../admin/policy.md)
- [Admin and device API reference](../reference/admin-api.md)
