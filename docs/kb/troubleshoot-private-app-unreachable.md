# A private app does not open

Find out why a ZTNA private application is unreachable by checking its synthetic DNS address, the flow rule ID, user entitlement, allowed ports, and Connector health.

**Who:** Tenant admin (or End user checking DNS)
**Before you start:**

- Confirm the client tunnel is **Connected** ([The client does not connect](troubleshoot-cannot-connect.md)).
- Make sure you are opening the private app by its **domain name** (for example `intranet.corp.internal`), not by an IP address.

## Steps

1. **Check that the domain resolves to a synthetic IP address:**
   Query the Edge DNS resolver (`100.64.0.1`) from the connected device:

    ```sh
    dig @100.64.0.1 <app-domain>
    ```

    - An entitled private app resolves to an IPv4 address in `100.96.0.0/12` (or IPv6 in `fd7a:5a5e:5::/96`).
    - If it returns `NXDOMAIN` or a public IP, the domain is not in the device's policy snapshot: check that the user is listed in the app's **Users** field (empty means everyone) and that the device is compliant if the app requires a compliant posture.

2. **Find the blocked flow and its ZTNA rule ID:**

=== "Portal"

    1. Open **Activity**.
    2. Filter by **Verdict: Blocked** (or search for `<app-domain>`).
    3. Look at the **Layer** (`ztna`) and **Rule** column.

=== "CLI"

    ```sh
    opensasectl flows -tenant <tenant> -limit 50
    ```

3. **Fix the cause based on the rule ID:**

    | Rule ID | Cause | Fix |
    |---|---|---|
    | `ztna:not-entitled` | The user is not entitled to the app, or the device snapshot is out of date. | Open **Private apps**, edit the app, and add the user ID or email to **Users** (or leave empty for everyone). |
    | `ztna:<app>:port` | The client connected to a TCP or UDP port not listed in the app definition. | Open **Private apps**, edit `<app>`, and add the port to **TCP ports** or **UDP ports**. |
    | `ztna:<app>:no-connector` | No online Connector is connected for the app's **Connector group**. | Open **Connectors** and verify at least one Connector in that group is **Online**. Check the Connector's outbound connection to Edge port `8444/tcp`. |
    | `ztna:<app>:connector-403` | The Connector refused the target because the app or port is not in its synced config yet. | Wait a few seconds for the Connector to sync `GET /v1/connector/config`, or check the app's **Connector group** matches the Connector. |
    | `ztna:<app>:connector-502` or `ztna:<app>:connector-error` | The Connector could not dial the internal server. | From the Connector host, verify internal DNS resolves `<app-domain>` and the target port is reachable. Connectors reject loopback and link-local addresses by default. |
    | `ztna:unknown-address` | The synthetic address did not map to a private app of this tenant. | Flush local DNS cache and resolve `<app-domain>` again through `100.64.0.1`. |
    | `stepup:<rule>` | The rule requires a recent identity provider sign-in. | Complete step-up sign-in in the app ([What to do when the app asks you to sign in again](sign-in-again-to-open-an-app.md)). |

4. **Check tenant and user firewall rules:**
   Tenant and user firewall rules still apply to private apps. If the blocked flow shows layer `tenant` or `user`, test the flow in **Policy test** to see which rule blocked it.

## Check that it works

1. Re-run `dig @100.64.0.1 <app-domain>` and confirm it returns an IP in `100.96.0.0/12`.
2. Open the private app from the device.
3. In **Activity**, confirm a new flow for `<app-domain>` shows **Allowed** with layer `ztna` and rule `ztna:<app>`.

## If something goes wrong

- **Connector stays offline in the portal:** Check the Connector's logs for certificate expiry (24h, renewed at 12h) or blocked outbound TCP `8444` / `9443`.
- **UDP app drops traffic with `ztna:udp-limit`:** Each device is limited to 256 concurrent UDP ZTNA flows, and datagrams over 8192 bytes are dropped.

## Related

- [The client does not connect](troubleshoot-cannot-connect.md)
- [What to do when the app asks you to sign in again](sign-in-again-to-open-an-app.md)
- [Private apps and Connectors guide](../admin/private-apps.md)
