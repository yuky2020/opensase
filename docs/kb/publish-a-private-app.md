# How to publish a private app through a Connector

Give entitled users zero-trust access to an internal TCP application without opening inbound firewall ports or exposing the whole subnet. Access is by domain name and port only, brokered through an outbound-only Connector.

**Who:** Tenant admin (role: `admin` to create Connectors; `admin` or `policy-editor` to define private apps)
**Before you start:**

- Prepare a Linux host or container inside the private network that can reach the internal application and make outbound TLS connections to the Control Plane and Edge broker port (`8444`).
- Obtain your Control Plane URL with its `#sha256=<root-ca-sha256>` pin (run `opensasectl info` or check **Settings**).

## Steps

### 1. Create a Connector

=== "Portal"

    1. Open **Connectors** in the navigation menu.
    2. Click **New Connector**.
    3. Enter a **Name** (for example `dc-connector-1`) and a **Group** (default `default`).
    4. Click **Create**.
    5. Copy the one-time provisioning key (valid for 24 hours, shown only once) and save it to `/run/secrets/connector.key` with mode `0600` on the Connector host.

=== "CLI"

    ```sh
    opensasectl connector add -tenant <tenant> -name dc-connector-1 -group default -key-out /run/secrets/connector.key
    ```

### 2. Deploy the Connector

On the Connector host, start the `connector` binary:

```sh
connector \
  -control "https://cp.example.com:9443#sha256=<root-ca-sha256>" \
  -key-file /run/secrets/connector.key \
  -state /var/lib/opensase-connector
```

You can also pass the provisioning key via `OPENSASE_CONNECTOR_KEY` instead of `-key-file`. After enrollment, the Connector receives a 24-hour certificate and renews it automatically.

### 3. Define the private app and entitle users

=== "Portal"

    1. Open **Private apps** in the navigation menu.
    2. Click **New private app**.
    3. Fill in **ID** (for example `app-intranet`), **Name**, **Domains** (for example `intranet.corp.internal`), **TCP ports** (for example `443` or `8000-8080`), **Connector group** (`default`), and **Users (IDs or emails; empty = every user)**.
    4. Click **Save** in the dialog, then click **Save** in the top action bar.

=== "CLI"

    1. Create `apps.json`:

        ```json
        [
          {
            "id": "app-intranet",
            "name": "Corporate Intranet",
            "domains": ["intranet.corp.internal"],
            "ports": [{"from": 443, "to": 443}],
            "connectorGroup": "default",
            "users": ["alice@example.com"]
          }
        ]
        ```

    2. Apply the list:

        ```sh
        opensasectl app set -tenant <tenant> -file apps.json
        ```

## Check that it works

1. Open **Connectors** in the portal (or run `opensasectl connector list -tenant <tenant>`) and confirm the Connector is **Online**.
2. On a connected device belonging to an entitled user, resolve `intranet.corp.internal`. Expect a synthetic IPv4 address from `100.96.0.0/12`.
3. Open `https://intranet.corp.internal`. Expect the application to load and a flow in **Activity** with layer `ztna`.

## If something goes wrong

- **Users cannot resolve the app domain:** Check that the user is listed in **Users** (or that **Users** is empty for everyone) and that the device snapshot updated.
- **Connection fails after DNS resolves:** Verify that at least one Connector in the app's **Connector group** is online and can reach the target host and port. Connectors refuse loopback and link-local destinations unless started with `-allow-loopback` (testing only).
- **Provisioning key rejected:** Connector keys are single-use and expire after 24 hours. Create a new Connector if the key expired.
- **Revoking a compromised Connector:** Click **Revoke** on **Connectors** or run `opensasectl connector revoke -tenant <tenant> -id <connector-id>`. Edges drop it within about 10 seconds.

## Related

- [How to publish a UDP app](publish-a-udp-app.md)
- [Private apps and Connectors (ZTNA)](../admin/private-apps.md)
- [ADR-0013: ZTNA Connector](../adr/0013-ztna-connector.md)
