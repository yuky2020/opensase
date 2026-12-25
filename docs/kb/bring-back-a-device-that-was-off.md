# How to bring back a device that was off for a long time

Bring back a device, Connector or isolation node whose 24-hour certificate expired while it was off, keeping its ID, address, routes and history.

**Who:** Tenant admin (role: `admin`) for devices and Connectors, or Operator (super-admin) for isolation nodes too.

## What happens by itself

Device, Connector and isolation node certificates last 24 hours. If a machine is off for longer, it asks the Control Plane for a new certificate when it starts again. Within the tenant's return window (30 days by default), it returns by itself with the same identity and a new key.

## What the user sees

After the return window, a user's device cannot return by itself. If the organization uses an identity provider, the app shows a card with **Sign in** on the home screen. The user signs in at the identity provider and the device receives a new certificate for the same identity.

## Readmit a device, Connector or isolation node

Machines without a user who can sign in, or devices after the window, can be readmitted by an administrator. Readmission works once and lasts 24 hours.

=== "Portal"

    1. Open **Devices**, **Connectors** or **Isolation nodes**.
    2. Find the row marked **Off for too long**.
    3. Click **Readmit** and confirm. The status changes to **Readmitted** until the machine connects.

=== "CLI"

    ```sh
    opensasectl readmit -tenant <tenant> -device <id>
    opensasectl readmit -tenant <tenant> -connector <id>
    opensasectl readmit -isolation-node <id>
    ```

## Change the return window

The return window can be 0 to 90 days. With 0, every expired return needs a sign-in or a readmission.

=== "Portal"

    1. Open **Settings** and scroll to **Devices that were off for a long time**.
    2. Enter **Days after the certificate expired** (0 to 90) and click **Save**.

=== "CLI"

    ```sh
    opensasectl device-return get -tenant <tenant>
    opensasectl device-return set -tenant <tenant> -days 30
    ```

## If something goes wrong

- **"certificate expired, re-enrollment required":** The identity was revoked, its certificate was replaced by a newer one that was already used, or the Control Plane is older than the client.
- **Audit entry `return.superseded`:** The machine was restored from an old backup, or its key was copied. If you cannot explain it, revoke the device.
- **Isolation nodes do not follow the tenant setting:** Isolation nodes belong to no tenant and have a fixed return time of 30 days.

## Related

- [How to revoke a lost or stolen device](revoke-a-device.md)
- [How to renew and rotate certificates](renew-certificates.md)
- [ADR-0074: Return of a device that was off for a long time](../adr/0074-return-with-an-expired-certificate.md)
