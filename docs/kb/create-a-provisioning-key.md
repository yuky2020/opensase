# How to create a provisioning key

Create a provisioning key so a user can enroll a device without single sign-on, or for servers, Workload Gateways, and kiosks.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- [Add the user](add-users-and-groups.md) to the tenant.
- In **Settings**, check that **Control URL for enrollment** includes the `#sha256=<root CA SHA-256>` pin so the portal can generate an enrollment QR code and `opensase://enroll` link. Run `opensasectl info` to print the pinned URL.

## Steps

=== "Portal"

    1. Open **Users** in the navigation menu.
    2. In the user's row, click **Provisioning key**.
    3. Set **Max uses** (default `1` for a single device; increase for multi-device or kiosk rollouts).
    4. Set **Valid for (hours)** (default `24`).
    5. Click **Generate**.
    6. Copy the key (`osk_...`), copy the **Enrollment link** (`opensase://enroll?...`), or let the user scan the QR code now. The key is shown only once.
    7. Click **Close**.

=== "CLI"

    For initial setup, `opensasectl bootstrap` creates a user and a provisioning key and prints `CONTROL_URL`, `PROVISIONING_KEY`, and `ENROLL_URI`:

    ```sh
    opensasectl bootstrap -tenant <tenant> -user-id <user-id> \
      -email <email> -max-uses 1 -valid-for 24h
    ```

    To issue a key for an existing user through the Admin API:

    ```sh
    curl --cacert <root.crt> -X POST \
      -H "Authorization: Bearer $OPENSASE_ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      -d '{"userId":"<user-id>","maxUses":1,"validForSeconds":86400}' \
      https://<controlplane>:9443/v1/admin/tenants/<tenant>/provisioning-keys
    ```

### Hand the key to a user safely

- Prefer **Max uses** `1` and a short validity window (for example 1 to 24 hours).
- Send the key or `opensase://enroll` link over a private channel (in person via QR code, encrypted chat, or a password manager), not in group email or chat channels.
- Do not put the raw key on a shared command line; on Linux and Windows, pass it in a `0600` file with `opensase enroll -key-file <file>`.

!!! note
    Devices enrolled with a static provisioning key have no recorded identity provider sign-in time. They cannot pass firewall rules that require a recent sign-in (`authMaxAge`) until the user signs in with SSO.

## Check that it works

1. Have the user enroll their device by scanning the QR code, opening the `opensase://enroll` link, or running `opensase enroll`.
2. Open **Devices** in the portal and confirm the new device appears under that user with status **Active**.

## If something goes wrong

- **No QR code appears in the dialog:** Open **Settings**, set **Control URL for enrollment** to `https://<host>:9443#sha256=<root-sha256>` (from `opensasectl info`), and click **Save**.
- **Enrollment fails with HTTP 403 (`posture: ...`):** The device OS or client version is below the tenant's posture minimum. The provisioning key is not consumed; upgrade the device and retry.
- **Key rejected at enrollment:** The key expired or reached its **Max uses** limit. Generate a new key.
- **HTTP 403 when creating the key:** Creating provisioning keys requires the tenant `admin` role or super-admin.

## Related

- [How to add users and groups](add-users-and-groups.md)
- [How to let users enroll devices with SSO](enroll-devices-with-sso.md)
- [How to revoke a lost or stolen device](revoke-a-device.md)
- [Users, sign-in and admin tokens](../admin/identity.md)
