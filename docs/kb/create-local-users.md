# How to create and manage local users

Create tenant accounts that sign in with a password and an authenticator code (TOTP), without an external identity provider. You can limit portal access by source network or country, and optionally allow device enrolment.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin). Listing and managing local users requires the `admin` role (`viewer` and `policy-editor` cannot list them). The super-admin token is not affected and stays the break-glass credential.
**Before you start:**

- Choose a portal role for the user: `none` (no portal access), `viewer`, `policy-editor`, or `admin`.
- Decide whether to turn on **Can enrol devices** (off by default).
- If you plan to limit portal access by country, make sure geolocation data is loaded on the Control Plane ([How to load country and ASN data for geo rules](load-country-and-asn-data.md)). Without geolocation data, country limits refuse everyone.

## Steps

### Create a local user and send the setup link

=== "Portal"

    1. Open **Users** in the navigation menu and select **Local accounts**.
    2. Click **Add**.
    3. Enter the user's **Email** and optional **Name**. If a directory user with that email already exists in the tenant, it is reused.
    4. Choose a **Portal role** (`none`, `viewer`, `policy-editor`, or `admin`).
    5. Turn on **Can enrol devices** only if this user should enrol devices with this account.
    6. Optionally enter allowed **Networks** (CIDRs, for example `203.0.113.0/24`) and **Countries** (ISO 3166-1 alpha-2 codes, for example `IT, DE`). Leave them empty to allow any source. These limits apply to the portal only, not to devices.
    7. Click **Save**.
    8. Copy the one-time setup link immediately and send it to the user through a private channel. The link works once, expires after 72 hours, and is shown only once.

=== "CLI"

    Create a local user with `opensasectl local-user add`:

    ```sh
    opensasectl local-user add -tenant <tenant> \
      -email alice@example.com \
      -name "Alice" \
      -role admin \
      -cidrs 203.0.113.0/24 \
      -countries IT,DE
    ```

    Add `-devices` to allow device enrolment (off by default).

    The command prints the user ID, the one-time setup link (`/admin/#/local-setup?token=...`), and its expiry (72 hours). Send the link to the user; the token is kept only in the URL fragment.

### Change role, devices, networks, countries, or disable an account

Changes to portal role, allowed networks, allowed countries, disabling, and resetting apply to open portal sessions on the next request.

=== "Portal"

    1. Open **Users > Local accounts** and select the user.
    2. Update **Portal role**, **Can enrol devices**, **Networks**, **Countries**, or turn **Disabled** on or off.
    3. Click **Save**.

=== "CLI"

    Update only the settings you want to change with `opensasectl local-user set`:

    ```sh
    opensasectl local-user set -tenant <tenant> -id <user-id> -role policy-editor
    opensasectl local-user set -tenant <tenant> -id <user-id> -devices=false
    opensasectl local-user set -tenant <tenant> -id <user-id> -cidrs "" -countries ""
    opensasectl local-user set -tenant <tenant> -id <user-id> -disabled
    ```

    Use `-role none` to remove portal access, `-disabled=false` to re-enable the account, and empty `-cidrs ""` or `-countries ""` to clear source limits.

!!! note "Disabling a user does not revoke their devices"
    Disabling a local user signs out their portal sessions and blocks new sign-ins, including new device enrolments. Already enrolled devices keep working until you revoke them on the **Devices** page ([How to revoke a lost or stolen device](revoke-a-device.md)).

### Sign a user out everywhere

In **Users > Local accounts**, click **Sign out everywhere** next to the user and confirm. All their portal sessions end at once. The password, the authenticator and the enrolled devices stay. To cut off a device, revoke it in **Devices**.

### Reset a lost authenticator or forgotten password

Resetting clears the user's password and TOTP seed, signs out all of their open portal sessions, and creates a new 72-hour one-time setup link. The super-admin can reset a local user in any tenant.

=== "Portal"

    1. Open **Users > Local accounts**.
    2. Click **Reset** on the user's row and confirm.
    3. Copy the new setup link and send it to the user.

=== "CLI"

    ```sh
    opensasectl local-user reset -tenant <tenant> -id <user-id>
    ```

### Delete a local account

Deleting removes the local account and signs out its portal sessions. The user's directory entry (and any enrolled devices) stays.

=== "Portal"

    1. Open **Users > Local accounts**.
    2. Click **Delete** on the user's row and confirm.

=== "CLI"

    ```sh
    opensasectl local-user rm -tenant <tenant> -id <user-id>
    ```

## Check that it works

1. List local users in **Users > Local accounts** or run:

    ```sh
    opensasectl local-user list -tenant <tenant>
    ```

2. Confirm the user starts in state `setup-pending` and changes to `active` once they finish the setup link.
3. Open **Audit** (or run `opensasectl audit -tenant <tenant>`) to confirm `local.setup` and `local.login` entries are recorded.

## If something goes wrong

- **Account locked for 15 minutes:** Five wrong passwords or authenticator codes in a row lock the account for 15 minutes (state `locked`). Wait 15 minutes or reset the account. Refusals for source network or country do not count towards the lockout.
- **Authenticator code rejected:** TOTP uses 6-digit codes every 30 seconds (RFC 6238, SHA-1) and accepts one 30-second step of clock skew either way. Each code works only once. Ask the user to enable automatic date and time on their phone and try the next code.
- **Sign-in refused with country limits set:** Country limits fail closed. If geolocation data is not loaded on the Control Plane, or the client address is not in the database, every sign-in for that user is refused. Load geolocation data ([How to load country and ASN data for geo rules](load-country-and-asn-data.md)) or clear **Countries**.
- **User sees `sign-in failed` with no detail:** Sign-in errors always say `sign-in failed` so attackers cannot learn whether an email exists or which factor failed. Check the **Audit** page (`local.login.denied`, `local.enroll.denied`, or `local.reauth.denied`) for the real reason: `unknown`, `password`, `code`, `network`, `country`, `locked`, `disabled`, `setup`, or `role`.
- **Too many requests (`HTTP 429`):** Failed local sign-in and setup attempts count towards the per-address enrolment rate limit (30 per minute by default).
- **Setup link no longer works:** Setup links work once and expire after 72 hours. Reset the user to issue a new link.

## Related

- [How to sign in with a local account](sign-in-with-a-local-account.md)
- [How to give someone admin access](give-admin-access.md)
- [How to load country and ASN data for geo rules](load-country-and-asn-data.md)
- [How to revoke a lost or stolen device](revoke-a-device.md)
- [ADR-0061: Local users](../adr/0061-local-users.md)
