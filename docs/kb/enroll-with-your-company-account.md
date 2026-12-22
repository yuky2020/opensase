# How to enroll with your company account

Enroll your Android, Windows, or Linux device using your organization's single sign-on (OIDC or SAML) instead of typing a provisioning key.

If your administrator gave you a local account (password and authenticator code) instead of a company identity provider account, follow [How to sign in with a local account](sign-in-with-a-local-account.md); the app uses the same **Sign in with your organization** button.

**Who:** End user
**Before you start:**

- Install OpenSASE on your device ([Android](install-the-android-app.md), [Windows](install-the-windows-client.md), or [Linux](install-the-linux-client.md)).
- Ask your administrator for:
  - The **Control Plane URL** with its certificate pin (`https://<control-host>:9443#sha256=<root-pin>`).
  - Your **Organization ID** (tenant ID, lowercase letters, digits, and hyphens, for example `acme-corp`).

## Steps

### In the OpenSASE app (Android, Windows, Linux)

1. Open the **OpenSASE** app. On the **Enroll this device** screen, expand **Sign in with your organization**.
2. Enter the **Control Plane URL** (including `#sha256=...`). The helper text shows **Server certificate pinned (sha256)** when valid.
3. Enter your **Organization ID**.
4. Tap or click **Sign in**.
5. Your browser opens to your company identity provider. Sign in with your company account.
   - **On desktop (Windows / Linux):** The app waits (`Finish signing in in your browser…`), receives a single-use key (valid 5 minutes) via a local loopback callback (`http://127.0.0.1:<port>/callback`), and enrolls automatically.
   - **On Android:** The browser redirects back to OpenSASE via `opensase://enroll` and completes enrollment automatically.

### With the desktop CLI (Windows / Linux)

1. Run `enroll` with `-sso` from an elevated prompt (`sudo` on Linux, Administrator PowerShell on Windows):

    ```sh
    sudo opensase enroll -control "https://<control-host>:9443#sha256=<root-pin>" -sso <tenant-id>
    ```

2. Open the printed URL in a browser on the same computer and sign in.
3. Wait for the CLI to print `Device enrolled successfully.` (you have 5 minutes to complete sign-in).

## Check that it works

- **App:** The app switches from **Enroll this device** to the **Home** screen. Tap or click the power button to connect and confirm **Connected**.
- **CLI:** Run `opensase status` and confirm `Enrolled: yes`.

## If something goes wrong

- **`Single sign-on failed: session expired or invalid state`:** The sign-in took longer than 5 minutes or the browser returned an old callback. Start again from **Sign in with your organization**.
- **Browser shows an "Access Denied" page saying your account is deactivated:** Your user account is deactivated in OpenSASE or your identity provider. Contact your administrator.
- **`HTTP 403` during enrollment after sign-in:** Your device OS or OpenSASE client version may be below your organization's minimum required version (`minOsVersion` or `minClientVersion`). Update the OS or app and try again.
- **`Only lowercase letters, numbers, and hyphens are allowed`:** Check the **Organization ID** with your administrator.

## Related

- [How to sign in with a local account](sign-in-with-a-local-account.md)
- [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md)
- [What to do when the app asks you to sign in again](sign-in-again-to-open-an-app.md)
- [Users, sign-in and provisioning](../operations/identity.md)
