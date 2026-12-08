# How to enroll with a QR code or a provisioning key

Enroll your Android, Windows, or Linux device using an enrollment QR code, an `opensase://enroll` link, or a provisioning key from your administrator.

**Who:** End user
**Before you start:**

- Install OpenSASE on your device ([Android](install-the-android-app.md), [Windows](install-the-windows-client.md), or [Linux](install-the-linux-client.md)).
- Obtain an enrollment QR code, an `opensase://enroll?...` link, or a **Control Plane URL** (with `#sha256=...`) and **Provisioning key** from your administrator.

## Steps

### Option 1: Use an enrollment QR code or link (Android)

1. Scan the QR code with your Android camera app (or tap the `opensase://enroll?...` link sent by your administrator).
2. Android opens the **OpenSASE** app and fills in the **Control Plane URL** and **Provisioning key** automatically.
3. Check the **Device name** and tap **Enroll**.

!!! note "In-app QR button"
    If you already copied an `opensase://enroll?...` code to your clipboard, paste it directly into the **Enrollment code** field on the **Enroll this device** screen. The app shows **Code applied: check the details below and tap Enroll**.

### Option 2: Enter the details in the app (Android, Windows, Linux)

1. Open the **OpenSASE** app. On the **Enroll this device** screen, scroll to **or enter a provisioning key**.
2. Enter the **Control Plane URL** including the `#sha256=...` certificate pin. Confirm the helper text shows **Server certificate pinned (sha256)**.
3. Enter the **Provisioning key**.
4. Confirm or edit the **Device name**.
5. Tap or click **Enroll**.

### Option 3: Enroll from the desktop CLI (Windows / Linux)

Run `enroll` from an elevated prompt (`sudo` on Linux, Administrator PowerShell on Windows):

```sh
# Read the key from a mode-0600 file
sudo opensase enroll \
  -control "https://<control-host>:9443#sha256=<root-pin>" \
  -key-file /path/to/provisioning.key

# Or omit -key-file to enter the key interactively
sudo opensase enroll -control "https://<control-host>:9443#sha256=<root-pin>"
```

## Check that it works

- **App:** The app opens the **Home** tab. Tap or click the power button to connect and confirm **Connected**.
- **CLI:** Run `opensase status` and confirm `Enrolled: yes`.

## If something goes wrong

- **`HTTP 403: provisioning key invalid, expired or used up`:** Provisioning keys expire (default 24 hours) and have a maximum use count. Ask your administrator for a new key.
- **`HTTP 429: too many failed enrollment attempts; retry later`:** You hit the rate limit (30 attempts per minute per IP). Wait a minute and check your key carefully before trying again.
- **`Not a valid enrollment code`:** Make sure you copied the full `opensase://enroll?...` URI without extra spaces or line breaks.
- **Enrollment fails with a certificate pin mismatch:** Confirm the `#sha256=<fingerprint>` fragment matches your Control Plane's root CA (your admin can check with `opensasectl info`).

## Related

- [How to enroll with your company account](enroll-with-your-company-account.md)
- [Android client guide](../user/android.md)
- [Windows client guide](../user/windows.md)
- [Linux client guide](../user/linux.md)
