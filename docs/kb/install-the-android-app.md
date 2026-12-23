# How to install and set up the Android app

Install the OpenSASE Android app, enroll your phone, connect the tunnel, and enable Android Always-on VPN.

**Who:** End user
**Before you start:**

- Use a device running Android 10 or later (API level 29+).
- Download `opensase-<version>-android.apk` from your organization or the OpenSASE release page (see [How to verify a release download](verify-a-download.md)).
- Have either your organization's SSO details (Control Plane URL and Organization ID) or an enrollment link / provisioning key from your administrator.

## Steps

1. Install the APK on your Android device (tap the downloaded APK and allow installation from your browser or file manager, or install via USB with `adb install opensase-<version>-android.apk`).
2. Open **OpenSASE** from your app drawer. The **Enroll this device** screen opens.
3. Enroll your device using one of these methods:
   - [How to enroll with your company account](enroll-with-your-company-account.md) (SSO).
   - [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md).
4. On the **Home** tab, tap the large power button to connect.
5. When Android asks for VPN permission (*"OpenSASE wants to set up a VPN connection"*), tap **OK**.
6. Optional (recommended): turn on Android Always-on VPN so traffic cannot bypass OpenSASE:
   1. Open the **Settings** tab in OpenSASE.
   2. Tap **Open VPN settings**.
   3. Tap the gear icon next to **OpenSASE** and enable **Always-on VPN** and **Block connections without VPN**.

## Check that it works

On the **Home** tab, verify that:

- The status shows **Connected** and **Your traffic is protected**.
- The status card shows **Quantum-safe: X25519MLKEM768**, an **Edge** name, and a **Policy version**.
- The Android status bar displays the VPN key icon.

## If something goes wrong

- **Cannot install a release APK over an older debug build:** Android blocks replacing a debug-signed APK with a release-signed APK. Uninstall the old app first, install the new APK, and enroll again.
- **`VPN permission was denied`:** Tap the power button again and select **OK** in the Android VPN dialog.
- **Connected, but websites do not open:** Android **Private DNS** is probably set to a server name, which OpenSASE blocks. Set **Settings → Network & internet → Private DNS** to **Automatic** (the names vary by phone). Your DNS requests stay protected by the tunnel.
- **`Device needs attention` card appears on Home:** Your device does not meet your organization's security checks (for example screen lock, device encryption, or OS version). Follow the hints on the card to fix each item.

## Related

- [How to enroll with your company account](enroll-with-your-company-account.md)
- [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md)
- [How to add your own rules and app settings](add-your-own-rules.md)
- [Android client guide](../user/android.md)
