# How to manage client updates

See which OpenSASE version each device runs, ask devices to update, and set a window for automatic updates.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin). The other roles can look but not change.
**Before you start:**

- Check that your Control Plane runs a release build (development builds do not advertise a default version unless you set one).
- If you host client packages on an internal mirror, ask your operator to set `-client-release-url` on `controlplane`.
- Devices must reach the release address (GitHub, or your mirror) and Sigstore. If your policy blocks or inspects `github.com`, `*.githubusercontent.com` or `*.sigstore.dev`, updates fail.
- To block outdated clients rather than only notifying users, also set **Minimum client version** under [device posture](check-device-posture.md), and add those hosts to the remediation domains.

## Ask devices to update

=== "Portal"

    1. Open **Devices**. The **Version** and **Update** columns show what each device runs and how its last update went.
    2. Select the devices. **Not up to date** shows only those that need an update.
    3. Click **Update selected**, check the version and confirm.
    4. Follow the **Update** column. To take a request back, choose **Cancel update** on the device. An installation that already started goes on.

=== "CLI"

    ```sh
    opensasectl client-updates devices -tenant <tenant>
    opensasectl client-updates request -tenant <tenant> -device <id>,<id>
    opensasectl client-updates cancel -tenant <tenant> -id <request-id>
    ```

    Add `-version` to `request` to try another version on a few devices without changing the recommendation.

A connected device receives the request within about 2 minutes, the others when they next connect. A request stays open for 30 days.

### What users see

| Platform | What happens |
|---|---|
| Windows, Linux | The app shows that you asked for an update and when it installs, with **Update now** and **Later**. After 24 hours it installs by itself, also with the app closed. The connection drops for a few seconds. |
| Android | A notification and a message in the app. The user must tap **Update now**: on Android an update never starts by itself. |

On Windows the kill switch is off for the few seconds in which the service restarts. On Linux it stays on.

On Linux this works for devices installed from a `.deb`, `.rpm`, Arch or Alpine package. Devices with loose binaries, and all clients up to 1.3.0, show **Update by hand**.

## Set the recommended version and the update window

=== "Portal"

    1. Open **Settings** and scroll to the **Client updates** card.
    2. Enter **Recommended version** without `v` (for example `1.4.0`), or leave it empty to use the Control Plane's own version.
    3. Under **Automatic updates (Windows and Linux)**, choose:
        - **Off:** users see the notice and install when they choose.
        - **Maintenance window:** enter **Start (HH:MM)** and **End (HH:MM)** in the device's local time (for example `02:00` to `04:00`; a window may pass midnight).
    4. Click **Save**.

=== "CLI"

    ```sh
    opensasectl client-updates get -tenant <tenant>
    opensasectl client-updates set -tenant <tenant> -version 1.4.0 -auto-update 02:00-04:00
    ```

    To follow the Control Plane version and turn automatic updates off:

    ```sh
    opensasectl client-updates set -tenant <tenant> -version "" -auto-update off
    ```

The window installs updates on Windows and Linux, not on Android.

## Check that it works

1. In **Devices**, the updated device shows the new version and **Up to date**.
2. With the command line, run `opensasectl client-updates devices -tenant <tenant>`.

## If something goes wrong

- **The update shows "Failed":** the text comes from the device. Usually it could not reach the release address or Sigstore, or another package operation was running. The device tries again after 6 hours, three times in all. After that, send a new request.
- **"Requested" does not change:** the device is off or not connected.
- **You cannot select devices or save settings:** only the tenant `admin` role and the super-admin can.
- **"Devices are not currently told to update (development build)":** enter a **Recommended version**, or upgrade the Control Plane to a release build.
- **Nothing installs:** devices refuse older versions, the version they already run, and releases up to `1.0.3`. Development builds never update.

Every download is checked against the signature of the OpenSASE release process before it is installed.

## Related

- [How to check device posture](check-device-posture.md)
- Client guides: [Windows](../user/windows.md#automatic-updates), [Linux](../user/linux.md#updates), [Android](../user/android.md#updates)
- [ADR-0065: Client updates from the console and from the app](../adr/0065-client-updates-from-the-console.md)
