# Client updates, part 5: Android — implementation plan

**Goal:** the user updates the Android app from the app itself, and sees an administrator's request.
An installation never starts by itself on Android.

**Architecture:** the Go core downloads the APK and checks it exactly as on the other platforms.
Kotlin gives the checked file to `PackageInstaller`, shows the notification and reports the state.

**Spec:** [design](../specs/2026-12-24-client-updates-from-console-design.md)

**How it is carried out:** Antigravity writes the code, Claude reviews every file and runs the tests.

## Global constraints

- The core verifies the Sigstore signature, the exact tag and the SHA-256 before Kotlin sees a path.
  Android then checks the signing key and refuses older versions.
- Nothing installs without the user tapping **Update now**.
- The app explains why it needs "Install unknown apps" before it opens the system screen. Refusing
  keeps the download link.
- No contract file is edited: `mobile/api.go` gets a prepared patch for the lead.

## Task 1: Go core (`mobile/`)

- `func (e *Engine) DownloadUpdate(destDir string) (string, error)` in `mobile/update.go`: takes the
  offered update from the current identity, runs `selfupdate.Updater` with
  `Asset = "opensase-<version>-android.apk"`, a 20 minute HTTP timeout and an `Install` hook that only
  records the path. It returns the path of the verified APK. No offered update, a development build
  or a second call at the same time is an error. It never takes a URL or a version from the caller.

## Task 2: Kotlin

- `CoreEngine`: `reportUpdate(statusJson)`, `downloadUpdate(destDir): String`.
- `update/UpdateController.kt` (one per process, in `NativeGraph`):
  - `state(): String`: JSON `{"state":{"phase","version","error"}}` as the desktop daemon answers;
  - `install()`: permission check, download, install; a second call while busy does nothing;
  - `onStatus(json)`: called from the service's status loop. When the offered request changes it
    reports `waiting` (no request: `idle`) with `canInstall: true` and shows one notification per
    request ID.
- `PackageInstaller` session: `MODE_FULL_INSTALL`, `setAppPackageName(own package)`, on API 31+
  `USER_ACTION_NOT_REQUIRED`. The result arrives at a non-exported receiver. `STATUS_PENDING_USER_ACTION`
  always works: activity when the app is visible, otherwise a notification.
- Permissions: `REQUEST_INSTALL_PACKAGES`, `UPDATE_PACKAGES_WITHOUT_USER_ACTION`.
- Before the commit, the request ID and target version are saved in `NativePrefs`. After
  `MY_PACKAGE_REPLACED` or at the next start: running version equal or newer reports `done`, else
  `failed`.
- `BootReceiver`: after `MY_PACKAGE_REPLACED` reconnect if the VPN was on, also with "connect at boot"
  off. After a boot the setting still decides.
- Channel methods `installUpdate`, `updateState`, `openInstallPermission`. A missing permission is the
  error code `install_permission`.

## Task 3: Flutter

- `MethodChannelEngine` implements `installUpdate` and `updateState`; `install_permission` becomes
  `InstallPermissionException`.
- The update card offers **Update now** on Android too. On `InstallPermissionException` a dialog
  explains the permission, with **Open settings** and **Download instead**.

## Review focus

- The user cancels the system dialog, or the app is closed during the download: back to a clean state.
- The permission is refused, or taken away later.
- Two taps on **Update now**.
- No network, no space, wrong signature: a clear message and no leftover APK.
- The update replaces the app while the VPN is on: it reconnects.
