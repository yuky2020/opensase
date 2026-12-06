import 'dart:io' show Platform;

/// Override for testing desktop behavior on non-desktop platforms or vice-versa.
bool? isDesktopOverride;

/// Whether the current platform is desktop (Linux or Windows).
bool get isDesktop => isDesktopOverride ?? (Platform.isLinux || Platform.isWindows);

/// Default device name for enrolment: the host name on desktop, "Android" on a phone.
String get defaultDeviceName {
  if (!isDesktop) return 'Android';
  try {
    final h = Platform.localHostname.trim();
    return h.isEmpty ? 'Desktop' : h;
  } catch (_) {
    return 'Desktop';
  }
}
