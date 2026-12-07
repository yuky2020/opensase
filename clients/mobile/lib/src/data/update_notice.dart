import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../app.dart';
import '../engine/engine.dart';

/// SharedPreferences key storing the last update version dismissed by the user.
const dismissedUpdateVersionKey = 'dismissedUpdateVersion';

/// Prefix of official GitHub release asset download URLs.
const githubReleaseDownloadPrefix = 'https://github.com/yuky2020/opensase/releases/download/';

final _semVerRe = RegExp(
  r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'
  r'(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?'
  r'(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$',
);

final _digitsOnlyRe = RegExp(r'^\d+$');

class _SemVer implements Comparable<_SemVer> {
  const _SemVer(this.major, this.minor, this.patch, this.prerelease);

  final int major;
  final int minor;
  final int patch;
  final List<String> prerelease;

  static _SemVer? parse(String raw) {
    final s = raw.startsWith('v') ? raw.substring(1) : raw;
    final m = _semVerRe.firstMatch(s);
    if (m == null) return null;
    final major = int.tryParse(m.group(1)!);
    final minor = int.tryParse(m.group(2)!);
    final patch = int.tryParse(m.group(3)!);
    if (major == null || minor == null || patch == null) return null;
    final pre = m.group(4);
    return _SemVer(major, minor, patch, pre == null ? const [] : pre.split('.'));
  }

  @override
  int compareTo(_SemVer other) {
    if (major != other.major) return major.compareTo(other.major);
    if (minor != other.minor) return minor.compareTo(other.minor);
    if (patch != other.patch) return patch.compareTo(other.patch);
    if (prerelease.isEmpty && other.prerelease.isEmpty) return 0;
    if (prerelease.isEmpty) return 1;
    if (other.prerelease.isEmpty) return -1;
    final len = prerelease.length < other.prerelease.length ? prerelease.length : other.prerelease.length;
    for (var i = 0; i < len; i++) {
      final cmp = _compareIdentifier(prerelease[i], other.prerelease[i]);
      if (cmp != 0) return cmp;
    }
    return prerelease.length.compareTo(other.prerelease.length);
  }

  static int _compareIdentifier(String a, String b) {
    final aNum = _digitsOnlyRe.hasMatch(a);
    final bNum = _digitsOnlyRe.hasMatch(b);
    if (aNum && bNum) return BigInt.parse(a).compareTo(BigInt.parse(b));
    if (aNum) return -1;
    if (bNum) return 1;
    return a.compareTo(b);
  }
}

/// Returns whether [recommended] is a newer semantic version than [current].
///
/// Ignores a leading `"v"`. Returns `false` when [current] is `"dev"`, when either input is not
/// valid SemVer, or when [recommended] is equal to or older than [current]. Pre-release versions
/// have lower precedence than the matching release version.
bool updateAvailable(String current, String recommended) {
  if (current == 'dev') return false;
  final cur = _SemVer.parse(current);
  final rec = _SemVer.parse(recommended);
  if (cur == null || rec == null) return false;
  return rec.compareTo(cur) > 0;
}

/// Returns the browser URL to open when the user taps Download on an update notice.
///
/// Official GitHub download base URLs map to the release tag page; operator mirrors are opened
/// directly.
String updateDownloadUrl(ClientUpdate update) {
  if (update.releaseUrl.startsWith(githubReleaseDownloadPrefix)) {
    final v = update.version.startsWith('v') ? update.version.substring(1) : update.version;
    return 'https://github.com/yuky2020/opensase/releases/tag/v$v';
  }
  return update.releaseUrl;
}

/// Current app version, defaulting to the build-time [appVersion] constant (overridable in tests).
final appVersionProvider = Provider<String>((ref) => appVersion);

/// Remembers the last dismissed update version in `shared_preferences`.
class DismissedUpdateVersionNotifier extends AsyncNotifier<String?> {
  @override
  Future<String?> build() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      return prefs.getString(dismissedUpdateVersionKey);
    } catch (_) {
      return null;
    }
  }

  /// Records [version] as dismissed and persists it to `shared_preferences`.
  Future<void> dismiss(String version) async {
    state = AsyncData(version);
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(dismissedUpdateVersionKey, version);
    } catch (_) {
      // Keep the in-memory dismissal even if preferences are unavailable.
    }
  }
}

/// Provider for the last dismissed client update version.
final dismissedUpdateVersionProvider = AsyncNotifierProvider<DismissedUpdateVersionNotifier, String?>(
  DismissedUpdateVersionNotifier.new,
);
