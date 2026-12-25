import 'dart:typed_data';

/// The Client engine as seen from Dart.
///
/// Mirrors the gomobile `Engine` in mobile/api.go plus the VPN controls that only the
/// native side can perform. JSON payloads cross this boundary as raw strings (exactly what
/// the Go core produces) and are parsed in Dart by [EngineClient].
///
/// Implementations: [MethodChannelEngine] (native Android, MethodChannel
/// `eu.opensase/engine` + EventChannel `eu.opensase/events`) and [FakeEngine] (pure Dart).
abstract class Engine {
  /// Short name shown in Settings ("native", "fake").
  String get name;

  /// Whether this engine supports editing and saving personal rules.
  bool get supportsUserRules;

  Future<bool> isEnrolled();
  Future<void> enroll(String controlUrl, String provisioningKey, String deviceName);
  Future<void> unenroll();

  /// Asks for VPN consent if needed (VpnService.prepare). Returns true if granted.
  Future<bool> prepareVpn();
  Future<void> connect();
  Future<void> disconnect();

  /// JSON EngineStatus.
  Future<String> status();

  /// JSON Snapshot, or "" when there is none yet.
  Future<String> snapshot();

  /// JSON api.UserRules. Throws [UserRulesForbiddenException] on HTTP 403.
  Future<void> setUserRules(String json);
  Future<void> setAppPolicy(String pkg, String wifi, String cellular, String roaming);

  /// JSON list of api.FlowRecord, newest first.
  Future<String> recentFlows(int limit);

  /// JSON list of AppStat.
  Future<String> appStats();

  Future<List<InstalledApp>> installedApps();

  /// Current VPN service state (also streamed as `vpn` events).
  Future<VpnStatus> vpnStatus();

  /// Opens the system VPN settings (always-on / lockdown live there).
  Future<void> openVpnSettings();

  /// Opens the system network settings (Android Private DNS lives there).
  Future<void> openNetworkSettings();

  /// Opens [url] in the system browser.
  Future<void> openBrowser(String url);

  /// Lets the user save [content] as a file named [fileName]. Returns false if cancelled.
  Future<bool> saveFile(String fileName, String content);

  /// Scans one QR code with the camera (Android); null when the user gives up.
  Future<String?> scanQr();

  /// Takes the pending `opensase://enroll?...` deep link that opened the app, if any.
  /// Links received while running arrive as [EngineEvent.enrollLink] events.
  Future<String?> takeEnrollLink();

  /// Starts step-up re-authentication (`POST /v1/device/reauth`, ADR-0048) and returns the
  /// Control Plane URL to open in the browser. [returnTo] is `opensase://reauth` on Android
  /// or a loopback HTTP URL on desktop.
  Future<String> startReauth(String returnTo);

  /// Completes browser re-authentication by handing the one-time [code] returned by the
  /// Control Plane to the engine.
  Future<void> completeReauth(String code);

  /// Takes the pending `opensase://reauth?...` deep link that opened the app, if any.
  /// Links received while running arrive as [EngineEvent.reauthLink] events.
  Future<String?> takeReauthLink();

  /// Reconnect after boot (only used when always-on VPN is off).
  Future<bool> connectOnBoot();
  Future<void> setConnectOnBoot(bool enabled);

  /// Transport preference (ADR-0056): `auto` (UDP, TCP 443 when UDP is blocked) or `tcp`
  /// (always TCP 443). Saved by the core.
  Future<String> transportMode();
  Future<void> setTransportMode(String mode);

  /// Starts a verified self-update on platforms that support it.
  Future<void> installUpdate();

  /// Returns the current self-update phase and error.
  Future<UpdateState> updateState();

  /// Core events (kind + JSON payload) and `vpn` state changes.
  Stream<EngineEvent> get events;
}

class EngineEvent {
  const EngineEvent(this.kind, this.payload);

  final String kind;
  final String payload;

  static const state = 'state';
  static const flow = 'flow';
  static const stats = 'stats';
  static const snapshot = 'snapshot';
  static const error = 'error';
  static const log = 'log';

  /// Emitted by the Go core when a flow needs a fresh identity provider sign-in (ADR-0048):
  /// payload is `{"ruleId":"stepup:<id>","domain":..,"app":..}`.
  static const stepup = 'stepup';

  /// Emitted by the native VpnService (not by the Go core): payload is VpnStatus JSON.
  static const vpn = 'vpn';

  /// An `opensase://enroll` deep link (payload: the URI). Emitted by the native side.
  static const enrollLink = 'enrollLink';

  /// An `opensase://reauth` deep link (payload: the URI). Emitted by the native side.
  static const reauthLink = 'reauthLink';

  /// Emitted on desktop to report daemon reachability: payload is {"connected": bool}.
  static const daemon = 'daemon';

  @override
  String toString() => 'EngineEvent($kind)';
}

class EngineException implements Exception {
  const EngineException(this.message);
  final String message;
  @override
  String toString() => message;
}

/// The tenant does not allow user rules (403 from PUT /v1/self/rules).
class UserRulesForbiddenException extends EngineException {
  const UserRulesForbiddenException(super.message);
}

/// Android needs the "Install unknown apps" permission before installing an update.
class InstallPermissionException extends EngineException {
  const InstallPermissionException(super.message);
}

/// Optional capability for engines that can open the system screen to allow installing updates.
abstract interface class InstallPermissionSettings {
  Future<void> openInstallPermission();
}

enum VpnPhase { idle, connecting, running, failed }

Map<String, dynamic>? _asStringMap(Object? raw) {
  if (raw is Map<String, dynamic>) return raw;
  if (raw is Map) {
    return {
      for (final e in raw.entries)
        if (e.key is String) e.key as String: e.value,
    };
  }
  return null;
}

int _parseInt(Object? raw, {int fallback = 0}) {
  if (raw is int) return raw;
  if (raw is num && raw.isFinite) return raw.toInt();
  return fallback;
}

DateTime? _parseRfc3339(Object? raw) {
  if (raw is! String || raw.isEmpty || raw.startsWith('0001-')) return null;
  final dt = DateTime.tryParse(raw);
  if (dt == null || dt.year <= 1) return null;
  return dt;
}

/// Administrator update request attached to a [ClientUpdate] (ADR-0065).
class ClientUpdateRequest {
  const ClientUpdateRequest({required this.id, this.postponeHours = 0});

  /// Unique request identifier assigned by the Control Plane.
  final String id;

  /// Hours the user may postpone before automatic installation.
  final int postponeHours;

  /// Parses a [ClientUpdateRequest] from a JSON map. Bad or missing values never throw.
  factory ClientUpdateRequest.fromJson(Map<String, dynamic> j) => ClientUpdateRequest(
    id: j['id'] is String ? j['id'] as String : '',
    postponeHours: _parseInt(j['postponeHours']),
  );

  /// Parses [raw] when it is a JSON object with a non-empty `id`; otherwise returns null.
  static ClientUpdateRequest? tryFromJson(Object? raw) {
    final m = _asStringMap(raw);
    if (m == null) return null;
    final req = ClientUpdateRequest.fromJson(m);
    return req.id.isEmpty ? null : req;
  }

  /// Serializes this [ClientUpdateRequest] to a JSON map.
  Map<String, dynamic> toJson() => {'id': id, 'postponeHours': postponeHours};

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ClientUpdateRequest && id == other.id && postponeHours == other.postponeHours;

  @override
  int get hashCode => Object.hash(id, postponeHours);
}

/// Client release recommended by the Control Plane (ADR-0043).
class ClientUpdate {
  const ClientUpdate({required this.version, this.releaseUrl = '', this.autoUpdate = '', this.request});

  /// Recommended semantic version without a leading `"v"`, e.g. `"1.1.0"`.
  final String version;

  /// Base URL of the release files.
  final String releaseUrl;

  /// Automatic update schedule (`""`, `"off"`, or `"HH:MM-HH:MM"`).
  final String autoUpdate;

  /// Optional administrator update request (ADR-0065).
  final ClientUpdateRequest? request;

  /// Parses a [ClientUpdate] from a JSON map.
  factory ClientUpdate.fromJson(Map<String, dynamic> j) => ClientUpdate(
    version: j['version'] is String ? j['version'] as String : '',
    releaseUrl: j['releaseUrl'] is String ? j['releaseUrl'] as String : '',
    autoUpdate: j['autoUpdate'] is String ? j['autoUpdate'] as String : '',
    request: ClientUpdateRequest.tryFromJson(j['request']),
  );

  /// Serializes this [ClientUpdate] to a JSON map.
  Map<String, dynamic> toJson() => {
    'version': version,
    'releaseUrl': releaseUrl,
    if (autoUpdate.isNotEmpty) 'autoUpdate': autoUpdate,
    if (request != null) 'request': request!.toJson(),
  };

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ClientUpdate &&
          version == other.version &&
          releaseUrl == other.releaseUrl &&
          autoUpdate == other.autoUpdate &&
          request == other.request;

  @override
  int get hashCode => Object.hash(version, releaseUrl, autoUpdate, request);
}

/// Administrator update request state reported by the local desktop daemon (`GET /v1/update`).
class UpdateRequestState {
  const UpdateRequestState({required this.id, this.installBy, this.attempts = 0, this.failed = false});

  /// Unique request identifier assigned by the Control Plane.
  final String id;

  /// Deadline by which the daemon installs the update automatically, or null when unset/invalid.
  final DateTime? installBy;

  /// Number of installation attempts recorded for this request.
  final int attempts;

  /// Whether automatic installation attempts for this request have been exhausted.
  final bool failed;

  /// Parses an [UpdateRequestState] from a JSON map. Bad or missing values never throw.
  factory UpdateRequestState.fromJson(Map<String, dynamic> j) => UpdateRequestState(
    id: j['id'] is String ? j['id'] as String : '',
    installBy: _parseRfc3339(j['installBy']),
    attempts: _parseInt(j['attempts']),
    failed: j['failed'] is bool ? j['failed'] as bool : false,
  );

  /// Parses [raw] when it is a JSON object with a non-empty `id`; otherwise returns null.
  static UpdateRequestState? tryFromJson(Object? raw) {
    final m = _asStringMap(raw);
    if (m == null) return null;
    final req = UpdateRequestState.fromJson(m);
    return req.id.isEmpty ? null : req;
  }

  /// Serializes this [UpdateRequestState] to a JSON map.
  Map<String, dynamic> toJson() => {
    'id': id,
    if (installBy != null) 'installBy': installBy!.toUtc().toIso8601String(),
    'attempts': attempts,
    'failed': failed,
  };

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is UpdateRequestState &&
          id == other.id &&
          installBy?.toUtc() == other.installBy?.toUtc() &&
          attempts == other.attempts &&
          failed == other.failed;

  @override
  int get hashCode => Object.hash(id, installBy?.toUtc(), attempts, failed);
}

/// Self-update status reported by the local desktop daemon (`GET /v1/update`, ADR-0043).
class UpdateState {
  const UpdateState({this.phase = 'idle', this.version = '', this.error = '', this.request});

  /// One of `idle`, `downloading`, `verifying`, `installing`, `failed`, or `unsupported`.
  final String phase;

  /// Target release version being installed, or empty when idle.
  final String version;

  /// Short error description when [phase] is `failed`.
  final String error;

  /// Active administrator update request tracked by the daemon, or null when none.
  final UpdateRequestState? request;

  /// Whether a self-update download, verification, or installation is underway.
  bool get isBusy => phase == 'downloading' || phase == 'verifying' || phase == 'installing';

  /// Parses an [UpdateState] from either the `state` object or the full `GET /v1/update` response.
  /// Bad or missing values never throw.
  factory UpdateState.fromJson(Map<String, dynamic> j) {
    final m = _asStringMap(j['state']) ?? j;
    return UpdateState(
      phase: m['phase'] is String ? m['phase'] as String : 'idle',
      version: m['version'] is String ? m['version'] as String : '',
      error: m['error'] is String ? m['error'] as String : '',
      request: UpdateRequestState.tryFromJson(j['request']),
    );
  }

  /// Serializes this [UpdateState] to a JSON map.
  Map<String, dynamic> toJson() => {
    'phase': phase,
    if (version.isNotEmpty) 'version': version,
    if (error.isNotEmpty) 'error': error,
    if (request != null) 'request': request!.toJson(),
  };

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is UpdateState &&
          phase == other.phase &&
          version == other.version &&
          error == other.error &&
          request == other.request;

  @override
  int get hashCode => Object.hash(phase, version, error, request);
}

class VpnStatus {
  const VpnStatus({
    this.phase = VpnPhase.idle,
    this.message = '',
    this.alwaysOn = false,
    this.lockdown = false,
    this.privateDns = '',
    this.update,
  });

  final VpnPhase phase;
  final String message;

  /// Last value of VpnService.isAlwaysOn / isLockdownEnabled seen by the service.
  final bool alwaysOn;
  final bool lockdown;

  /// Server name set as Android Private DNS while the VPN runs, or empty. The Edge blocks
  /// that traffic, so names do not resolve until the user changes the setting.
  final String privateDns;

  /// Client release recommended by the Control Plane, or null when none (ADR-0043).
  final ClientUpdate? update;

  bool get isOn => phase == VpnPhase.connecting || phase == VpnPhase.running;

  factory VpnStatus.fromJson(Map<String, dynamic> j) {
    final rawUpdate = j['update'];
    final update = rawUpdate is Map<String, dynamic>
        ? ClientUpdate.fromJson(rawUpdate)
        : (rawUpdate is Map ? ClientUpdate.fromJson(rawUpdate.cast<String, dynamic>()) : null);
    return VpnStatus(
      phase: VpnPhase.values.firstWhere((p) => p.name == j['phase'], orElse: () => VpnPhase.idle),
      message: (j['message'] as String?) ?? '',
      alwaysOn: (j['alwaysOn'] as bool?) ?? false,
      lockdown: (j['lockdown'] as bool?) ?? false,
      privateDns: (j['privateDns'] as String?) ?? '',
      update: update,
    );
  }

  Map<String, dynamic> toJson() => {
    'phase': phase.name,
    'message': message,
    'alwaysOn': alwaysOn,
    'lockdown': lockdown,
    if (privateDns.isNotEmpty) 'privateDns': privateDns,
    if (update != null) 'update': update!.toJson(),
  };
}

class InstalledApp {
  const InstalledApp({
    required this.packageName,
    required this.label,
    this.uid = -1,
    this.isSystem = false,
    this.hasInternet = true,
    this.icon,
  });

  final String packageName;
  final String label;
  final int uid;
  final bool isSystem;
  final bool hasInternet;

  /// PNG bytes, or null (the UI then draws a letter avatar).
  final Uint8List? icon;

  factory InstalledApp.fromMap(Map<Object?, Object?> m) => InstalledApp(
    packageName: m['package'] as String,
    label: (m['label'] as String?) ?? (m['package'] as String),
    uid: (m['uid'] as int?) ?? -1,
    isSystem: (m['isSystem'] as bool?) ?? false,
    hasInternet: (m['hasInternetPermission'] as bool?) ?? false,
    icon: m['icon'] as Uint8List?,
  );
}
