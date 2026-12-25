import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path_provider/path_provider.dart';

import 'daemon_transport.dart';
import 'engine.dart';
import 'http_parse.dart';

/// Desktop implementation of [Engine] backed by the local opensased daemon.
class DaemonEngine implements Engine {
  DaemonEngine(
    this.transport, {
    this.initialBackoff = const Duration(seconds: 1),
    this.maxBackoff = const Duration(seconds: 30),
    Future<ProcessResult> Function(String executable, List<String> args)? runProcess,
  }) : _runProcess = runProcess ?? Process.run;

  final DaemonTransport transport;
  final Duration initialBackoff;
  final Duration maxBackoff;
  final Future<ProcessResult> Function(String executable, List<String> args) _runProcess;

  StreamController<EngineEvent>? _eventController;
  StreamSubscription<String>? _sseSub;
  Timer? _reconnectTimer;
  bool _disposed = false;
  late Duration _currentBackoff = initialBackoff;

  /// Latest `stats` event payload. The daemon only pushes stats as events, so polling
  /// returns this instead of an empty list that would reset the counters.
  String _lastStats = '[]';

  @override
  String get name => 'daemon';

  @override
  bool get supportsUserRules => false;

  @override
  Future<bool> isEnrolled() async {
    final st = await status();
    try {
      final map = jsonDecode(st) as Map<String, dynamic>;
      return map['enrolled'] as bool? ?? false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<String> status() async {
    try {
      final resp = await transport.request('GET', '/v1/status');
      if (resp.statusCode != 200) {
        throw EngineException('Failed to get status (HTTP ${resp.statusCode})');
      }
      return resp.body;
    } catch (e) {
      _emitDaemon(connected: false);
      rethrow;
    }
  }

  @override
  Future<void> enroll(String controlUrl, String provisioningKey, String deviceName) async {
    final body = jsonEncode({'controlUrl': controlUrl, 'provisioningKey': provisioningKey, 'deviceName': deviceName});
    final resp = await transport.request('POST', '/v1/enroll', body: body);
    if (resp.statusCode == 200 || resp.statusCode == 204) {
      return;
    }
    if (resp.statusCode == 403) {
      throw const EngineException('Administrator rights are needed to enroll this device');
    }
    if (resp.statusCode == 409) {
      throw const EngineException('Disconnect before enrolling');
    }
    String msg = 'Enrollment failed (HTTP ${resp.statusCode})';
    try {
      final errMap = jsonDecode(resp.body) as Map<String, dynamic>;
      if (errMap.containsKey('error')) {
        msg = errMap['error'] as String;
      }
    } catch (_) {}
    throw EngineException(msg);
  }

  @override
  Future<void> unenroll() async {
    final resp = await transport.request('POST', '/v1/unenroll');
    if (resp.statusCode != 200 && resp.statusCode != 204) {
      String msg = 'Unenroll failed (HTTP ${resp.statusCode})';
      try {
        final errMap = jsonDecode(resp.body) as Map<String, dynamic>;
        if (errMap.containsKey('error')) msg = errMap['error'] as String;
      } catch (_) {}
      throw EngineException(msg);
    }
  }

  @override
  Future<void> connect() async {
    final resp = await transport.request('POST', '/v1/connect');
    if (resp.statusCode != 200 && resp.statusCode != 204) {
      String msg = 'Connect failed (HTTP ${resp.statusCode})';
      try {
        final errMap = jsonDecode(resp.body) as Map<String, dynamic>;
        if (errMap.containsKey('error')) msg = errMap['error'] as String;
      } catch (_) {}
      throw EngineException(msg);
    }
  }

  @override
  Future<void> disconnect() async {
    final resp = await transport.request('POST', '/v1/disconnect');
    if (resp.statusCode != 200 && resp.statusCode != 204) {
      String msg = 'Disconnect failed (HTTP ${resp.statusCode})';
      try {
        final errMap = jsonDecode(resp.body) as Map<String, dynamic>;
        if (errMap.containsKey('error')) msg = errMap['error'] as String;
      } catch (_) {}
      throw EngineException(msg);
    }
  }

  @override
  Future<String> recentFlows(int limit) async {
    final resp = await transport.request('GET', '/v1/flows?limit=$limit');
    if (resp.statusCode != 200) {
      throw EngineException('Failed to get flows (HTTP ${resp.statusCode})');
    }
    return resp.body;
  }

  @override
  Future<VpnStatus> vpnStatus() async {
    try {
      final st = await status();
      if (st.isEmpty) return const VpnStatus();
      final map = jsonDecode(st) as Map<String, dynamic>;
      final isConn = map['connected'] as bool? ?? false;
      final stateStr = map['state'] as String? ?? '';
      final err = map['error'] as String? ?? '';
      final phase = isConn || stateStr == 'connected'
          ? VpnPhase.running
          : (stateStr == 'connecting' ? VpnPhase.connecting : (stateStr == 'error' ? VpnPhase.failed : VpnPhase.idle));
      final rawUpdate = map['update'];
      final update = rawUpdate is Map<String, dynamic>
          ? ClientUpdate.fromJson(rawUpdate)
          : (rawUpdate is Map ? ClientUpdate.fromJson(rawUpdate.cast<String, dynamic>()) : null);
      return VpnStatus(phase: phase, message: err, update: update);
    } catch (_) {
      return const VpnStatus();
    }
  }

  @override
  Future<bool> prepareVpn() async => true;

  @override
  Future<List<InstalledApp>> installedApps() async => const [];

  @override
  Future<String> appStats() async => _lastStats;

  @override
  Future<void> setAppPolicy(String pkg, String wifi, String cellular, String roaming) {
    throw UnsupportedError('setAppPolicy is not supported on desktop');
  }

  @override
  Future<void> openVpnSettings() async {}

  @override
  Future<void> openNetworkSettings() async {}

  @override
  Future<void> openBrowser(String url) async {
    final ProcessResult result;
    if (Platform.isLinux) {
      result = await _runProcess('xdg-open', [url]);
    } else if (Platform.isWindows) {
      result = await _runProcess('rundll32', ['url.dll,FileProtocolHandler', url]);
    } else {
      throw const EngineException('Opening a browser is not supported on this platform');
    }
    if (result.exitCode != 0) {
      throw const EngineException('Could not open the browser');
    }
  }

  @override
  Future<String?> takeEnrollLink() async => null;

  String _reauthError(DaemonResponse resp) {
    String msg = 'Re-authentication failed (HTTP ${resp.statusCode})';
    try {
      final errMap = jsonDecode(resp.body) as Map<String, dynamic>;
      if (errMap['error'] is String && (errMap['error'] as String).isNotEmpty) {
        msg = errMap['error'] as String;
      }
    } catch (_) {}
    return msg;
  }

  @override
  Future<String> startReauth(String returnTo) async {
    final resp = await transport.request('POST', '/v1/reauth', body: jsonEncode({'returnTo': returnTo}));
    if (resp.statusCode != 200) {
      throw EngineException(_reauthError(resp));
    }
    final map = jsonDecode(resp.body) as Map<String, dynamic>;
    final url = map['url'] as String? ?? '';
    if (url.isEmpty) {
      throw const EngineException('Re-authentication returned an empty URL');
    }
    return url;
  }

  @override
  Future<void> completeReauth(String code) async {
    final resp = await transport.request('POST', '/v1/reauth/complete', body: jsonEncode({'code': code}));
    if (resp.statusCode != 204) {
      throw EngineException(_reauthError(resp));
    }
  }

  @override
  Future<String?> takeReauthLink() async => null;

  @override
  Future<bool> connectOnBoot() async => true;

  @override
  Future<void> setConnectOnBoot(bool enabled) async {}

  @override
  Future<String> transportMode() async {
    final resp = await transport.request('GET', '/v1/transport');
    if (resp.statusCode != 200) {
      throw EngineException('Reading the transport failed (HTTP ${resp.statusCode})');
    }
    final map = jsonDecode(resp.body) as Map<String, dynamic>;
    return map['mode'] as String? ?? 'auto';
  }

  @override
  Future<void> setTransportMode(String mode) async {
    final resp = await transport.request('POST', '/v1/transport', body: jsonEncode({'mode': mode}));
    if (resp.statusCode != 200) {
      throw EngineException('Setting the transport failed (HTTP ${resp.statusCode})');
    }
  }

  @override
  Future<void> installUpdate() async {
    final resp = await transport.request('POST', '/v1/update/install');
    if (resp.statusCode == 200 || resp.statusCode == 202 || resp.statusCode == 204) {
      return;
    }
    if (resp.statusCode == 501) {
      throw UnsupportedError('Self-update is not supported on this platform');
    }
    String msg = 'Update failed (HTTP ${resp.statusCode})';
    try {
      final errMap = jsonDecode(resp.body) as Map<String, dynamic>;
      if (errMap['error'] is String && (errMap['error'] as String).isNotEmpty) {
        msg = errMap['error'] as String;
      }
    } catch (_) {}
    throw EngineException(msg);
  }

  @override
  Future<UpdateState> updateState() async {
    final resp = await transport.request('GET', '/v1/update');
    if (resp.statusCode != 200) {
      throw EngineException('Failed to get update state (HTTP ${resp.statusCode})');
    }
    final decoded = jsonDecode(resp.body);
    if (decoded is! Map) return const UpdateState();
    final map = decoded is Map<String, dynamic>
        ? decoded
        : {
            for (final e in decoded.entries)
              if (e.key is String) e.key as String: e.value,
          };
    return UpdateState.fromJson(map);
  }

  @override
  Future<String> snapshot() async {
    final resp = await transport.request('GET', '/v1/snapshot');
    // 204: not enrolled yet. 404: a service older than the app.
    if (resp.statusCode == 204 || resp.statusCode == 404) return '';
    if (resp.statusCode != 200) {
      throw EngineException('Failed to get the policy snapshot (HTTP ${resp.statusCode})');
    }
    return resp.body;
  }

  @override
  Future<void> setUserRules(String json) async {
    throw const EngineException('Not available on desktop yet');
  }

  @override
  Future<String?> scanQr() async => null; // the button is hidden on the desktop

  @override
  Future<bool> saveFile(String fileName, String content) async {
    try {
      final dir = await getDownloadsDirectory();
      if (dir == null) return false;
      final file = File('${dir.path}/$fileName');
      await file.writeAsString(content);
      return true;
    } catch (_) {
      return false;
    }
  }

  @override
  Stream<EngineEvent> get events {
    _eventController ??= StreamController<EngineEvent>.broadcast(onListen: _startSse, onCancel: _stopSse);
    return _eventController!.stream;
  }

  void _emitDaemon({required bool connected}) {
    if (_eventController != null && !_eventController!.isClosed) {
      _eventController!.add(EngineEvent(EngineEvent.daemon, '{"connected": $connected}'));
    }
  }

  void _startSse() {
    _disposed = false;
    _currentBackoff = initialBackoff;
    _connectSse();
  }

  void _stopSse() {
    _sseSub?.cancel();
    _sseSub = null;
    _reconnectTimer?.cancel();
    _reconnectTimer = null;
  }

  void _connectSse() {
    if (_disposed || _eventController == null || !_eventController!.hasListener) return;
    _sseSub?.cancel();
    _sseSub = null;

    try {
      final stream = transport.sse('/v1/events');
      _sseSub = stream.listen(
        (data) {
          if (_currentBackoff > initialBackoff) {
            _currentBackoff = initialBackoff;
            _emitDaemon(connected: true);
          }
          final ev = parseSseEvent(data);
          if (ev.event == EngineEvent.stats) _lastStats = ev.data;
          if (ev.event.isNotEmpty) {
            _eventController?.add(EngineEvent(ev.event, ev.data));
          }
        },
        onError: (_) => _handleSseDrop(),
        onDone: () => _handleSseDrop(),
        cancelOnError: true,
      );
    } catch (_) {
      _handleSseDrop();
    }
  }

  void _handleSseDrop() {
    if (_disposed || _eventController == null || !_eventController!.hasListener) return;
    _emitDaemon(connected: false);
    _sseSub?.cancel();
    _sseSub = null;
    _reconnectTimer?.cancel();

    final waitDuration = _currentBackoff;
    final nextMs = _currentBackoff.inMilliseconds * 2;
    _currentBackoff = nextMs > maxBackoff.inMilliseconds ? maxBackoff : Duration(milliseconds: nextMs);

    _reconnectTimer = Timer(waitDuration, _connectSse);
  }

  Future<void> dispose() async {
    _disposed = true;
    _stopSse();
    await _eventController?.close();
  }
}
