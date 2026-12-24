import 'dart:ui' as ui;

import 'package:flutter/foundation.dart' show TargetPlatform, debugDefaultTargetPlatformOverride;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:intl/intl.dart' show DateFormat;
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/update_notice.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/daemon_engine.dart';
import 'package:opensase/src/engine/daemon_transport.dart';
import 'package:opensase/src/engine/engine.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/engine/method_channel_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/platform_info.dart';
import 'package:opensase/src/ui/home_screen.dart';
import 'package:opensase/src/ui/theme.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _InstallFakeEngine extends FakeEngine implements InstallPermissionSettings {
  _InstallFakeEngine({this.update}) : super(liveTraffic: false, enrolled: true);

  ClientUpdate? update;
  UpdateState nextState = const UpdateState();
  UpdateState stateAfterInstall = const UpdateState(phase: 'downloading', version: '1.2.0');
  Object? installError;
  Object? stateError;

  @override
  Future<VpnStatus> vpnStatus() async {
    final base = await super.vpnStatus();
    return VpnStatus(
      phase: base.phase,
      message: base.message,
      alwaysOn: base.alwaysOn,
      lockdown: base.lockdown,
      update: update,
    );
  }

  @override
  Future<void> installUpdate() async {
    calls.add('installUpdate');
    if (installError != null) throw installError!;
    nextState = stateAfterInstall;
  }

  @override
  Future<UpdateState> updateState() async {
    calls.add('updateState');
    if (stateError != null) throw stateError!;
    return nextState;
  }

  @override
  Future<void> openInstallPermission() async {
    calls.add('openInstallPermission');
  }
}

class _StubDaemonTransport implements DaemonTransport {
  final List<({String method, String path})> calls = [];
  final Map<String, DaemonResponse> responses = {};

  @override
  Future<DaemonResponse> request(String method, String path, {String? body}) async {
    calls.add((method: method, path: path));
    return responses['$method $path'] ?? const DaemonResponse(200, '{}');
  }

  @override
  Stream<String> sse(String path) => const Stream.empty();
}

Future<void> _pumpHome(
  WidgetTester t, {
  required FakeEngine engine,
  String currentVersion = '1.1.0',
  Duration? pollInterval,
  DateTime Function()? clock,
  Locale locale = const Locale('en'),
  Key? scopeKey,
}) async {
  t.view.physicalSize = const Size(1080, 2400);
  t.view.devicePixelRatio = 2.625;
  addTearDown(t.view.reset);
  await t.pumpWidget(
    ProviderScope(
      key: scopeKey,
      overrides: [
        engineProvider.overrideWithValue(engine),
        userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
        pollIntervalProvider.overrideWithValue(pollInterval),
        appVersionProvider.overrideWithValue(currentVersion),
        if (clock != null) updateClockProvider.overrideWithValue(clock),
      ],
      child: MaterialApp(
        theme: buildTheme(Brightness.light),
        localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
        supportedLocales: AppLocalizations.supportedLocales,
        locale: locale,
        home: Scaffold(body: HomeScreen(onOpenApp: (_) {})),
      ),
    ),
  );
  if (pollInterval == null) {
    await t.pumpAndSettle();
  } else {
    for (var i = 0; i < 4; i++) {
      await t.pump(const Duration(milliseconds: 10));
    }
  }
}

const _sampleUpdate = ClientUpdate(
  version: '1.2.0',
  releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
);

void main() {
  group('Engine self-update methods', () {
    test('FakeEngine rejects installUpdate with UnsupportedError', () {
      expect(() => FakeEngine().installUpdate(), throwsUnsupportedError);
    });

    test('MethodChannelEngine delegates installUpdate, updateState, and openInstallPermission', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      const channel = MethodChannel('eu.opensase/test_update_engine');
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <String>[];
      Object? installReply;
      Object? stateReply = '{"state":{"phase":"installing","version":"1.2.0","error":""}}';

      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call.method);
        switch (call.method) {
          case 'installUpdate':
            final reply = installReply;
            if (reply is Exception) throw reply;
            return reply;
          case 'updateState':
            final reply = stateReply;
            if (reply is Exception) throw reply;
            return reply;
          case 'openInstallPermission':
            return null;
          default:
            throw MissingPluginException();
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final engine = MethodChannelEngine(methods: channel);
      await engine.installUpdate();
      expect(calls.last, 'installUpdate');

      installReply = PlatformException(code: 'install_permission', message: 'permission required');
      await expectLater(
        engine.installUpdate(),
        throwsA(isA<InstallPermissionException>().having((e) => e.message, 'message', 'permission required')),
      );

      installReply = PlatformException(code: 'core', message: 'network error');
      await expectLater(
        engine.installUpdate(),
        throwsA(isA<EngineException>().having((e) => e.message, 'message', 'network error')),
      );

      installReply = MissingPluginException();
      await expectLater(engine.installUpdate(), throwsUnsupportedError);

      final st = await engine.updateState();
      expect(st.phase, 'installing');
      expect(st.version, '1.2.0');
      expect(st.error, '');

      stateReply = MissingPluginException();
      await expectLater(engine.updateState(), throwsUnsupportedError);

      await engine.openInstallPermission();
      expect(calls.last, 'openInstallPermission');
    });

    test('DaemonEngine calls POST /v1/update/install and GET /v1/update', () async {
      final transport = _StubDaemonTransport();
      final engine = DaemonEngine(transport);

      transport.responses['POST /v1/update/install'] = const DaemonResponse(
        202,
        '{"available":{"version":"1.2.0","releaseUrl":"https://example.com/"},"state":{"phase":"downloading"}}',
      );
      await engine.installUpdate();
      expect(transport.calls.last, (method: 'POST', path: '/v1/update/install'));

      transport.responses['POST /v1/update/install'] = const DaemonResponse(
        409,
        '{"error":"update already in progress"}',
      );
      await expectLater(
        engine.installUpdate(),
        throwsA(isA<EngineException>().having((e) => e.message, 'message', 'update already in progress')),
      );

      transport.responses['POST /v1/update/install'] = const DaemonResponse(
        501,
        '{"error":"self-update is not supported on this platform"}',
      );
      await expectLater(engine.installUpdate(), throwsUnsupportedError);

      transport.responses['GET /v1/update'] = const DaemonResponse(
        200,
        '{"available":{"version":"1.2.0","releaseUrl":"https://example.com/"},"state":{"phase":"failed","version":"1.2.0","error":"checksum mismatch"},"request":{"id":"req-9","installBy":"2026-12-25T15:10:00Z","attempts":3,"failed":true}}',
      );
      final st = await engine.updateState();
      expect(transport.calls.last, (method: 'GET', path: '/v1/update'));
      expect(st.phase, 'failed');
      expect(st.version, '1.2.0');
      expect(st.error, 'checksum mismatch');
      expect(st.request, isNotNull);
      expect(st.request!.id, 'req-9');
      expect(st.request!.installBy, DateTime.utc(2026, 12, 25, 15, 10));
      expect(st.request!.attempts, 3);
      expect(st.request!.failed, isTrue);

      transport.responses['GET /v1/status'] = const DaemonResponse(
        200,
        '{"enrolled":true,"connected":true,"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/","request":{"id":"req-9","postponeHours":24}}}',
      );
      final vpn = await engine.vpnStatus();
      expect(vpn.update?.version, '1.2.0');
      expect(vpn.update?.releaseUrl, 'https://example.com/');
      expect(vpn.update?.request, const ClientUpdateRequest(id: 'req-9', postponeHours: 24));
    });
  });

  group('Self-update banner button', () {
    testWidgets('Update now button visibility depends on platform and known state', (t) async {
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate);

      try {
        // Android hides Update now until the update state is known and supported.
        isDesktopOverride = false;
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        engine.stateError = UnsupportedError('no updater');
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.byKey(const Key('update_install')), findsNothing);
        expect(find.text('Update now'), findsNothing);

        engine.stateError = null;
        engine.nextState = const UpdateState(phase: 'unsupported');
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const Key('update_install')), findsNothing);

        // Once Android reports a supported state, Update now is shown.
        engine.nextState = const UpdateState();
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const Key('update_install')), findsOneWidget);
        expect(find.text('Update now'), findsOneWidget);

        // iOS never offers self-install, even if state is known.
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const Key('update_install')), findsNothing);

        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.linux;
        engine.nextState = const UpdateState(phase: 'unsupported');
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.byKey(const Key('update_install')), findsNothing);
        expect(find.text('Update now'), findsNothing);

        // A packaged Linux install has an updater.
        engine.nextState = const UpdateState();
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        await t.pump();
        expect(find.byKey(const Key('update_install')), findsOneWidget);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('Android shows Update now, calls installUpdate, and displays phases', (t) async {
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate);

      try {
        isDesktopOverride = false;
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        await _pumpHome(t, engine: engine, pollInterval: const Duration(milliseconds: 50), scopeKey: UniqueKey());

        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.byKey(const Key('update_install')), findsOneWidget);
        expect(find.text('Update now'), findsOneWidget);

        await t.tap(find.byKey(const Key('update_install')));
        await t.pump();
        await t.pump();

        expect(engine.calls, contains('installUpdate'));
        expect(find.text('Downloading…'), findsOneWidget);

        engine.nextState = const UpdateState(phase: 'installing', version: '1.2.0');
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();
        expect(find.text('Installing… OpenSASE will restart'), findsOneWidget);

        engine.nextState = const UpdateState(phase: 'failed', version: '1.2.0', error: 'not enough storage space');
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();
        expect(find.text('Update failed: not enough storage space'), findsOneWidget);

        // Cancelling the system prompt returns to idle with no error.
        engine.nextState = const UpdateState(phase: 'idle');
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();
        expect(find.byKey(const Key('update_phase_status')), findsNothing);

        await t.pumpWidget(const SizedBox.shrink());
        await t.pump();
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('Android missing install permission shows dialog, Open settings works, and resume refreshes state', (
      t,
    ) async {
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate)
        ..installError = const InstallPermissionException('permission required');

      try {
        isDesktopOverride = false;
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());

        await t.tap(find.byKey(const Key('update_install')));
        await t.pumpAndSettle();

        expect(find.byKey(const Key('update_permission_dialog')), findsOneWidget);
        expect(find.text('Allow OpenSASE to install updates'), findsOneWidget);
        expect(find.textContaining('app store'), findsOneWidget);
        expect(find.textContaining('signature'), findsOneWidget);
        expect(find.text('Open settings'), findsOneWidget);
        expect(find.text('Download instead'), findsOneWidget);
        expect(find.byKey(const Key('update_phase_status')), findsNothing);

        await t.tap(find.byKey(const Key('update_permission_open_settings')));
        await t.pumpAndSettle();

        expect(find.byKey(const Key('update_permission_dialog')), findsNothing);
        expect(engine.calls, contains('openInstallPermission'));
        expect(engine.calls, isNot(contains('openBrowser')));

        // Returning from the system settings screen refreshes state without auto-installing.
        final stateCallsBefore = engine.calls.where((c) => c == 'updateState').length;
        final installCallsBefore = engine.calls.where((c) => c == 'installUpdate').length;
        ui.channelBuffers.push(
          SystemChannels.lifecycle.name,
          const StringCodec().encodeMessage(AppLifecycleState.paused.toString()),
          (_) {},
        );
        await t.pump();
        ui.channelBuffers.push(
          SystemChannels.lifecycle.name,
          const StringCodec().encodeMessage(AppLifecycleState.resumed.toString()),
          (_) {},
        );
        await t.pumpAndSettle();

        expect(engine.calls.where((c) => c == 'updateState').length, greaterThan(stateCallsBefore));
        expect(engine.calls.where((c) => c == 'installUpdate').length, installCallsBefore);

        // User taps Update now again after granting permission.
        engine.installError = null;
        await t.tap(find.byKey(const Key('update_install')));
        await t.pumpAndSettle();

        expect(engine.calls.where((c) => c == 'installUpdate').length, installCallsBefore + 1);
        expect(find.text('Downloading…'), findsOneWidget);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('Android missing install permission dialog Download instead opens download URL (en and it)', (t) async {
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate)
        ..installError = const InstallPermissionException('permission required');

      try {
        isDesktopOverride = false;
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());

        await t.tap(find.byKey(const Key('update_install')));
        await t.pumpAndSettle();
        expect(find.byKey(const Key('update_permission_dialog')), findsOneWidget);

        await t.tap(find.byKey(const Key('update_permission_download')));
        await t.pumpAndSettle();

        expect(find.byKey(const Key('update_permission_dialog')), findsNothing);
        expect(engine.calls, contains('openBrowser'));
        expect(engine.calls, isNot(contains('openInstallPermission')));
        expect(engine.lastOpenedUrl, 'https://github.com/yuky2020/opensase/releases/tag/v1.2.0');

        // Verify Italian localization for the dialog as well.
        await _pumpHome(t, engine: engine, locale: const Locale('it'), scopeKey: UniqueKey());
        await t.tap(find.byKey(const Key('update_install')));
        await t.pumpAndSettle();

        expect(find.text('Consenti a OpenSASE di installare aggiornamenti'), findsOneWidget);
        expect(find.textContaining('store'), findsOneWidget);
        expect(find.textContaining('firma'), findsOneWidget);
        expect(find.text('Apri impostazioni'), findsOneWidget);
        expect(find.text('Scarica il file'), findsOneWidget);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('Update now button appears on Windows, calls installUpdate, and shows phases', (t) async {
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate);

      try {
        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        await _pumpHome(t, engine: engine, pollInterval: const Duration(milliseconds: 50), scopeKey: UniqueKey());

        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.byKey(const Key('update_install')), findsOneWidget);
        expect(find.text('Update now'), findsOneWidget);

        await t.tap(find.byKey(const Key('update_install')));
        await t.pump();
        await t.pump();

        expect(engine.calls, contains('installUpdate'));
        expect(find.text('Downloading…'), findsOneWidget);

        engine.nextState = const UpdateState(phase: 'verifying', version: '1.2.0');
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();
        expect(find.text('Verifying…'), findsOneWidget);

        engine.nextState = const UpdateState(phase: 'installing', version: '1.2.0');
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();
        expect(find.text('Installing… OpenSASE will restart'), findsOneWidget);

        engine.nextState = const UpdateState(phase: 'failed', version: '1.2.0', error: 'checksum mismatch');
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();
        expect(find.text('Update failed: checksum mismatch'), findsOneWidget);

        // Dispose widget tree cleanly before restoring platform overrides.
        await t.pumpWidget(const SizedBox.shrink());
        await t.pump();
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });
  });

  group('Administrator update request card', () {
    testWidgets('shows request with localized deadline, Update now, and Later even if normal notice was dismissed', (
      t,
    ) async {
      final now = DateTime.utc(2026, 12, 24, 12, 0);
      final installBy = DateTime.utc(2026, 12, 25, 10, 15);
      SharedPreferences.setMockInitialValues({dismissedUpdateVersionKey: '1.2.0'});
      final engine = _InstallFakeEngine(update: _sampleUpdate)
        ..nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-1', installBy: installBy),
        );

      try {
        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());

        final local = installBy.toLocal();
        final dateEn = DateFormat.MMMd('en').format(local);
        final timeEn = DateFormat.Hm('en').format(local);
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.text('Your administrator requested an update to OpenSASE 1.2.0'), findsOneWidget);
        expect(
          find.text('It installs by itself on $dateEn at $timeEn. The connection drops for a few seconds.'),
          findsOneWidget,
        );
        expect(find.text('Update now'), findsOneWidget);
        expect(find.text('Later'), findsOneWidget);
        expect(find.text('Dismiss'), findsNothing);
        expect(find.byKey(const Key('update_download')), findsNothing);

        await _pumpHome(t, engine: engine, clock: () => now, locale: const Locale('it'), scopeKey: UniqueKey());

        final dateIt = DateFormat.MMMd('it').format(local);
        final timeIt = DateFormat.Hm('it').format(local);
        expect(find.text('L\'amministratore ha richiesto l\'aggiornamento a OpenSASE 1.2.0'), findsOneWidget);
        expect(
          find.text('Si installa da solo il $dateIt alle $timeIt. La connessione si interrompe per qualche secondo.'),
          findsOneWidget,
        );
        expect(find.text('Aggiorna ora'), findsOneWidget);
        expect(find.text('Più tardi'), findsOneWidget);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('Later hides the request card for 4 hours per request ID and persists in SharedPreferences', (t) async {
      var now = DateTime.utc(2026, 12, 24, 12, 0);
      final installBy = now.add(const Duration(hours: 12));
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate)
        ..nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-1', installBy: installBy),
        );

      try {
        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);

        await t.tap(find.byKey(const Key('update_later')));
        await t.pumpAndSettle();
        expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);

        final prefs = await SharedPreferences.getInstance();
        expect(prefs.getString(updateRequestLaterIdKey), 'req-1');
        expect(DateTime.tryParse(prefs.getString(updateRequestLaterAtKey) ?? ''), now);

        // Still hidden 2 hours later across a fresh ProviderScope.
        now = now.add(const Duration(hours: 2));
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);

        // A different request ID is shown immediately.
        engine.nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-2', installBy: installBy),
        );
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);

        // Original request ID reappears once 4 hours have passed.
        engine.nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-1', installBy: installBy),
        );
        now = DateTime.utc(2026, 12, 24, 16, 0);
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('last hour before installBy brings card back even if hidden and omits Later button', (t) async {
      final now = DateTime.utc(2026, 12, 24, 14, 15);
      final installBy = DateTime.utc(2026, 12, 24, 15, 0);
      SharedPreferences.setMockInitialValues({
        updateRequestLaterIdKey: 'req-1',
        updateRequestLaterAtKey: now.subtract(const Duration(minutes: 30)).toIso8601String(),
      });
      final engine = _InstallFakeEngine(update: _sampleUpdate)
        ..nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-1', installBy: installBy),
        );

      try {
        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());

        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.text('Your administrator requested an update to OpenSASE 1.2.0'), findsOneWidget);
        expect(find.text('Update now'), findsOneWidget);
        expect(find.byKey(const Key('update_later')), findsNothing);
        expect(find.text('Later'), findsNothing);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('failed request shows failure message while keeping Update now and phase error', (t) async {
      final now = DateTime.utc(2026, 12, 25, 16, 0);
      final failedRequest = UpdateRequestState(
        id: 'req-1',
        installBy: DateTime.utc(2026, 12, 25, 10, 0),
        attempts: 3,
        failed: true,
      );
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate)
        ..nextState = UpdateState(
          phase: 'failed',
          version: '1.2.0',
          error: 'checksum mismatch',
          request: failedRequest,
        )
        ..stateAfterInstall = UpdateState(phase: 'downloading', version: '1.2.0', request: failedRequest);

      try {
        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        await _pumpHome(t, engine: engine, clock: () => now, scopeKey: UniqueKey());

        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.text('Your administrator requested an update to OpenSASE 1.2.0'), findsOneWidget);
        expect(
          find.text('The automatic update did not work. Try again or contact your administrator.'),
          findsOneWidget,
        );
        expect(find.byKey(const Key('update_request_deadline')), findsNothing);
        expect(find.text('Update failed: checksum mismatch'), findsOneWidget);
        expect(find.text('Update now'), findsOneWidget);

        await t.tap(find.byKey(const Key('update_install')));
        await t.pumpAndSettle();

        expect(engine.calls, contains('installUpdate'));
        expect(find.text('Your administrator requested an update to OpenSASE 1.2.0'), findsOneWidget);
        expect(find.text('Downloading…'), findsOneWidget);
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });

    testWidgets('card refreshes by itself while visible with polling and cancels timers on dispose', (t) async {
      final now = DateTime.utc(2026, 12, 24, 12, 0);
      final installBy = now.add(const Duration(hours: 10));
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate);

      try {
        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.windows;
        await _pumpHome(
          t,
          engine: engine,
          pollInterval: const Duration(milliseconds: 50),
          clock: () => now,
          scopeKey: UniqueKey(),
        );

        expect(find.text('OpenSASE 1.2.0 is available'), findsOneWidget);

        engine.nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-1', installBy: installBy),
        );
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();

        expect(find.text('Your administrator requested an update to OpenSASE 1.2.0'), findsOneWidget);
        expect(find.byKey(const Key('update_request_deadline')), findsOneWidget);

        engine.nextState = UpdateState(
          phase: 'idle',
          request: UpdateRequestState(id: 'req-1', installBy: installBy, attempts: 3, failed: true),
        );
        await t.pump(const Duration(milliseconds: 60));
        await t.pump();

        expect(
          find.text('The automatic update did not work. Try again or contact your administrator.'),
          findsOneWidget,
        );

        await t.pumpWidget(const SizedBox.shrink());
        await t.pump();
      } finally {
        debugDefaultTargetPlatformOverride = null;
        isDesktopOverride = null;
      }
    });
  });
}
