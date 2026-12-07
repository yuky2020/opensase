import 'package:flutter/foundation.dart' show TargetPlatform, debugDefaultTargetPlatformOverride;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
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

class _InstallFakeEngine extends FakeEngine {
  _InstallFakeEngine({this.update}) : super(liveTraffic: false, enrolled: true);

  ClientUpdate? update;
  UpdateState nextState = const UpdateState();
  UpdateState stateAfterInstall = const UpdateState(phase: 'downloading', version: '1.2.0');
  Object? installError;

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
    return nextState;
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
      ],
      child: MaterialApp(
        theme: buildTheme(Brightness.light),
        localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
        supportedLocales: AppLocalizations.supportedLocales,
        locale: const Locale('en'),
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
    test('FakeEngine and MethodChannelEngine reject installUpdate with UnsupportedError', () {
      expect(() => FakeEngine().installUpdate(), throwsUnsupportedError);
      expect(() => MethodChannelEngine().installUpdate(), throwsUnsupportedError);
      expect(() => MethodChannelEngine().updateState(), throwsUnsupportedError);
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
        '{"available":{"version":"1.2.0","releaseUrl":"https://example.com/"},"state":{"phase":"failed","version":"1.2.0","error":"checksum mismatch"}}',
      );
      final st = await engine.updateState();
      expect(transport.calls.last, (method: 'GET', path: '/v1/update'));
      expect(st.phase, 'failed');
      expect(st.version, '1.2.0');
      expect(st.error, 'checksum mismatch');

      transport.responses['GET /v1/status'] = const DaemonResponse(
        200,
        '{"enrolled":true,"connected":true,"state":"connected","update":{"version":"1.2.0","releaseUrl":"https://example.com/"}}',
      );
      final vpn = await engine.vpnStatus();
      expect(vpn.update?.version, '1.2.0');
      expect(vpn.update?.releaseUrl, 'https://example.com/');
    });
  });

  group('Windows update banner button', () {
    testWidgets('Update now button is hidden on Android and Linux', (t) async {
      SharedPreferences.setMockInitialValues({});
      final engine = _InstallFakeEngine(update: _sampleUpdate);

      try {
        isDesktopOverride = false;
        debugDefaultTargetPlatformOverride = TargetPlatform.android;
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.byKey(const Key('update_install')), findsNothing);
        expect(find.text('Update now'), findsNothing);

        isDesktopOverride = true;
        debugDefaultTargetPlatformOverride = TargetPlatform.linux;
        await _pumpHome(t, engine: engine, scopeKey: UniqueKey());
        expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
        expect(find.byKey(const Key('update_install')), findsNothing);
        expect(find.text('Update now'), findsNothing);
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
}
