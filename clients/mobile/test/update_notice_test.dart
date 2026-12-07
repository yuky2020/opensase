import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/update_notice.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/engine.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/ui/home_screen.dart';
import 'package:opensase/src/ui/theme.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _UpdateFakeEngine extends FakeEngine {
  _UpdateFakeEngine({this.update}) : super(liveTraffic: false, enrolled: true);

  ClientUpdate? update;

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
}

Future<void> _pumpHome(
  WidgetTester t, {
  required FakeEngine engine,
  required String currentVersion,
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
        pollIntervalProvider.overrideWithValue(null),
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
  await t.pumpAndSettle();
}

void main() {
  group('updateAvailable', () {
    const cases = <(String current, String recommended, bool want)>[
      ('1.0.0', '1.0.1', true),
      ('1.0.0', '1.1.0', true),
      ('1.0.0', '2.0.0', true),
      ('1.2.0', '1.10.0', true),
      ('v1.0.0', '1.0.1', true),
      ('1.0.0', 'v1.0.1', true),
      ('v1.0.0', 'v2.0.0', true),
      ('1.0.0', '1.0.0', false),
      ('v1.0.0', '1.0.0', false),
      ('1.2.0', '1.1.9', false),
      ('1.10.0', '1.2.0', false),
      ('1.0.0-rc.1', '1.0.0', true),
      ('1.0.0', '1.0.0-rc.1', false),
      ('1.0.0-alpha.1', '1.0.0-alpha.2', true),
      ('1.0.0-alpha.2', '1.0.0-alpha.10', true),
      ('1.0.0-alpha', '1.0.0-beta', true),
      ('1.0.0-alpha', '1.0.0-alpha.1', true),
      ('1.0.0-1', '1.0.0-alpha', true),
      ('1.0.0-beta', '1.0.0-alpha', false),
      ('1.0.0+1', '1.0.0+2', false),
      ('dev', '1.0.0', false),
      ('1.0.0', 'dev', false),
      ('', '1.0.0', false),
      ('1.0.0', '', false),
      ('1.0', '1.0.1', false),
      ('1.0.0', '1.1', false),
      ('vv1.0.0', '1.0.1', false),
      ('01.0.0', '1.0.1', false),
      ('not-a-version', '1.0.0', false),
    ];

    for (final (current, recommended, want) in cases) {
      test('$current -> $recommended is $want', () {
        expect(updateAvailable(current, recommended), want);
      });
    }
  });

  group('updateDownloadUrl', () {
    test('maps official GitHub download URL to release tag page', () {
      const update = ClientUpdate(
        version: '1.2.0',
        releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
      );
      expect(updateDownloadUrl(update), 'https://github.com/yuky2020/opensase/releases/tag/v1.2.0');
    });

    test('returns operator mirror URL directly', () {
      const update = ClientUpdate(version: '1.2.0', releaseUrl: 'https://mirror.corp.example/opensase/1.2.0/');
      expect(updateDownloadUrl(update), 'https://mirror.corp.example/opensase/1.2.0/');
    });
  });

  group('VpnStatus.fromJson', () {
    test('parses update object when present', () {
      final st = VpnStatus.fromJson({
        'phase': 'running',
        'update': {
          'version': '1.2.0',
          'releaseUrl': 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
          'autoUpdate': '02:00-04:00',
        },
      });
      expect(st.update, isNotNull);
      expect(st.update!.version, '1.2.0');
      expect(st.update!.releaseUrl, 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/');
      expect(st.update!.autoUpdate, '02:00-04:00');
    });

    test('leaves update null when missing', () {
      final st = VpnStatus.fromJson({'phase': 'idle'});
      expect(st.update, isNull);
    });
  });

  testWidgets('banner is shown for a newer version and Download opens the GitHub tag URL', (t) async {
    SharedPreferences.setMockInitialValues({});
    final engine = _UpdateFakeEngine(
      update: const ClientUpdate(
        version: '1.2.0',
        releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
      ),
    );
    await _pumpHome(t, engine: engine, currentVersion: '1.1.0');

    expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
    expect(find.text('OpenSASE 1.2.0 is available'), findsOneWidget);
    expect(find.text('Download'), findsOneWidget);
    expect(find.text('Dismiss'), findsOneWidget);

    await t.tap(find.byKey(const Key('update_download')));
    await t.pumpAndSettle();

    expect(engine.calls, contains('openBrowser'));
    expect(engine.lastOpenedUrl, 'https://github.com/yuky2020/opensase/releases/tag/v1.2.0');
  });

  testWidgets('banner is hidden for same or older version', (t) async {
    SharedPreferences.setMockInitialValues({});
    final sameEngine = _UpdateFakeEngine(
      update: const ClientUpdate(
        version: '1.2.0',
        releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
      ),
    );
    await _pumpHome(t, engine: sameEngine, currentVersion: '1.2.0', scopeKey: UniqueKey());
    expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);

    final olderEngine = _UpdateFakeEngine(
      update: const ClientUpdate(
        version: '1.1.0',
        releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.1.0/',
      ),
    );
    await _pumpHome(t, engine: olderEngine, currentVersion: '1.2.0', scopeKey: UniqueKey());
    expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);
  });

  testWidgets('banner is hidden after dismiss and stays dismissed in preferences', (t) async {
    SharedPreferences.setMockInitialValues({});
    final engine = _UpdateFakeEngine(
      update: const ClientUpdate(
        version: '1.2.0',
        releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
      ),
    );
    await _pumpHome(t, engine: engine, currentVersion: '1.1.0', scopeKey: UniqueKey());

    expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
    await t.tap(find.byKey(const Key('update_dismiss')));
    await t.pumpAndSettle();

    expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);
    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString(dismissedUpdateVersionKey), '1.2.0');

    // Re-mounting with a fresh ProviderScope reads the persisted dismissal.
    await _pumpHome(t, engine: engine, currentVersion: '1.1.0', scopeKey: UniqueKey());
    expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);
  });

  testWidgets('banner reappears for a newer version after an older one was dismissed', (t) async {
    SharedPreferences.setMockInitialValues({dismissedUpdateVersionKey: '1.2.0'});
    final engine = _UpdateFakeEngine(
      update: const ClientUpdate(version: '1.3.0', releaseUrl: 'https://mirror.corp.example/opensase/1.3.0/'),
    );
    await _pumpHome(t, engine: engine, currentVersion: '1.1.0');

    expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
    expect(find.text('OpenSASE 1.3.0 is available'), findsOneWidget);

    await t.tap(find.byKey(const Key('update_download')));
    await t.pumpAndSettle();
    expect(engine.lastOpenedUrl, 'https://mirror.corp.example/opensase/1.3.0/');
  });
}
