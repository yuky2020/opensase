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
  _UpdateFakeEngine({this.update, this.state = const UpdateState(phase: 'unsupported')})
    : super(liveTraffic: false, enrolled: true);

  ClientUpdate? update;
  UpdateState state;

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
  Future<UpdateState> updateState() async => state;
}

Future<void> _pumpHome(
  WidgetTester t, {
  required FakeEngine engine,
  required String currentVersion,
  DateTime Function()? clock,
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
        if (clock != null) updateClockProvider.overrideWithValue(clock),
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

    test('parses optional update request and ignores malformed request values', () {
      final st = VpnStatus.fromJson({
        'phase': 'running',
        'update': {
          'version': '1.2.0',
          'releaseUrl': 'https://example.com/',
          'request': {'id': 'req-42', 'postponeHours': 24},
        },
      });
      expect(st.update?.request, const ClientUpdateRequest(id: 'req-42', postponeHours: 24));

      final bad = ClientUpdate.fromJson({
        'version': '1.2.0',
        'request': {'id': 'req-42', 'postponeHours': 'not-an-int'},
      });
      expect(bad.request, const ClientUpdateRequest(id: 'req-42', postponeHours: 0));

      final missingId = ClientUpdate.fromJson({
        'version': '1.2.0',
        'request': {'postponeHours': 12},
      });
      expect(missingId.request, isNull);

      final wrongType = ClientUpdate.fromJson({'version': '1.2.0', 'request': 'bad'});
      expect(wrongType.request, isNull);
    });
  });

  group('UpdateState.fromJson', () {
    test('parses optional request object from GET /v1/update payload', () {
      final st = UpdateState.fromJson({
        'available': {'version': '1.2.0'},
        'state': {'phase': 'idle'},
        'request': {
          'id': 'req-1',
          'installBy': '2026-12-25T15:10:00Z',
          'attempts': 2,
          'failed': false,
        },
      });
      expect(st.phase, 'idle');
      expect(st.request, isNotNull);
      expect(st.request!.id, 'req-1');
      expect(st.request!.installBy, DateTime.utc(2026, 12, 25, 15, 10));
      expect(st.request!.attempts, 2);
      expect(st.request!.failed, isFalse);
    });

    test('bad or missing request and state values do not throw', () {
      final badFields = UpdateState.fromJson({
        'state': {'phase': 123, 'version': true, 'error': []},
        'request': {'id': 'req-2', 'installBy': 'not-a-timestamp', 'attempts': 'two', 'failed': 'yes'},
      });
      expect(badFields.phase, 'idle');
      expect(badFields.version, '');
      expect(badFields.error, '');
      expect(badFields.request, isNotNull);
      expect(badFields.request!.id, 'req-2');
      expect(badFields.request!.installBy, isNull);
      expect(badFields.request!.attempts, 0);
      expect(badFields.request!.failed, isFalse);

      final zeroTime = UpdateState.fromJson({
        'state': {'phase': 'idle'},
        'request': {'id': 'req-3', 'installBy': '0001-01-01T00:00:00Z', 'attempts': 0, 'failed': true},
      });
      expect(zeroTime.request!.installBy, isNull);
      expect(zeroTime.request!.failed, isTrue);

      final nonObject = UpdateState.fromJson({'state': 'bad', 'request': 42});
      expect(nonObject.phase, 'idle');
      expect(nonObject.request, isNull);

      final emptyId = UpdateState.fromJson({
        'state': {'phase': 'idle'},
        'request': {'id': '', 'attempts': 1, 'failed': false},
      });
      expect(emptyId.request, isNull);
    });
  });

  group('requestNoticeVisible', () {
    final now = DateTime.utc(2026, 12, 24, 12, 0);
    final farDeadline = now.add(const Duration(hours: 12));

    test('visible when never hidden', () {
      expect(requestNoticeVisible(requestId: 'req-1', now: now, installBy: farDeadline), isTrue);
    });

    test('hidden for 4 hours for the same request ID, then visible again', () {
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: farDeadline,
          laterRequestId: 'req-1',
          laterAt: now,
        ),
        isFalse,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: farDeadline,
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(hours: 3, minutes: 59, seconds: 59)),
        ),
        isFalse,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: farDeadline,
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(hours: 4)),
        ),
        isTrue,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: farDeadline,
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(hours: 5)),
        ),
        isTrue,
      );
    });

    test('visible for a different request ID', () {
      expect(
        requestNoticeVisible(
          requestId: 'req-2',
          now: now,
          installBy: farDeadline,
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(minutes: 10)),
        ),
        isTrue,
      );
    });

    test('comes back in the last hour before installBy (and after it) even if hidden', () {
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: now.add(const Duration(hours: 1, seconds: 1)),
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(minutes: 30)),
        ),
        isFalse,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: now.add(const Duration(hours: 1)),
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(minutes: 30)),
        ),
        isTrue,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: now.add(const Duration(minutes: 30)),
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(minutes: 5)),
        ),
        isTrue,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: now.subtract(const Duration(minutes: 10)),
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(minutes: 5)),
        ),
        isTrue,
      );
    });

    test('saved time in the future counts as not hidden', () {
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          installBy: farDeadline,
          laterRequestId: 'req-1',
          laterAt: now.add(const Duration(minutes: 1)),
        ),
        isTrue,
      );
    });

    test('works when installBy is null and returns false for empty requestId', () {
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(hours: 2)),
        ),
        isFalse,
      );
      expect(
        requestNoticeVisible(
          requestId: 'req-1',
          now: now,
          laterRequestId: 'req-1',
          laterAt: now.subtract(const Duration(hours: 4)),
        ),
        isTrue,
      );
      expect(requestNoticeVisible(requestId: '', now: now), isFalse);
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

  testWidgets('request on non-installable platform shows Download and Later without deadline, ignoring dismiss', (
    t,
  ) async {
    final now = DateTime.utc(2026, 12, 24, 12, 0);
    SharedPreferences.setMockInitialValues({dismissedUpdateVersionKey: '1.2.0'});
    final engine = _UpdateFakeEngine(
      update: const ClientUpdate(
        version: '1.2.0',
        releaseUrl: 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
        request: ClientUpdateRequest(id: 'req-1', postponeHours: 24),
      ),
      state: UpdateState(
        phase: 'unsupported',
        request: UpdateRequestState(id: 'req-1', installBy: now.add(const Duration(hours: 10))),
      ),
    );
    await _pumpHome(t, engine: engine, currentVersion: '1.1.0', clock: () => now, scopeKey: UniqueKey());

    expect(find.byKey(const ValueKey('update_notice_card')), findsOneWidget);
    expect(find.text('Your administrator requested an update to OpenSASE 1.2.0'), findsOneWidget);
    expect(find.byKey(const Key('update_request_deadline')), findsNothing);
    expect(find.byKey(const Key('update_install')), findsNothing);
    expect(find.text('Download'), findsOneWidget);
    expect(find.text('Later'), findsOneWidget);
    expect(find.text('Dismiss'), findsNothing);

    await t.tap(find.byKey(const Key('update_download')));
    await t.pumpAndSettle();
    expect(engine.lastOpenedUrl, 'https://github.com/yuky2020/opensase/releases/tag/v1.2.0');

    await t.tap(find.byKey(const Key('update_later')));
    await t.pumpAndSettle();
    expect(find.byKey(const ValueKey('update_notice_card')), findsNothing);
  });
}
