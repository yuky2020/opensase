import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/infra_screens.dart';
import 'package:opensase_admin/src/ui/settings_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

final _now = DateTime.utc(2026, 12, 24, 15);

Future<void> _pumpSettings(WidgetTester t, FakeControlPlane cp, {bool expectVisible = true}) async {
  desktopView(t);
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants',
    () =>
        (_) => http.Response(
          jsonEncode([
            {'id': 'acme', 'name': 'Acme'},
          ]),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/retention',
    () =>
        (_) => http.Response(
          jsonEncode({'flowDays': 14, 'experienceDays': 0, 'defaultFlowDays': 7, 'auditDays': 365}),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/exports',
    () =>
        (_) => http.Response(jsonEncode(<Object>[]), 200, headers: {'content-type': 'application/json'}),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/client-updates',
    () =>
        (_) => http.Response(
          jsonEncode({'recommendedVersion': '', 'autoUpdate': 'off', 'effectiveVersion': '1.2.0'}),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/egress',
    () =>
        (_) => http.Response(jsonEncode({'edges': <Object>[]}), 200, headers: {'content-type': 'application/json'}),
  );
  await t.pumpWidget(
    ProviderScope(
      key: UniqueKey(),
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(const SettingsScreen()),
    ),
  );
  await t.pumpAndSettle();

  final verticalScrollable = find.byWidgetPredicate((w) => w is Scrollable && w.axisDirection == AxisDirection.down);
  if (expectVisible) {
    await t.scrollUntilVisible(find.text('Devices that were off for a long time'), 300, scrollable: verticalScrollable);
    await t.pumpAndSettle();
    await t.ensureVisible(find.byKey(const Key('device_return_save')));
    await t.pumpAndSettle();
  } else {
    await t.scrollUntilVisible(find.byKey(const Key('egress_section')), 300, scrollable: verticalScrollable);
    await t.pumpAndSettle();
  }
}

Future<void> _pumpInfra(WidgetTester t, FakeControlPlane cp, Widget screen) async {
  t.view.physicalSize = const Size(2200, 1200);
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.reset);

  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants',
    () =>
        (_) => http.Response(
          jsonEncode([
            {'id': 'acme', 'name': 'Acme'},
          ]),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  await t.pumpWidget(
    ProviderScope(
      key: UniqueKey(),
      retry: (_, _) => null,
      overrides: [
        ...overridesFor(cp),
        sessionProvider.overrideWith(_SignedIn.new),
        clockProvider.overrideWithValue(() => _now),
        deviceUpdatesRefreshPeriodProvider.overrideWithValue(null),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  group('DeviceReturnSection', () {
    testWidgets('loads window days', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/device-return', {'windowDays': 30});

      await _pumpSettings(t, cp);

      expect(find.text('Devices that were off for a long time'), findsOneWidget);
      expect(t.widget<TextField>(find.byKey(const Key('device_return_days'))).controller?.text, '30');
      expect(find.text('30 is the default. With 0 every return needs a sign-in or an administrator.'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('device_return_save'))).onPressed, isNotNull);
    });

    testWidgets('shows range error and disables save for out-of-range values', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/device-return', {'windowDays': 30});

      await _pumpSettings(t, cp);

      for (final bad in ['-1', '91', 'abc', '']) {
        await t.enterText(find.byKey(const Key('device_return_days')), bad);
        await t.pumpAndSettle();
        expect(find.text('Enter a number from 0 to 90'), findsOneWidget);
        expect(t.widget<FilledButton>(find.byKey(const Key('device_return_save'))).onPressed, isNull);
      }

      for (final good in ['0', '90']) {
        await t.enterText(find.byKey(const Key('device_return_days')), good);
        await t.pumpAndSettle();
        expect(find.text('Enter a number from 0 to 90'), findsNothing);
        expect(t.widget<FilledButton>(find.byKey(const Key('device_return_save'))).onPressed, isNotNull);
      }
    });

    testWidgets('save sends PUT JSON and shows snackbar', (t) async {
      Map<String, dynamic>? sent;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/device-return', {'windowDays': 30});
      cp.routes['PUT /v1/admin/tenants/acme/device-return'] = (r) {
        sent = jsonDecode(r.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({'windowDays': sent!['windowDays']}),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpSettings(t, cp);

      await t.enterText(find.byKey(const Key('device_return_days')), '14');
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('device_return_save')));
      await t.pumpAndSettle();

      expect(sent, {'windowDays': 14});
      expect(find.text('Return time saved'), findsOneWidget);
      expect(t.widget<TextField>(find.byKey(const Key('device_return_days'))).controller?.text, '14');
    });

    testWidgets('non-admin role is read-only', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
        ..json('GET /v1/admin/tenants/acme/device-return', {'windowDays': 30});

      await _pumpSettings(t, cp);

      expect(t.widget<TextField>(find.byKey(const Key('device_return_days'))).enabled, isFalse);
      expect(t.widget<FilledButton>(find.byKey(const Key('device_return_save'))).onPressed, isNull);
      expect(find.text('Only tenant admins can change this.'), findsOneWidget);
    });

    testWidgets('404 hides the section', (t) async {
      final cp = FakeControlPlane()..json('GET /v1/admin/whoami', {'role': 'super'});
      // No /device-return route registered -> FakeControlPlane answers 404.

      await _pumpSettings(t, cp, expectVisible: false);

      expect(find.text('Devices that were off for a long time'), findsNothing);
      expect(find.byKey(const Key('device_return_days')), findsNothing);
      expect(find.byKey(const Key('device_return_save')), findsNothing);
      expect(find.byKey(const Key('egress_section')), findsOneWidget);
    });
  });

  group('Readmit and return status chips', () {
    testWidgets('waiting device shows chip and Readmit; confirm calls POST .../readmit', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [
          {
            'id': 'd1',
            'userId': 'u1',
            'name': 'pc-anna',
            'platform': 'windows',
            'revoked': false,
            'createdAt': '2026-11-01T10:00:00Z',
            'returnAskedAt': '2026-12-24T08:00:00Z',
          },
        ])
        ..json('POST /v1/admin/tenants/acme/devices/d1/readmit', {'until': '2026-12-25T15:00:00Z'});

      await _pumpInfra(t, cp, const DevicesScreen());

      expect(find.text('Off for too long'), findsOneWidget);
      final tooltip = t.widget<Tooltip>(
        find.ancestor(of: find.text('Off for too long'), matching: find.byType(Tooltip)),
      );
      expect(tooltip.message, contains('It tried to return on '));
      expect(find.byKey(const Key('readmit_d1')), findsOneWidget);

      await t.tap(find.byKey(const Key('readmit_d1')));
      await t.pumpAndSettle();

      expect(find.text('Readmit pc-anna?'), findsOneWidget);
      expect(find.textContaining('within the next 24 hours'), findsOneWidget);
      await t.tap(find.byKey(const Key('confirm_readmit')));
      await t.pumpAndSettle();

      expect(
        cp.requests.where((r) => r.method == 'POST' && r.url.path == '/v1/admin/tenants/acme/devices/d1/readmit'),
        hasLength(1),
      );
      expect(find.text('Readmitted for 24 hours'), findsOneWidget);
      expect(
        cp.requests.where((r) => r.method == 'GET' && r.url.path == '/v1/admin/tenants/acme/devices'),
        hasLength(2),
      );
    });

    testWidgets('waiting connector shows chip instead of offline and Readmit calls POST .../readmit', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/connectors', [
          {
            'id': 'c1',
            'tenantId': 'acme',
            'name': 'dc1-a',
            'group': 'dc1',
            'revoked': false,
            'createdAt': '2026-11-01T10:00:00Z',
            'lastSeen': '2026-11-20T09:00:00Z',
            'returnAskedAt': '2026-12-24T08:00:00Z',
          },
        ])
        ..json('POST /v1/admin/tenants/acme/connectors/c1/readmit', {'until': '2026-12-25T15:00:00Z'});

      await _pumpInfra(t, cp, const ConnectorsScreen());

      expect(find.text('Off for too long'), findsOneWidget);
      expect(find.text('Offline'), findsNothing);
      expect(find.byKey(const Key('readmit_c1')), findsOneWidget);

      await t.tap(find.byKey(const Key('readmit_c1')));
      await t.pumpAndSettle();

      expect(find.text('Readmit dc1-a?'), findsOneWidget);
      await t.tap(find.byKey(const Key('confirm_readmit')));
      await t.pumpAndSettle();

      expect(
        cp.requests.where((r) => r.method == 'POST' && r.url.path == '/v1/admin/tenants/acme/connectors/c1/readmit'),
        hasLength(1),
      );
      expect(find.text('Readmitted for 24 hours'), findsOneWidget);
      expect(
        cp.requests.where((r) => r.method == 'GET' && r.url.path == '/v1/admin/tenants/acme/connectors'),
        hasLength(2),
      );
    });

    testWidgets('waiting isolation node shows chip instead of offline and Readmit calls POST .../readmit', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/isolation-nodes', [
          {
            'id': 'n1',
            'name': 'iso-1',
            'edges': ['edge-1'],
            'createdAt': '2026-11-01T10:00:00Z',
            'enrolled': true,
            'revoked': false,
            'lastSeen': '2026-11-20T09:00:00Z',
            'edgesConnected': <String>[],
            'slots': 2,
            'inUse': 0,
            'returnAskedAt': '2026-12-24T08:00:00Z',
          },
        ])
        ..json('POST /v1/admin/isolation-nodes/n1/readmit', {'until': '2026-12-25T15:00:00Z'});

      await _pumpInfra(t, cp, const IsolationNodesScreen());

      expect(find.text('Off for too long'), findsOneWidget);
      expect(find.text('Offline'), findsNothing);
      expect(find.byKey(const Key('readmit_n1')), findsOneWidget);

      await t.tap(find.byKey(const Key('readmit_n1')));
      await t.pumpAndSettle();

      expect(find.text('Readmit iso-1?'), findsOneWidget);
      await t.tap(find.byKey(const Key('confirm_readmit')));
      await t.pumpAndSettle();

      expect(
        cp.requests.where((r) => r.method == 'POST' && r.url.path == '/v1/admin/isolation-nodes/n1/readmit'),
        hasLength(1),
      );
      expect(find.text('Readmitted for 24 hours'), findsOneWidget);
      expect(cp.requests.where((r) => r.method == 'GET' && r.url.path == '/v1/admin/isolation-nodes'), hasLength(2));
    });

    testWidgets('readmitted device shows Readmitted chip and no Readmit button', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [
          {
            'id': 'd2',
            'userId': 'u1',
            'name': 'laptop-luca',
            'platform': 'linux',
            'revoked': false,
            'createdAt': '2026-11-01T10:00:00Z',
            'returnAskedAt': '2026-12-24T08:00:00Z',
            'readmittedUntil': '2026-12-25T15:00:00Z',
          },
        ]);

      await _pumpInfra(t, cp, const DevicesScreen());

      expect(find.text('Readmitted'), findsOneWidget);
      expect(find.text('Off for too long'), findsNothing);
      final tooltip = t.widget<Tooltip>(find.ancestor(of: find.text('Readmitted'), matching: find.byType(Tooltip)));
      expect(tooltip.message, contains('It can return until '));
      expect(find.byKey(const Key('readmit_d2')), findsNothing);
    });

    testWidgets('revoked device shows neither return chip nor Readmit button', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [
          {
            'id': 'd3',
            'userId': 'u1',
            'name': 'old-waiting',
            'platform': 'android',
            'revoked': true,
            'createdAt': '2026-11-01T10:00:00Z',
            'returnAskedAt': '2026-12-24T08:00:00Z',
          },
          {
            'id': 'd4',
            'userId': 'u1',
            'name': 'old-readmitted',
            'platform': 'android',
            'revoked': true,
            'createdAt': '2026-11-01T10:00:00Z',
            'returnAskedAt': '2026-12-24T08:00:00Z',
            'readmittedUntil': '2026-12-25T15:00:00Z',
          },
        ]);

      await _pumpInfra(t, cp, const DevicesScreen());

      expect(find.text('Revoked'), findsNWidgets(2));
      expect(find.text('Off for too long'), findsNothing);
      expect(find.text('Readmitted'), findsNothing);
      expect(find.byKey(const Key('readmit_d3')), findsNothing);
      expect(find.byKey(const Key('readmit_d4')), findsNothing);
    });
  });
}
