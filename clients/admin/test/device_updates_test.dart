import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_api.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/l10n/app_localizations_en.dart';
import 'package:opensase_admin/src/l10n/app_localizations_it.dart';
import 'package:opensase_admin/src/ui/client_updates_section.dart';
import 'package:opensase_admin/src/ui/device_updates.dart';
import 'package:opensase_admin/src/ui/infra_screens.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pumpScreen(
  WidgetTester t,
  FakeControlPlane cp,
  Widget screen, {
  Size size = const Size(2000, 1200),
  Duration? refreshPeriod,
  bool overrideRefreshPeriod = true,
}) async {
  t.view.physicalSize = size;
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
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 12, 24, 15)),
        if (overrideRefreshPeriod) deviceUpdatesRefreshPeriodProvider.overrideWithValue(refreshPeriod),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

Map<String, Object?> _deviceJson(String id, {String? name, String platform = 'linux', bool revoked = false}) => {
  'id': id,
  'userId': 'u1',
  'name': name ?? 'Device $id',
  'platform': platform,
  'revoked': revoked,
  'createdAt': '2026-12-20T10:00:00Z',
};

void main() {
  group('describeDeviceUpdate table', () {
    final en = AppLocalizationsEn();
    final it = AppLocalizationsIt();
    final deadline = DateTime.utc(2026, 12, 25, 15, 10);
    String fmt(DateTime dt) => '25 Dec, 15:10';

    PendingClientUpdate req([String id = 'req-1']) => PendingClientUpdate(id: id, version: '1.4.0');

    final cases = <({String name, bool revoked, ClientUpdateDevice? update, String want, bool isDash, bool isError})>[
      (
        name: 'revoked beats open request and status',
        revoked: true,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          upToDate: false,
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'waiting', installBy: deadline, canInstall: true),
        ),
        want: '—',
        isDash: true,
        isError: false,
      ),
      (name: 'no data returns dash', revoked: false, update: null, want: '—', isDash: true, isError: false),
      (
        name: 'open request waiting with installBy',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'waiting', installBy: deadline, canInstall: true),
        ),
        want: 'Installs by 25 Dec, 15:10',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request waiting without installBy',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'waiting', canInstall: true),
        ),
        want: 'Waiting for the user',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request downloading',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'downloading', canInstall: true),
        ),
        want: 'Updating…',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request verifying',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'verifying', canInstall: true),
        ),
        want: 'Updating…',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request installing',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'installing', canInstall: true),
        ),
        want: 'Updating…',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request failed with error',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(
            requestId: 'req-1',
            phase: 'failed',
            error: 'package manager busy',
            canInstall: true,
          ),
        ),
        want: 'Failed: package manager busy',
        isDash: false,
        isError: true,
      ),
      (
        name: 'open request failed without error',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'failed', error: '   ', canInstall: true),
        ),
        want: 'Failed',
        isDash: false,
        isError: true,
      ),
      (
        name: 'open request with status for another request and canInstall true',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req('req-2'),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'failed', error: 'old', canInstall: true),
        ),
        want: 'Requested',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request with status for another request and canInstall false',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req('req-2'),
          status: ClientUpdateStatus(requestId: '', phase: 'idle', canInstall: false),
        ),
        want: 'Update by hand',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request with no status and known client version',
        revoked: false,
        update: ClientUpdateDevice(deviceId: 'd1', clientVersion: '1.3.0', request: req()),
        want: 'Update by hand',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request with no status and unknown client version',
        revoked: false,
        update: ClientUpdateDevice(deviceId: 'd1', clientVersion: '', request: req()),
        want: 'Requested',
        isDash: false,
        isError: false,
      ),
      (
        name: 'open request checked before upToDate',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.4.0',
          upToDate: true,
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'installing', canInstall: true),
        ),
        want: 'Updating…',
        isDash: false,
        isError: false,
      ),
      (
        name: 'up to date without open request',
        revoked: false,
        update: ClientUpdateDevice(deviceId: 'd1', clientVersion: '1.4.0', upToDate: true),
        want: 'Up to date',
        isDash: false,
        isError: false,
      ),
      (
        name: 'no client version is unknown',
        revoked: false,
        update: ClientUpdateDevice(deviceId: 'd1', clientVersion: '', upToDate: false),
        want: 'Unknown',
        isDash: false,
        isError: false,
      ),
      (
        name: 'known version without status is update by hand',
        revoked: false,
        update: ClientUpdateDevice(deviceId: 'd1', clientVersion: '1.3.0', upToDate: false),
        want: 'Update by hand',
        isDash: false,
        isError: false,
      ),
      (
        name: 'known version with canInstall false is update by hand',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          upToDate: false,
          status: ClientUpdateStatus(phase: 'idle', canInstall: false),
        ),
        want: 'Update by hand',
        isDash: false,
        isError: false,
      ),
      (
        name: 'known version with canInstall true is update available',
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          upToDate: false,
          status: ClientUpdateStatus(phase: 'idle', canInstall: true),
        ),
        want: 'Update available',
        isDash: false,
        isError: false,
      ),
    ];

    for (final c in cases) {
      test(c.name, () {
        final got = describeDeviceUpdate(revoked: c.revoked, update: c.update, l10n: en, formatDeadline: fmt);
        expect(got.text, c.want);
        expect(got.isDash, c.isDash);
        expect(got.isError, c.isError);
      });
    }

    test('Italian translations for update states', () {
      final d = describeDeviceUpdate(
        revoked: false,
        update: ClientUpdateDevice(
          deviceId: 'd1',
          clientVersion: '1.3.0',
          request: req(),
          status: ClientUpdateStatus(requestId: 'req-1', phase: 'waiting', installBy: deadline, canInstall: true),
        ),
        l10n: it,
        formatDeadline: fmt,
      );
      expect(d.text, 'Si installa entro 25 Dec, 15:10');
      expect(
        describeDeviceUpdate(
          revoked: false,
          update: ClientUpdateDevice(deviceId: 'd1', clientVersion: '1.3.0'),
          l10n: it,
          formatDeadline: fmt,
        ).text,
        'Aggiorna a mano',
      );
    });
  });

  group('API parsing and batching', () {
    test('lenient parsing never throws on missing or odd values', () async {
      final d = ClientUpdateDevice.fromJson({
        'deviceId': 42,
        'clientVersion': true,
        'upToDate': 'yes',
        'request': 'not-a-map',
        'status': 123,
      });
      expect(d.deviceId, '');
      expect(d.clientVersion, '');
      expect(d.upToDate, isFalse);
      expect(d.request, isNull);
      expect(d.status, isNull);

      final d2 = ClientUpdateDevice.fromJson({
        'deviceId': 'd2',
        'request': {'id': 9, 'version': null, 'createdAt': 'not-a-date', 'expiresAt': '0001-01-01T00:00:00Z'},
        'status': {
          'requestId': ['x'],
          'phase': 5,
          'error': false,
          'canInstall': 'true',
          'installBy': 'bad-date',
          'reportedAt': 99,
        },
      });
      expect(d2.deviceId, 'd2');
      expect(d2.request, isNotNull);
      expect(d2.request!.id, '');
      expect(d2.request!.createdAt, isNull);
      expect(d2.request!.expiresAt, isNull);
      expect(d2.status, isNotNull);
      expect(d2.status!.canInstall, isFalse);
      expect(d2.status!.installBy, isNull);

      final res = ClientUpdateRequestResult.fromJson({
        'version': 140,
        'requested': ['d1', 2, null, 'd2'],
        'upToDate': 'not-a-list',
      });
      expect(res.version, '');
      expect(res.requested, ['d1', 'd2']);
      expect(res.upToDate, isEmpty);

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/client-updates/devices', [
          'odd-entry',
          {'deviceId': 'd1', 'clientVersion': '1.4.0', 'upToDate': true},
        ]);
      final api = AdminApi(token: 'good-token', client: cp.client, base: Uri.parse('https://cp.test:9443/admin/'));
      final list = await api.listClientUpdateDevices('acme');
      expect(list, hasLength(1));
      expect(list.single.deviceId, 'd1');
    });

    test('requestClientUpdates sends more than 500 devices in two sequential calls and adds results', () async {
      final bodies = <Map<String, dynamic>>[];
      var inFlight = 0;
      var maxInFlight = 0;
      final client = MockClient((req) async {
        expect(req.method, 'POST');
        expect(req.url.path, '/v1/admin/tenants/acme/client-updates/requests');
        inFlight++;
        if (inFlight > maxInFlight) maxInFlight = inFlight;
        await Future<void>.delayed(Duration.zero);
        final body = jsonDecode(req.body) as Map<String, dynamic>;
        bodies.add(body);
        final ids = (body['deviceIds'] as List).cast<String>();
        inFlight--;
        return http.Response(
          jsonEncode({
            'version': '1.4.0',
            'requested': ids.sublist(0, ids.length - 1),
            'upToDate': [ids.last],
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      });

      final api = AdminApi(token: 'good-token', client: client, base: Uri.parse('https://cp.test:9443/admin/'));
      final allIds = [for (var i = 0; i < 503; i++) 'dev-$i'];
      final result = await api.requestClientUpdates('acme', allIds, '1.4.0');

      expect(bodies, hasLength(2));
      expect(maxInFlight, 1);
      expect((bodies[0]['deviceIds'] as List), hasLength(500));
      expect((bodies[1]['deviceIds'] as List), hasLength(3));
      expect(bodies[0]['version'], '1.4.0');
      expect(bodies[1]['version'], '1.4.0');
      expect(result.version, '1.4.0');
      expect(result.requested, hasLength(501));
      expect(result.upToDate, ['dev-499', 'dev-502']);
    });
  });

  group('domainPatternMatches', () {
    final cases = <({String pattern, String host, bool want})>[
      (pattern: 'github.com', host: 'github.com', want: true),
      (pattern: 'GITHUB.COM.', host: 'github.com', want: true),
      (pattern: '*.github.com', host: 'github.com', want: true),
      (pattern: '*.github.com.', host: 'github.com', want: true),
      (pattern: '*.github.com', host: 'releases.github.com', want: true),
      (pattern: '*.com', host: 'github.com', want: true),
      (pattern: 'com', host: 'github.com', want: false),
      (pattern: 'sub.github.com', host: 'github.com', want: false),
      (pattern: '*.sub.github.com', host: 'github.com', want: false),
      (pattern: 'mygithub.com', host: 'github.com', want: false),
      (pattern: '*.mygithub.com', host: 'github.com', want: false),
      (pattern: '*.*.github.com', host: 'github.com', want: false),
      (pattern: 'github.com..', host: 'github.com', want: false),
      (pattern: '*', host: 'github.com', want: false),
      (pattern: '', host: 'github.com', want: false),
    ];

    for (final c in cases) {
      test('"${c.pattern}" vs "${c.host}" -> ${c.want}', () {
        expect(domainPatternMatches(c.pattern, c.host), c.want);
      });
    }
  });

  group('DevicesScreen roles and 404 fallback', () {
    FakeControlPlane baseCp(Map<String, Object?> whoami) => FakeControlPlane()
      ..json('GET /v1/admin/whoami', whoami)
      ..json('GET /v1/admin/tenants/acme/devices', [
        _deviceJson('d-avail', name: 'pc-anna', platform: 'windows'),
        _deviceJson('d-uptodate', name: 'pixel-luca', platform: 'android'),
        _deviceJson('d-revoked', name: 'old-phone', platform: 'android', revoked: true),
        _deviceJson('d-open', name: 'srv-build', platform: 'linux'),
      ])
      ..json('GET /v1/admin/tenants/acme/client-updates/devices', [
        {
          'deviceId': 'd-avail',
          'clientVersion': '1.3.0',
          'upToDate': false,
          'status': {'phase': 'idle', 'canInstall': true},
        },
        {'deviceId': 'd-uptodate', 'clientVersion': '1.4.0', 'upToDate': true},
        {
          'deviceId': 'd-open',
          'clientVersion': '1.3.0',
          'upToDate': false,
          'request': {'id': 'req-1', 'version': '1.4.0'},
          'status': {'requestId': 'req-1', 'phase': 'waiting', 'canInstall': true},
        },
      ]);

    testWidgets('tenant admin sees checkboxes only for non-revoked non-up-to-date rows and reads updates once', (
      t,
    ) async {
      final cp = baseCp({'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't1', 'tenantRole': 'admin'});

      await _pumpScreen(t, cp, const DevicesScreen());

      // Exactly one request for the tenant's device updates.
      expect(cp.requests.where((r) => r.url.path == '/v1/admin/tenants/acme/client-updates/devices'), hasLength(1));

      expect(find.byKey(const Key('device_version_d-avail')), findsOneWidget);
      expect(find.text('1.3.0'), findsNWidgets(2));
      expect(find.text('1.4.0'), findsOneWidget);
      expect(find.text('Update available'), findsOneWidget);
      expect(find.text('Up to date'), findsOneWidget);
      expect(find.text('Waiting for the user'), findsOneWidget);
      expect(t.widget<Text>(find.byKey(const Key('device_version_d-revoked'))).data, '—');
      expect(t.widget<Text>(find.byKey(const Key('device_update_d-revoked'))).data, '—');

      // Checkboxes only on non-revoked and not up-to-date rows.
      expect(find.byKey(const Key('device_select_d-avail')), findsOneWidget);
      expect(find.byKey(const Key('device_select_d-open')), findsOneWidget);
      expect(find.byKey(const Key('device_select_d-uptodate')), findsNothing);
      expect(find.byKey(const Key('device_select_d-revoked')), findsNothing);

      // Update selected button starts disabled at 0.
      final btn = t.widget<FilledButton>(find.byKey(const Key('devices_update_selected')));
      expect(btn.onPressed, isNull);
      expect(find.text('Update selected (0)'), findsOneWidget);
      expect(find.byKey(const Key('devices_select_all_shown')), findsOneWidget);
      expect(find.byKey(const Key('devices_filter_not_up_to_date')), findsOneWidget);
      expect(find.byKey(const Key('device_cancel_update_d-open')), findsOneWidget);
      expect(find.byKey(const Key('device_cancel_update_d-avail')), findsNothing);
    });

    testWidgets('viewer and policy-editor see versions and statuses but cannot select or cancel', (t) async {
      for (final role in ['viewer', 'policy-editor']) {
        final cp = baseCp({'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': role});

        await _pumpScreen(t, cp, const DevicesScreen());

        expect(find.text('Update available'), findsOneWidget);
        expect(find.text('Up to date'), findsOneWidget);
        expect(find.byKey(const Key('devices_filter_not_up_to_date')), findsOneWidget);

        expect(find.byKey(const Key('device_select_d-avail')), findsNothing);
        expect(find.byKey(const Key('devices_update_selected')), findsNothing);
        expect(find.byKey(const Key('devices_select_all_shown')), findsNothing);
        expect(find.byKey(const Key('device_cancel_update_d-open')), findsNothing);
      }
    });

    testWidgets('404 on updates endpoint falls back to dashes and hides selection', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [_deviceJson('d1', name: 'pc-anna', platform: 'windows')]);
      // No /client-updates/devices route registered -> FakeControlPlane answers 404.

      await _pumpScreen(t, cp, const DevicesScreen());

      expect(find.text('pc-anna'), findsOneWidget);
      expect(t.widget<Text>(find.byKey(const Key('device_version_d1'))).data, '—');
      expect(t.widget<Text>(find.byKey(const Key('device_update_d1'))).data, '—');
      expect(find.byKey(const Key('device_select_d1')), findsNothing);
      expect(find.byKey(const Key('devices_update_selected')), findsNothing);
      expect(find.byKey(const Key('devices_select_all_shown')), findsNothing);
      expect(find.byKey(const Key('devices_filter_not_up_to_date')), findsNothing);
    });

    testWidgets('a failed refresh keeps the last state and the selection', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [_deviceJson('d1', name: 'pc-anna', platform: 'windows')])
        ..json('GET /v1/admin/tenants/acme/client-updates/devices', [
          {'deviceId': 'd1', 'clientVersion': '1.3.0', 'upToDate': false},
        ]);
      await _pumpScreen(t, cp, const DevicesScreen());
      await t.tap(find.byKey(const Key('device_select_d1')));
      await t.pumpAndSettle();

      cp.json('GET /v1/admin/tenants/acme/client-updates/devices', {'error': 'busy'}, status: 503);
      await t.tap(find.byKey(const Key('devices_refresh')));
      await t.pumpAndSettle();
      expect(t.widget<Text>(find.byKey(const Key('device_version_d1'))).data, '1.3.0');
      expect(find.text('Update selected (1)'), findsOneWidget);
    });
  });

  group('selection across pages, search, filter and refresh', () {
    testWidgets('selection survives paging, search and refresh, and drops disappeared devices', (t) async {
      var devices = [
        for (var i = 0; i < 60; i++)
          _deviceJson(
            'dev-${i.toString().padLeft(3, '0')}',
            name: i == 55 ? 'Zebra Box' : 'Host ${i.toString().padLeft(3, '0')}',
            platform: 'linux',
          ),
        _deviceJson('dev-ok', name: 'Updated Box', platform: 'linux'),
      ];
      var updates = [
        for (var i = 0; i < 60; i++)
          {
            'deviceId': 'dev-${i.toString().padLeft(3, '0')}',
            'clientVersion': '1.3.0',
            'upToDate': false,
            'status': {'phase': 'idle', 'canInstall': true},
          },
        {'deviceId': 'dev-ok', 'clientVersion': '1.4.0', 'upToDate': true},
      ];

      final cp = FakeControlPlane()..json('GET /v1/admin/whoami', {'role': 'super'});
      cp.routes['GET /v1/admin/tenants/acme/devices'] = (_) =>
          http.Response(jsonEncode(devices), 200, headers: {'content-type': 'application/json'});
      cp.routes['GET /v1/admin/tenants/acme/client-updates/devices'] = (_) =>
          http.Response(jsonEncode(updates), 200, headers: {'content-type': 'application/json'});

      await _pumpScreen(t, cp, const DevicesScreen());

      // Select dev-000 on page 1.
      await t.tap(find.byKey(const Key('device_select_dev-000')));
      await t.pumpAndSettle();
      expect(find.text('Update selected (1)'), findsOneWidget);

      // Go to page 2 and select dev-055 (Zebra Box).
      await t.tap(find.byKey(const ValueKey('devices_next_page')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('device_select_dev-055')));
      await t.pumpAndSettle();
      expect(find.text('Update selected (2)'), findsOneWidget);

      // Search for Zebra: dev-000 is hidden, but both remain selected.
      await t.enterText(find.byKey(const ValueKey('devices_search')), 'Zebra');
      await t.pumpAndSettle();
      expect(find.text('Zebra Box'), findsOneWidget);
      expect(find.text('Update selected (2)'), findsOneWidget);

      // Clear search and toggle "Not up to date" filter: Updated Box disappears from the list.
      await t.enterText(find.byKey(const ValueKey('devices_search')), '');
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('devices_filter_not_up_to_date')));
      await t.pumpAndSettle();
      expect(find.text('1-50 of 60'), findsOneWidget);

      // Refresh with dev-000 removed: dev-055 stays selected, dev-000 is dropped.
      devices = devices.where((d) => d['id'] != 'dev-000').toList();
      updates = updates.where((u) => u['deviceId'] != 'dev-000').toList();
      await t.tap(find.byKey(const Key('devices_refresh')));
      await t.pumpAndSettle();
      expect(find.text('Update selected (1)'), findsOneWidget);

      // Select all shown by the filter picks all 59 remaining selectable devices across both pages.
      await t.tap(find.byKey(const Key('devices_select_all_shown')));
      await t.pumpAndSettle();
      expect(find.text('Update selected (59)'), findsOneWidget);

      // Clear selection, search for a subset, and select only what the search shows.
      await t.tap(find.byKey(const Key('devices_clear_selection')));
      await t.pumpAndSettle();
      expect(find.text('Update selected (0)'), findsOneWidget);

      await t.enterText(find.byKey(const ValueKey('devices_search')), 'Host 00');
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('devices_select_all_shown')));
      await t.pumpAndSettle();
      // dev-000 was removed, so Host 001..Host 009 are 9 devices.
      expect(find.text('Update selected (9)'), findsOneWidget);
    });
  });

  group('confirmation dialog, validation, sending state and >500 batching', () {
    testWidgets('dialog validates version, shows by-hand count and user notice, disables while sending and reloads', (
      t,
    ) async {
      final postCompleter = Completer<http.Response>();
      Map<String, dynamic>? sentBody;
      var updateReads = 0;

      final client = MockClient((req) async {
        final key = '${req.method} ${req.url.path}';
        if (key == 'GET /v1/admin/tenants') {
          return http.Response(
            jsonEncode([
              {'id': 'acme', 'name': 'Acme'},
            ]),
            200,
          );
        }
        if (key == 'GET /v1/admin/whoami') {
          return http.Response(jsonEncode({'role': 'super'}), 200);
        }
        if (key == 'GET /v1/admin/tenants/acme/devices') {
          return http.Response(
            jsonEncode([
              _deviceJson('d1', name: 'pc-anna', platform: 'windows'),
              _deviceJson('d2', name: 'old-laptop', platform: 'linux'),
            ]),
            200,
          );
        }
        if (key == 'GET /v1/admin/tenants/acme/client-updates/devices') {
          updateReads++;
          return http.Response(
            jsonEncode([
              {
                'deviceId': 'd1',
                'clientVersion': '1.3.0',
                'upToDate': false,
                'status': {'phase': 'idle', 'canInstall': true},
              },
              {'deviceId': 'd2', 'clientVersion': '1.3.0', 'upToDate': false},
            ]),
            200,
          );
        }
        if (key == 'GET /v1/admin/tenants/acme/client-updates') {
          return http.Response(
            jsonEncode({'recommendedVersion': '', 'autoUpdate': 'off', 'effectiveVersion': '1.4.0'}),
            200,
          );
        }
        if (key == 'POST /v1/admin/tenants/acme/client-updates/requests') {
          sentBody = jsonDecode(req.body) as Map<String, dynamic>;
          return postCompleter.future;
        }
        return http.Response(jsonEncode({'error': 'not found'}), 404);
      });

      t.view.physicalSize = const Size(2000, 1200);
      t.view.devicePixelRatio = 1;
      addTearDown(t.view.reset);

      await t.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            httpClientProvider.overrideWithValue(client),
            apiBaseProvider.overrideWithValue(Uri.parse('https://cp.test:9443/admin/')),
            tabStorageProvider.overrideWithValue(MemoryStore()),
            persistentStorageProvider.overrideWithValue(MemoryStore()),
            sessionProvider.overrideWith(_SignedIn.new),
            deviceUpdatesRefreshPeriodProvider.overrideWithValue(null),
          ],
          child: testApp(const DevicesScreen()),
        ),
      );
      await t.pumpAndSettle();
      expect(updateReads, 1);

      await t.tap(find.byKey(const Key('device_select_d1')));
      await t.tap(find.byKey(const Key('device_select_d2')));
      await t.pumpAndSettle();

      await t.tap(find.byKey(const Key('devices_update_selected')));
      await t.pumpAndSettle();

      expect(find.byKey(const Key('update_dialog')), findsOneWidget);
      expect(t.widget<TextField>(find.byKey(const Key('update_dialog_version'))).controller!.text, '1.4.0');
      expect(find.text('2 devices selected.'), findsOneWidget);
      expect(find.text('1 device must be updated by hand.'), findsOneWidget);
      expect(find.textContaining('24 hours'), findsOneWidget);
      expect(find.textContaining('Android users must tap Update now'), findsOneWidget);

      // Invalid version shows error and disables confirm.
      await t.enterText(find.byKey(const Key('update_dialog_version')), 'v1.4.0');
      await t.pump();
      expect(find.text('Enter a valid version (e.g. 1.2.0) or leave empty'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('update_dialog_confirm'))).onPressed, isNull);

      // Empty version is valid and means the effective version.
      await t.enterText(find.byKey(const Key('update_dialog_version')), '');
      await t.pump();
      expect(t.widget<FilledButton>(find.byKey(const Key('update_dialog_confirm'))).onPressed, isNotNull);

      // Confirm button is disabled while sending.
      await t.tap(find.byKey(const Key('update_dialog_confirm')));
      await t.pump();
      expect(t.widget<FilledButton>(find.byKey(const Key('update_dialog_confirm'))).onPressed, isNull);
      expect(t.widget<TextButton>(find.byKey(const Key('update_dialog_cancel'))).onPressed, isNull);

      postCompleter.complete(
        http.Response(
          jsonEncode({
            'version': '1.4.0',
            'requested': ['d1'],
            'upToDate': ['d2'],
          }),
          200,
          headers: {'content-type': 'application/json'},
        ),
      );
      await t.pumpAndSettle();

      expect(sentBody, {
        'deviceIds': ['d1', 'd2'],
      });
      expect(find.byKey(const Key('update_dialog')), findsNothing);
      expect(find.text('Update requested: 1. Already up to date: 1.'), findsOneWidget);
      expect(updateReads, 2);
    });
  });

  group('cancel update and untrusted error text', () {
    testWidgets('cancel update asks confirmation and sends DELETE only when confirmed', (t) async {
      var hasRequest = true;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [_deviceJson('d1', name: 'pc-anna', platform: 'windows')]);
      cp.routes['GET /v1/admin/tenants/acme/client-updates/devices'] = (_) => http.Response(
        jsonEncode([
          {
            'deviceId': 'd1',
            'clientVersion': '1.3.0',
            'upToDate': false,
            if (hasRequest) 'request': {'id': 'req-42', 'version': '1.4.0'},
            'status': {'requestId': 'req-42', 'phase': 'waiting', 'canInstall': true},
          },
        ]),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['DELETE /v1/admin/tenants/acme/client-updates/requests/req-42'] = (_) {
        hasRequest = false;
        return http204();
      };

      await _pumpScreen(t, cp, const DevicesScreen());

      await t.ensureVisible(find.byKey(const Key('device_cancel_update_d1')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('device_cancel_update_d1')));
      await t.pumpAndSettle();

      expect(find.byKey(const Key('cancel_update_dialog')), findsOneWidget);
      expect(find.textContaining('An installation that already started goes on.'), findsOneWidget);

      // Dismiss sends nothing.
      await t.tap(find.byKey(const Key('cancel_update_dismiss')));
      await t.pumpAndSettle();
      expect(cp.requests.where((r) => r.method == 'DELETE'), isEmpty);

      // Confirm sends DELETE and reloads.
      await t.tap(find.byKey(const Key('device_cancel_update_d1')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('cancel_update_confirm')));
      await t.pumpAndSettle();

      expect(
        cp.requests.where(
          (r) => r.method == 'DELETE' && r.url.path == '/v1/admin/tenants/acme/client-updates/requests/req-42',
        ),
        hasLength(1),
      );
      expect(find.text('Update request cancelled'), findsOneWidget);
      expect(find.byKey(const Key('device_cancel_update_d1')), findsNothing);
    });

    testWidgets('untrusted error renders as plain single-line ellipsis Text with full Tooltip', (t) async {
      const rawError = '<script>alert(1)</script> **bold** package manager lock held by unattended-upgrades';
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [_deviceJson('d1', name: 'srv-build', platform: 'linux')])
        ..json('GET /v1/admin/tenants/acme/client-updates/devices', [
          {
            'deviceId': 'd1',
            'clientVersion': '1.3.0',
            'upToDate': false,
            'request': {'id': 'req-err', 'version': '1.4.0'},
            'status': {'requestId': 'req-err', 'phase': 'failed', 'error': rawError, 'canInstall': true},
          },
        ]);

      await _pumpScreen(t, cp, const DevicesScreen());

      final textWidget = t.widget<Text>(find.byKey(const Key('device_update_d1')));
      expect(textWidget.data, 'Failed: $rawError');
      expect(textWidget.maxLines, 1);
      expect(textWidget.overflow, TextOverflow.ellipsis);

      final tooltip = t.widget<Tooltip>(find.byKey(const Key('device_update_tooltip_d1')));
      expect(tooltip.message, 'Failed: $rawError');
    });
  });

  group('30-second refresh timer', () {
    testWidgets('refreshes every 30s while open and visible, pauses when hidden and stops on dispose', (t) async {
      addTearDown(() => t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed));

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/devices', [_deviceJson('d1', name: 'pc-anna', platform: 'windows')])
        ..json('GET /v1/admin/tenants/acme/client-updates/devices', [
          {
            'deviceId': 'd1',
            'clientVersion': '1.3.0',
            'upToDate': false,
            'request': {'id': 'req-1', 'version': '1.4.0'},
            'status': {'requestId': 'req-1', 'phase': 'downloading', 'canInstall': true},
          },
        ]);

      await _pumpScreen(t, cp, const DevicesScreen(), overrideRefreshPeriod: false);

      int count() => cp.requests.where((r) => r.url.path == '/v1/admin/tenants/acme/client-updates/devices').length;
      expect(count(), 1);

      await t.pump(const Duration(seconds: 30));
      await t.pump(const Duration(milliseconds: 50));
      expect(count(), 2);

      // Hidden tab pauses refresh.
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await t.pump();
      await t.pump(const Duration(seconds: 60));
      await t.pump(const Duration(milliseconds: 50));
      expect(count(), 2);

      // Resuming starts refreshing again.
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await t.pump();
      await t.pump(const Duration(seconds: 30));
      await t.pump(const Duration(milliseconds: 50));
      expect(count(), 3);

      // Dispose stops the timer.
      await t.pumpWidget(const SizedBox.shrink());
      await t.pump();
      await t.pump(const Duration(seconds: 60));
      await t.pump(const Duration(milliseconds: 50));
      expect(count(), 3);
    });
  });

  group('Settings copy, 360 px width and PolicyScreen warning', () {
    testWidgets('ClientUpdatesSection labels mention Windows and Linux', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/client-updates', {
          'recommendedVersion': '',
          'autoUpdate': '02:00-04:00',
          'effectiveVersion': '1.4.0',
        });

      await _pumpScreen(
        t,
        cp,
        const SingleChildScrollView(child: ClientUpdatesSection(tenant: 'acme')),
        size: const Size(360, 800),
      );

      expect(find.text('Automatic updates (Windows and Linux)'), findsOneWidget);
      expect(find.textContaining('Windows and Linux devices'), findsOneWidget);
      expect(t.takeException(), isNull);
    });

    testWidgets('DevicesScreen and dialogs render at 360 px width without overflow', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/client-updates', {
          'recommendedVersion': '',
          'autoUpdate': 'off',
          'effectiveVersion': '1.4.0',
        })
        ..json('GET /v1/admin/tenants/acme/devices', [_deviceJson('d1', name: 'pc-anna', platform: 'windows')])
        ..json('GET /v1/admin/tenants/acme/client-updates/devices', [
          {
            'deviceId': 'd1',
            'clientVersion': '1.3.0',
            'upToDate': false,
            'request': {'id': 'req-1', 'version': '1.4.0'},
            'status': {'requestId': 'req-1', 'phase': 'failed', 'error': 'very long error message ' * 5},
          },
        ]);

      await _pumpScreen(t, cp, const DevicesScreen(), size: const Size(360, 800));
      expect(t.takeException(), isNull);

      await t.tap(find.byKey(const Key('device_select_d1')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('devices_update_selected')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('update_dialog')), findsOneWidget);
      expect(t.takeException(), isNull);

      await t.tap(find.byKey(const Key('update_dialog_cancel')));
      await t.pumpAndSettle();
      expect(t.takeException(), isNull);

      await t.ensureVisible(find.byKey(const Key('device_cancel_update_d1')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('device_cancel_update_d1')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('cancel_update_dialog')), findsOneWidget);
      expect(t.takeException(), isNull);

      await t.tap(find.byKey(const Key('cancel_update_dismiss')));
      await t.pumpAndSettle();
      expect(t.takeException(), isNull);
    });

    testWidgets(
      'PolicyScreen shows remediation warning when minClientVersion is set without github.com and still saves',
      (t) async {
        http.Request? putReq;
        final cp = FakeControlPlane()..json('GET /v1/admin/whoami', {'role': 'super'});
        cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) => http.Response(
          jsonEncode({
            'defaultAction': 'allow',
            'allowUserRules': false,
            'lockdown': false,
            'rules': <dynamic>[],
            'apps': <String, dynamic>{},
            'dns': {'blockResponse': 'nxdomain', 'blocklists': <dynamic>[]},
            'posture': {'minClientVersion': '', 'remediationDomains': <String>[]},
          }),
          200,
          headers: {'content-type': 'application/json', 'etag': '"v1"'},
        );
        cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
          putReq = r;
          return http204(headers: {'etag': '"v2"'});
        };

        await _pumpScreen(t, cp, const PolicyScreen(), size: const Size(1600, 6000));

        // Empty minClientVersion -> warning hidden.
        expect(find.byKey(const Key('posture_min_client_version_warning')), findsNothing);

        // Set minClientVersion without github.com -> warning shown.
        await t.enterText(find.byKey(const ValueKey('posture_min_client_version')), '1.4.0');
        await t.pumpAndSettle();
        expect(find.byKey(const Key('posture_min_client_version_warning')), findsOneWidget);
        expect(find.textContaining('github.com, *.githubusercontent.com and *.sigstore.dev'), findsOneWidget);

        // Unrelated or non-matching domains still show the warning.
        await t.enterText(find.byKey(const ValueKey('remediation_domain_input')), 'sub.github.com');
        await t.tap(find.byKey(const ValueKey('remediation_domain_add')));
        await t.pumpAndSettle();
        expect(find.byKey(const Key('posture_min_client_version_warning')), findsOneWidget);

        // Warning is advice only and does not block saving.
        await t.tap(find.byKey(const Key('policy_save')));
        await t.pumpAndSettle();
        expect(putReq, isNotNull);

        // Adding exact github.com hides the warning.
        await t.enterText(find.byKey(const ValueKey('remediation_domain_input')), 'github.com');
        await t.tap(find.byKey(const ValueKey('remediation_domain_add')));
        await t.pumpAndSettle();
        expect(find.byKey(const Key('posture_min_client_version_warning')), findsNothing);

        // Removing github.com brings the warning back.
        await t.tap(
          find.descendant(of: find.byKey(const ValueKey('remediation_chip_github.com')), matching: find.byType(Icon)),
        );
        await t.pumpAndSettle();
        expect(find.byKey(const Key('posture_min_client_version_warning')), findsOneWidget);

        // Adding *.github.com covers github.com and hides the warning.
        await t.enterText(find.byKey(const ValueKey('remediation_domain_input')), '*.github.com');
        await t.tap(find.byKey(const ValueKey('remediation_domain_add')));
        await t.pumpAndSettle();
        expect(find.byKey(const Key('posture_min_client_version_warning')), findsNothing);
      },
    );
  });
}
