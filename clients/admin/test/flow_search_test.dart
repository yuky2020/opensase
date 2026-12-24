import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart' hide Flow;
import 'package:opensase_admin/src/api/admin_api.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/api/policy_models.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/flow_search.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/l10n/app_localizations_en.dart';
import 'package:opensase_admin/src/l10n/app_localizations_it.dart';
import 'package:opensase_admin/src/ui/activity_screen.dart';
import 'package:opensase_admin/src/ui/flow_search_widgets.dart';
import 'package:opensase_admin/src/ui/overview_screen.dart';
import 'package:opensase_admin/src/ui/security_events_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

/// Fake Control Plane that also supports asynchronous route handlers (for slow-reply tests).
class _AsyncControlPlane {
  final requests = <http.Request>[];
  final routes = <String, FutureOr<http.Response> Function(http.Request)>{};

  void json(String route, Object body, {int status = 200}) {
    routes[route] = (_) => http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});
  }

  late final client = MockClient((r) async {
    requests.add(r);
    if (r.headers['Authorization'] != 'Bearer good-token') {
      return http.Response(jsonEncode({'error': 'unauthorized'}), 401);
    }
    final h = routes['${r.method} ${r.url.path}'];
    return h == null ? http.Response(jsonEncode({'error': 'not found'}), 404) : await h(r);
  });
}

http.Response _jsonResp(Object body, {int status = 200}) =>
    http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

Map<String, Object?> _flowJson({
  String start = '2026-12-24T11:30:00Z',
  String domain = 'app.example',
  String action = 'allow',
  String layer = 'default',
  String ruleId = '',
  String where = 'edge',
  String deviceId = 'dev-1',
}) => {
  'start': start,
  'flow': {'protocol': 'tcp', 'dstIp': '93.184.216.34', 'dstPort': 443, 'domain': domain},
  'decision': {'action': action, 'ruleId': ruleId, 'layer': layer, 'log': true},
  'bytesOut': 120,
  'bytesIn': 480,
  'where': where,
  'deviceId': deviceId,
};

Future<void> _pumpScreen(
  WidgetTester t,
  _AsyncControlPlane cp,
  Widget screen, {
  DateTime Function()? clock,
  Duration? activityRefresh,
  Size size = const Size(1600, 1200),
  KeyValueStore? tab,
}) async {
  t.view.physicalSize = size;
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.reset);

  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants',
    () =>
        (_) => _jsonResp([
          {'id': 'acme', 'name': 'Acme'},
        ]),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/whoami',
    () =>
        (_) => _jsonResp({'role': 'super'}),
  );

  await t.pumpWidget(
    ProviderScope(
      key: UniqueKey(),
      retry: (_, _) => null,
      overrides: [
        httpClientProvider.overrideWithValue(cp.client),
        apiBaseProvider.overrideWithValue(Uri.parse('https://cp.test:9443/admin/')),
        tabStorageProvider.overrideWithValue(tab ?? MemoryStore()),
        persistentStorageProvider.overrideWithValue(MemoryStore()),
        sessionProvider.overrideWith(_SignedIn.new),
        activityRefreshProvider.overrideWithValue(activityRefresh),
        clockProvider.overrideWithValue(clock ?? () => DateTime.utc(2026, 12, 24, 12)),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  group('API models and parameters', () {
    test('FlowQuery equality, hashCode, and unset parameters', () async {
      final t1 = DateTime.utc(2026, 12, 24, 10, 0, 0);
      final t2 = DateTime.utc(2026, 12, 24, 11, 0, 0);
      final q1 = FlowQuery(since: t1, until: t2, device: 'd1', user: 'u1', domain: 'a.com', blocked: true, kind: 'dlp');
      final q2 = FlowQuery(
        since: t1.toLocal(),
        until: t2.toLocal(),
        device: 'd1',
        user: 'u1',
        domain: 'a.com',
        blocked: true,
        kind: 'dlp',
      );
      expect(q1, equals(q2));
      expect(q1.hashCode, equals(q2.hashCode));
      expect(q1.copyWith(blocked: null).blocked, isNull);
      expect(q1.copyWith(until: null).until, isNull);

      final seen = <http.Request>[];
      final api = AdminApi(
        token: 'tok',
        base: Uri.parse('https://cp.test/admin/'),
        client: MockClient((r) async {
          seen.add(r);
          return _jsonResp({});
        }),
      );

      // Empty query sends NO query parameters at all.
      await api.searchFlows('acme', const FlowQuery());
      await api.countFlows('acme', const FlowQuery());
      expect(seen[0].url.toString(), 'https://cp.test/v1/admin/tenants/acme/flows/search');
      expect(seen[0].url.queryParameters, isEmpty);
      expect(seen[1].url.toString(), 'https://cp.test/v1/admin/tenants/acme/flows/counts');
      expect(seen[1].url.queryParameters, isEmpty);

      // All parameters sent for search; counts omits blocked, kind and after.
      await api.searchFlows('acme', q1, after: '1700-9');
      await api.countFlows('acme', q1);
      expect(seen[2].url.queryParameters, {
        'since': '${t1.millisecondsSinceEpoch ~/ 1000}',
        'until': '${t2.millisecondsSinceEpoch ~/ 1000}',
        'device': 'd1',
        'user': 'u1',
        'domain': 'a.com',
        'blocked': 'true',
        'kind': 'dlp',
        'after': '1700-9',
      });
      expect(seen[3].url.queryParameters, {
        'since': '${t1.millisecondsSinceEpoch ~/ 1000}',
        'until': '${t2.millisecondsSinceEpoch ~/ 1000}',
        'device': 'd1',
        'user': 'u1',
        'domain': 'a.com',
      });
      expect(seen[3].url.queryParameters.containsKey('blocked'), isFalse);
      expect(seen[3].url.queryParameters.containsKey('kind'), isFalse);
      expect(seen[3].url.queryParameters.containsKey('after'), isFalse);
    });

    test('FlowPage and FlowCounts lenient parsing never throws on missing or odd values', () {
      final emptyPage = FlowPage.fromJson({});
      expect(emptyPage.records, isEmpty);
      expect(emptyPage.next, '');
      expect(emptyPage.completeFrom, isNull);

      final oddPage = FlowPage.fromJson({
        'records': [
          'bad-entry',
          {'start': 'not-a-date'},
          _flowJson(domain: 'ok.example'),
        ],
        'next': 42,
        'completeFrom': '0001-01-01T00:00:00Z',
      });
      expect(oddPage.records, hasLength(1));
      expect(oddPage.records.single.flow.domain, 'ok.example');
      expect(oddPage.next, '');
      expect(oddPage.completeFrom, isNull);

      final emptyCounts = FlowCounts.fromJson({});
      expect(emptyCounts.blocked, 0);
      expect(emptyCounts.kinds, isEmpty);
      expect(emptyCounts.completeFrom, isNull);

      final oddCounts = FlowCounts.fromJson({
        'blocked': 'many',
        'kinds': {'dlp': 3, 'bad': 'x', 'malware': 2.0},
        'completeFrom': '2026-12-20T08:00:00Z',
      });
      expect(oddCounts.blocked, 0);
      expect(oddCounts.kinds, {'dlp': 3, 'malware': 2});
      expect(oddCounts.totalSecurityEvents, 5);
      expect(oddCounts.completeFrom, DateTime.utc(2026, 12, 20, 8));
    });

    test('FlowPeriod.resolve and parseLocalDateTime', () {
      final now = DateTime.utc(2026, 12, 24, 12);
      expect(FlowPeriod.hour1.resolve(now), (since: DateTime.utc(2026, 12, 24, 11), until: null));
      expect(FlowPeriod.hours24.resolve(now), (since: DateTime.utc(2026, 12, 23, 12), until: null));
      expect(FlowPeriod.days7.resolve(now), (since: DateTime.utc(2026, 12, 17, 12), until: null));
      expect(FlowPeriod.all.resolve(now), (since: null, until: null));

      final from = DateTime(2026, 12, 20, 8, 30);
      final to = DateTime(2026, 12, 20, 18, 0);
      expect(FlowPeriod.custom(from, to).resolve(now), (since: from, until: to));

      expect(parseLocalDateTime('2026-12-20 08:30'), DateTime(2026, 12, 20, 8, 30));
      expect(parseLocalDateTime('2026-02-30 08:30'), isNull);
      expect(parseLocalDateTime('2026-12-20 25:00'), isNull);
      expect(parseLocalDateTime('bad'), isNull);
    });
  });

  group('FlowSearchController', () {
    FlowRecord rec(String domain) => FlowRecord(
      start: DateTime.utc(2026, 12, 24, 11),
      flow: Flow(protocol: 'tcp', dstIp: '1.2.3.4', dstPort: 443, domain: domain),
      decision: Decision(action: 'allow', layer: 'default'),
    );

    test('paging sends the same query and cursor; failed loadMore keeps records and retries', () async {
      final calls = <(FlowQuery, String?)>[];
      var failPage2 = true;
      final ctrl = FlowSearchController(
        fetch: (q, {after}) async {
          calls.add((q, after));
          if (after == null) {
            return FlowPage(records: [rec('p1.example')], next: 'cursor-1');
          }
          if (failPage2) {
            failPage2 = false;
            throw ApiException(500, 'db busy');
          }
          return FlowPage(records: [rec('p2.example')], next: '');
        },
      );
      addTearDown(ctrl.dispose);

      final q1 = FlowQuery(since: DateTime.utc(2026, 12, 23, 12));
      await ctrl.search(q1);
      expect(ctrl.state.records.map((r) => r.flow.domain), ['p1.example']);
      expect(ctrl.state.hasMore, isTrue);
      expect(ctrl.state.canAutoRefresh, isTrue);

      await ctrl.loadMore();
      expect(ctrl.state.records.map((r) => r.flow.domain), ['p1.example']);
      expect(ctrl.state.loadMoreError, isA<ApiException>());
      expect(ctrl.state.hasMore, isTrue);

      await ctrl.loadMore();
      expect(ctrl.state.loadMoreError, isNull);
      expect(ctrl.state.records.map((r) => r.flow.domain), ['p1.example', 'p2.example']);
      expect(ctrl.state.hasMore, isFalse);
      expect(ctrl.state.canAutoRefresh, isFalse);
      expect(calls, [(q1, null), (q1, 'cursor-1'), (q1, 'cursor-1')]);
    });

    test('slow old reply never replaces a newer search result', () async {
      final slowFirst = Completer<FlowPage>();
      final ctrl = FlowSearchController(
        fetch: (q, {after}) {
          if (q.domain == 'old.example') return slowFirst.future;
          return Future.value(FlowPage(records: [rec('new.example')]));
        },
      );
      addTearDown(ctrl.dispose);

      final first = ctrl.search(const FlowQuery(domain: 'old.example'));
      await ctrl.search(const FlowQuery(domain: 'new.example'));
      expect(ctrl.state.records.map((r) => r.flow.domain), ['new.example']);

      slowFirst.complete(FlowPage(records: [rec('stale.example')]));
      await first;
      expect(ctrl.state.records.map((r) => r.flow.domain), ['new.example']);
      expect(ctrl.state.query.domain, 'new.example');
    });

    test('failed refresh keeps existing records and stores the error', () async {
      var fail = false;
      final ctrl = FlowSearchController(
        fetch: (q, {after}) async {
          if (fail) throw ApiException(429, 'too many');
          return FlowPage(records: [rec('kept.example')], next: 'c1');
        },
      );
      addTearDown(ctrl.dispose);

      await ctrl.search(FlowQuery(since: DateTime.utc(2026, 12, 23, 12)));
      fail = true;
      await ctrl.refresh(FlowQuery(since: DateTime.utc(2026, 12, 23, 12, 5)));
      expect(ctrl.state.records.map((r) => r.flow.domain), ['kept.example']);
      expect(ctrl.state.error, isA<ApiException>());
      expect(ctrl.state.next, 'c1');
    });

    test('no state change or callback after dispose', () async {
      final pending = Completer<FlowPage>();
      var notifications = 0;
      var unauthorized = 0;
      final ctrl = FlowSearchController(fetch: (_, {after}) => pending.future, onUnauthorized: () => unauthorized++);
      ctrl.addListener(() => notifications++);

      final f = ctrl.search(const FlowQuery());
      expect(notifications, 1);
      ctrl.dispose();

      pending.completeError(ApiException(401, 'expired'));
      await f;
      expect(notifications, 1);
      expect(unauthorized, 0);
    });
  });

  group('ActivityScreen', () {
    testWidgets('sends parameters for each filter, omits unset ones, and shows device names with ID tooltips', (
      t,
    ) async {
      final now = DateTime.utc(2026, 12, 24, 12);
      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', [
          {'id': 'dev-1', 'userId': 'u-1', 'name': 'Laptop Alice', 'platform': 'linux', 'revoked': false},
          {'id': 'dev-rev', 'userId': 'u-1', 'name': 'Old Phone', 'platform': 'android', 'revoked': true},
        ])
        ..json('GET /v1/admin/tenants/acme/users', [
          {'id': 'u-1', 'email': 'alice@acme.test', 'name': 'Alice'},
        ])
        ..json('GET /v1/admin/tenants/acme/flows/search', {
          'records': [
            _flowJson(domain: 'one.example', deviceId: 'dev-1'),
            _flowJson(domain: 'two.example', deviceId: 'dev-unknown'),
          ],
        });

      await _pumpScreen(t, cp, const ActivityScreen(), clock: () => now);

      List<http.Request> searches() =>
          cp.requests.where((r) => r.url.path == '/v1/admin/tenants/acme/flows/search').toList();

      // Default: last 24 hours, no other parameters.
      expect(searches(), hasLength(1));
      expect(searches().last.url.queryParameters, {
        'since': '${now.subtract(const Duration(hours: 24)).millisecondsSinceEpoch ~/ 1000}',
      });

      // Domain helper text and loaded count text.
      expect(find.text('Includes subdomains'), findsOneWidget);
      expect(find.text('Filter the loaded events'), findsOneWidget);
      expect(find.text('2 of 2 loaded events'), findsOneWidget);
      expect(find.text('No older events in this period'), findsOneWidget);

      // Device column shows device name with ID tooltip, or ID when unknown.
      final devInTable = find.descendant(of: find.byType(DataTable), matching: find.text('Laptop Alice'));
      expect(devInTable, findsOneWidget);
      final devTooltip = find.ancestor(of: devInTable, matching: find.byType(Tooltip));
      expect(t.widget<Tooltip>(devTooltip).message, 'dev-1');
      expect(find.descendant(of: find.byType(DataTable), matching: find.text('dev-unknown')), findsOneWidget);

      // Switch period to All -> no query parameters at all.
      await t.tap(find.byKey(const Key('flow_period')));
      await t.pumpAndSettle();
      await t.tap(find.text('All').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, isEmpty);

      // Switch period to Last hour -> since = now - 1h, no until.
      await t.tap(find.byKey(const Key('flow_period')));
      await t.pumpAndSettle();
      await t.tap(find.text('Last hour').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {
        'since': '${now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000}',
      });

      // Custom range: rejects start >= end, accepts start < end and sends since + until.
      await t.tap(find.byKey(const Key('flow_period')));
      await t.pumpAndSettle();
      await t.tap(find.text('Custom range').last);
      await t.pumpAndSettle();
      expect(find.byKey(const Key('custom_range_dialog')), findsOneWidget);

      await t.enterText(find.byKey(const Key('custom_range_from')), '2026-12-24 11:00');
      await t.enterText(find.byKey(const Key('custom_range_to')), '2026-12-24 10:00');
      await t.pump();
      expect(find.text('Start must be before end'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('custom_range_apply'))).onPressed, isNull);

      await t.enterText(find.byKey(const Key('custom_range_from')), '2026-12-24 08:00');
      await t.enterText(find.byKey(const Key('custom_range_to')), '2026-12-24 10:00');
      await t.pump();
      await t.tap(find.byKey(const Key('custom_range_apply')));
      await t.pumpAndSettle();

      final expectedFrom = DateTime(2026, 12, 24, 8, 0).millisecondsSinceEpoch ~/ 1000;
      final expectedTo = DateTime(2026, 12, 24, 10, 0).millisecondsSinceEpoch ~/ 1000;
      expect(searches().last.url.queryParameters, {'since': '$expectedFrom', 'until': '$expectedTo'});

      // Back to All for cleaner filter assertions.
      await t.tap(find.byKey(const Key('flow_period')));
      await t.pumpAndSettle();
      await t.tap(find.text('All').last);
      await t.pumpAndSettle();

      // Verdict: Allowed -> blocked=false, Blocked -> blocked=true.
      await t.tap(find.byKey(const Key('activity_verdict')));
      await t.pumpAndSettle();
      await t.tap(find.text('Allowed').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {'blocked': 'false'});

      await t.tap(find.byKey(const Key('activity_verdict')));
      await t.pumpAndSettle();
      await t.tap(find.text('Blocked').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {'blocked': 'true'});

      // Kind: Security events -> kind=any; SafeSearch -> kind=safesearch.
      await t.tap(find.byKey(const Key('activity_kind')));
      await t.pumpAndSettle();
      await t.tap(find.text('Security events').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {'blocked': 'true', 'kind': 'any'});

      await t.tap(find.byKey(const Key('activity_kind')));
      await t.pumpAndSettle();
      await t.tap(find.text('SafeSearch').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {'blocked': 'true', 'kind': 'safesearch'});

      // Device (revoked device included too, value is ID) and User (shown by email, value is ID).
      await t.tap(find.byKey(const Key('activity_device')));
      await t.pumpAndSettle();
      await t.tap(find.text('Old Phone').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {'blocked': 'true', 'kind': 'safesearch', 'device': 'dev-rev'});

      await t.tap(find.byKey(const Key('activity_user')));
      await t.pumpAndSettle();
      await t.tap(find.text('alice@acme.test').last);
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters, {
        'blocked': 'true',
        'kind': 'safesearch',
        'device': 'dev-rev',
        'user': 'u-1',
      });

      // Domain: debounce 500 ms, clear button, and Enter.
      final countBeforeDomain = searches().length;
      await t.enterText(find.byKey(const Key('activity_domain')), 'example.com');
      await t.pump(const Duration(milliseconds: 300));
      expect(searches(), hasLength(countBeforeDomain));
      await t.pump(const Duration(milliseconds: 250));
      await t.pumpAndSettle();
      expect(searches(), hasLength(countBeforeDomain + 1));
      expect(searches().last.url.queryParameters['domain'], 'example.com');

      await t.tap(find.byKey(const Key('activity_domain_clear')));
      await t.pumpAndSettle();
      expect(searches().last.url.queryParameters.containsKey('domain'), isFalse);

      final countBeforeEnter = searches().length;
      await t.enterText(find.byKey(const Key('activity_domain')), 'sub.example.com');
      await t.testTextInput.receiveAction(TextInputAction.done);
      await t.pumpAndSettle();
      expect(searches(), hasLength(countBeforeEnter + 1));
      expect(searches().last.url.queryParameters['domain'], 'sub.example.com');
      // Pending debounce timer was cancelled by Enter.
      await t.pump(const Duration(milliseconds: 600));
      await t.pumpAndSettle();
      expect(searches(), hasLength(countBeforeEnter + 1));
    });

    testWidgets('disables device or user menu when its list fails to load while the rest works', (t) async {
      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', {'error': 'boom'}, status: 500)
        ..json('GET /v1/admin/tenants/acme/users', {'error': 'boom'}, status: 500)
        ..json('GET /v1/admin/tenants/acme/flows/search', {
          'records': [_flowJson(domain: 'works.example')],
        });

      await _pumpScreen(t, cp, const ActivityScreen());

      expect(t.widget<DropdownButton<String>>(find.byKey(const Key('activity_device'))).onChanged, isNull);
      expect(t.widget<DropdownButton<String>>(find.byKey(const Key('activity_user'))).onChanged, isNull);
      expect(t.widget<DropdownButton<String>>(find.byKey(const Key('activity_verdict'))).onChanged, isNotNull);
      expect(find.textContaining('works.example'), findsOneWidget);
    });

    testWidgets(
      'paging keeps the same period, failed load more keeps records and retries, failed refresh keeps records',
      (t) async {
        var now = DateTime.utc(2026, 12, 24, 12, 0);
        final searchRequests = <http.Request>[];
        var failPage2 = true;
        var failRefresh = false;

        final cp = _AsyncControlPlane()
          ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
          ..json('GET /v1/admin/tenants/acme/users', const <Object>[]);
        cp.routes['GET /v1/admin/tenants/acme/flows/search'] = (r) {
          searchRequests.add(r);
          final after = r.url.queryParameters['after'];
          if (after == null) {
            if (failRefresh) {
              return _jsonResp({'error': 'server busy'}, status: 503);
            }
            return _jsonResp({
              'records': [_flowJson(domain: 'page1.example')],
              'next': '1700-1',
            });
          }
          if (failPage2) {
            failPage2 = false;
            return _jsonResp({'error': 'too many'}, status: 429);
          }
          return _jsonResp({
            'records': [_flowJson(domain: 'page2.example')],
          });
        };

        await _pumpScreen(t, cp, const ActivityScreen(), clock: () => now);
        expect(find.textContaining('page1.example'), findsOneWidget);
        expect(find.byKey(const Key('flow_load_more')), findsOneWidget);

        // Advance clock before Load more: page 2 must still send page 1's exact since.
        final firstSince = searchRequests.first.url.queryParameters['since'];
        now = now.add(const Duration(minutes: 15));

        // First Load more fails: page 1 stays visible, error shown, button can retry.
        await t.tap(find.byKey(const Key('flow_load_more')));
        await t.pumpAndSettle();
        expect(find.textContaining('page1.example'), findsOneWidget);
        expect(find.text('Too many searches at once. Try again in a moment.'), findsOneWidget);
        expect(searchRequests.last.url.queryParameters['since'], firstSince);
        expect(searchRequests.last.url.queryParameters['after'], '1700-1');

        // Retry Load more succeeds and appends page 2.
        await t.tap(find.byKey(const Key('flow_load_more')));
        await t.pumpAndSettle();
        expect(find.textContaining('page1.example'), findsOneWidget);
        expect(find.textContaining('page2.example'), findsOneWidget);
        expect(find.text('2 of 2 loaded events'), findsOneWidget);
        expect(find.text('No older events in this period'), findsOneWidget);
        expect(searchRequests.last.url.queryParameters['since'], firstSince);
        expect(searchRequests.last.url.queryParameters['after'], '1700-1');

        // Failed refresh keeps both loaded records and shows the error in one line.
        failRefresh = true;
        await t.tap(find.byKey(const Key('activity_refresh')));
        await t.pumpAndSettle();
        expect(find.byKey(const Key('flow_refresh_error')), findsOneWidget);
        expect(find.textContaining('503'), findsOneWidget);
        expect(find.textContaining('page1.example'), findsOneWidget);
        expect(find.textContaining('page2.example'), findsOneWidget);
      },
    );

    testWidgets('slow old reply after filter change does not overwrite the newer search', (t) async {
      final slowBlocked = Completer<http.Response>();
      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/users', const <Object>[]);
      cp.routes['GET /v1/admin/tenants/acme/flows/search'] = (r) {
        final blocked = r.url.queryParameters['blocked'];
        if (blocked == 'true') return slowBlocked.future;
        if (blocked == 'false') {
          return _jsonResp({
            'records': [_flowJson(domain: 'allowed-new.example')],
          });
        }
        return _jsonResp({
          'records': [_flowJson(domain: 'initial.example')],
        });
      };

      await _pumpScreen(t, cp, const ActivityScreen());
      expect(find.textContaining('initial.example'), findsOneWidget);

      // Trigger slow blocked search.
      await t.tap(find.byKey(const Key('activity_verdict')));
      await t.pumpAndSettle();
      await t.tap(find.text('Blocked').last);
      await t.pump(const Duration(milliseconds: 500));

      // Switch to Allowed while Blocked is still in flight.
      await t.tap(find.byKey(const Key('activity_verdict')));
      await t.pump(const Duration(milliseconds: 500));
      await t.tap(find.text('Allowed').last);
      await t.pumpAndSettle();
      expect(find.textContaining('allowed-new.example'), findsOneWidget);

      // Slow Blocked reply arrives late and must be ignored.
      slowBlocked.complete(
        _jsonResp({
          'records': [_flowJson(domain: 'stale-blocked.example')],
        }),
      );
      await t.pumpAndSettle();
      expect(find.textContaining('allowed-new.example'), findsOneWidget);
      expect(find.textContaining('stale-blocked.example'), findsNothing);
    });

    testWidgets('auto refresh runs on page 1, pauses after load more, and resumes after refresh', (t) async {
      var now = DateTime.utc(2026, 12, 24, 12, 0, 0);
      final searchRequests = <http.Request>[];
      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/users', const <Object>[]);
      cp.routes['GET /v1/admin/tenants/acme/flows/search'] = (r) {
        searchRequests.add(r);
        if (r.url.queryParameters['after'] == 'next-1') {
          return _jsonResp({
            'records': [_flowJson(domain: 'older.example')],
          });
        }
        return _jsonResp({
          'records': [_flowJson(domain: 'fresh.example')],
          'next': 'next-1',
        });
      };

      await _pumpScreen(t, cp, const ActivityScreen(), clock: () => now, activityRefresh: const Duration(seconds: 10));
      expect(searchRequests, hasLength(1));

      // Auto refresh fires after 10 s with an updated clock.
      now = now.add(const Duration(seconds: 10));
      await t.pump(const Duration(seconds: 10));
      await t.pumpAndSettle();
      expect(searchRequests, hasLength(2));
      expect(
        searchRequests.last.url.queryParameters['since'],
        '${now.subtract(const Duration(hours: 24)).millisecondsSinceEpoch ~/ 1000}',
      );

      // Load more pauses auto refresh.
      await t.tap(find.byKey(const Key('flow_load_more')));
      await t.pumpAndSettle();
      expect(searchRequests, hasLength(3));

      now = now.add(const Duration(seconds: 30));
      await t.pump(const Duration(seconds: 10));
      await t.pump(const Duration(seconds: 10));
      await t.pump(const Duration(seconds: 10));
      await t.pumpAndSettle();
      expect(searchRequests, hasLength(3));

      // Manual Refresh goes back to page 1 and resumes auto refresh.
      await t.tap(find.byKey(const Key('activity_refresh')));
      await t.pumpAndSettle();
      expect(searchRequests, hasLength(4));
      expect(searchRequests.last.url.queryParameters.containsKey('after'), isFalse);

      now = now.add(const Duration(seconds: 10));
      await t.pump(const Duration(seconds: 10));
      await t.pumpAndSettle();
      expect(searchRequests, hasLength(5));

      await t.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('shows and hides both audit and completeFrom notices', (t) async {
      var completeFrom = '2026-12-20T08:00:00Z';
      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', [
          {'id': 'dev-1', 'userId': 'u-1', 'name': 'Laptop', 'platform': 'linux', 'revoked': false},
        ])
        ..json('GET /v1/admin/tenants/acme/users', [
          {'id': 'u-1', 'email': 'alice@acme.test', 'name': 'Alice'},
        ]);
      cp.routes['GET /v1/admin/tenants/acme/flows/search'] = (_) => _jsonResp({
        'records': [_flowJson()],
        if (completeFrom.isNotEmpty) 'completeFrom': completeFrom,
      });

      await _pumpScreen(t, cp, const ActivityScreen());

      // Initially: no subject -> audit notice hidden; completeFrom set -> indexing notice shown.
      expect(find.byKey(const Key('flow_audit_notice')), findsNothing);
      expect(find.byKey(const Key('flow_complete_from_notice')), findsOneWidget);
      expect(find.textContaining('Older events are still being indexed. Results are complete from'), findsOneWidget);

      // Pick a device -> audit notice shown.
      await t.tap(find.byKey(const Key('activity_device')));
      await t.pumpAndSettle();
      await t.tap(find.text('Laptop').last);
      await t.pumpAndSettle();
      expect(find.byKey(const Key('flow_audit_notice')), findsOneWidget);
      expect(find.text('Searches about a person or a device are recorded in the audit log.'), findsOneWidget);

      // Clear device and completeFrom -> both notices hidden.
      completeFrom = '';
      await t.tap(find.byKey(const Key('activity_device')));
      await t.pumpAndSettle();
      await t.tap(find.text('Any').last);
      await t.pumpAndSettle();
      expect(find.byKey(const Key('flow_audit_notice')), findsNothing);
      expect(find.byKey(const Key('flow_complete_from_notice')), findsNothing);

      // Pick a user -> audit notice shown again.
      await t.tap(find.byKey(const Key('activity_user')));
      await t.pumpAndSettle();
      await t.tap(find.text('alice@acme.test').last);
      await t.pumpAndSettle();
      expect(find.byKey(const Key('flow_audit_notice')), findsOneWidget);
    });

    testWidgets('shows 422 and 429 error texts and signs out on 401', (t) async {
      final cp422 = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/flows/search', {'error': 'timeout'}, status: 422);
      await _pumpScreen(t, cp422, const ActivityScreen());
      expect(find.text('The search took too long. Choose a shorter period or add a filter.'), findsOneWidget);

      final cp429 = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/flows/search', {'error': 'rate limit'}, status: 429);
      await _pumpScreen(t, cp429, const ActivityScreen());
      expect(find.text('Too many searches at once. Try again in a moment.'), findsOneWidget);

      // Check Italian translations for 422 and 429 too.
      expect(
        flowSearchErrorText(AppLocalizationsEn(), ApiException(422, 'slow')),
        'The search took too long. Choose a shorter period or add a filter.',
      );
      expect(
        flowSearchErrorText(AppLocalizationsIt(), ApiException(422, 'slow')),
        'La ricerca ha impiegato troppo tempo. Scegli un periodo più breve o aggiungi un filtro.',
      );
      expect(
        flowSearchErrorText(AppLocalizationsIt(), ApiException(429, 'many')),
        'Troppe ricerche contemporanee. Riprova tra un momento.',
      );

      // 401 signs out.
      final cp401 = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/flows/search', {'error': 'expired'}, status: 401);
      await _pumpScreen(t, cp401, const ActivityScreen());
      final container = ProviderScope.containerOf(t.element(find.byType(ActivityScreen)));
      expect(container.read(sessionProvider), isNull);
    });

    testWidgets('fits at 360 px width without overflow', (t) async {
      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/devices', [
          {'id': 'dev-1', 'userId': 'u-1', 'name': 'Laptop Alice', 'platform': 'linux', 'revoked': false},
        ])
        ..json('GET /v1/admin/tenants/acme/users', [
          {'id': 'u-1', 'email': 'alice@acme.test', 'name': 'Alice'},
        ])
        ..json('GET /v1/admin/tenants/acme/flows/search', {
          'records': [_flowJson(domain: 'narrow.example', deviceId: 'dev-1')],
          'next': '100-1',
          'completeFrom': '2026-12-20T08:00:00Z',
        });

      await _pumpScreen(t, cp, const ActivityScreen(), size: const Size(360, 640));
      expect(t.takeException(), isNull);
      expect(find.byKey(const Key('flow_period')), findsOneWidget);
      expect(find.byKey(const Key('flow_complete_from_notice')), findsOneWidget);
      final vertical = find.byWidgetPredicate((w) => w is Scrollable && w.axisDirection == AxisDirection.down);
      await t.scrollUntilVisible(find.byKey(const Key('flow_load_more')), 200, scrollable: vertical);
      await t.pumpAndSettle();
      expect(t.takeException(), isNull);
      expect(find.byKey(const Key('flow_load_more')), findsOneWidget);
    });
  });

  group('SecurityEventsScreen', () {
    testWidgets('uses last 7 days by default, builds chips from countFlows, keeps selected kind at 0, and pages', (
      t,
    ) async {
      final now = DateTime.utc(2026, 12, 24, 12);
      final countRequests = <http.Request>[];
      final searchRequests = <http.Request>[];

      final cp = _AsyncControlPlane();
      cp.routes['GET /v1/admin/tenants/acme/flows/counts'] = (r) {
        countRequests.add(r);
        final since = r.url.queryParameters['since'];
        final hour1Since = '${now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000}';
        if (since == hour1Since) {
          // No SafeSearch events in the last hour, only category.
          return _jsonResp({
            'blocked': 2,
            'kinds': {'category': 2},
          });
        }
        return _jsonResp({
          'blocked': 4,
          'kinds': {'dlp': 1, 'safesearch': 3},
          'completeFrom': '2026-12-18T00:00:00Z',
        });
      };
      cp.routes['GET /v1/admin/tenants/acme/flows/search'] = (r) {
        searchRequests.add(r);
        final kind = r.url.queryParameters['kind'];
        final after = r.url.queryParameters['after'];
        if (after == 'p2') {
          return _jsonResp({
            'records': [_flowJson(domain: 'older-ss.example', action: 'block', ruleId: 'safesearch:bypass')],
          });
        }
        if (kind == 'safesearch') {
          final since = r.url.queryParameters['since'];
          final hour1Since = '${now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000}';
          if (since == hour1Since) return _jsonResp({'records': const <Object>[]});
          return _jsonResp({
            'records': [_flowJson(domain: 'ss.example', action: 'block', ruleId: 'safesearch:bypass')],
            'next': 'p2',
          });
        }
        return _jsonResp({
          'records': [
            _flowJson(domain: 'dlp.example', action: 'block', ruleId: 'dlp:pci'),
            _flowJson(domain: 'ss.example', action: 'block', ruleId: 'safesearch:bypass'),
          ],
        });
      };

      await _pumpScreen(t, cp, const SecurityEventsScreen(), clock: () => now);

      // Default period is last 7 days, kind=any for search, no kind/blocked for counts.
      final days7Since = '${now.subtract(const Duration(days: 7)).millisecondsSinceEpoch ~/ 1000}';
      expect(countRequests.single.url.queryParameters, {'since': days7Since});
      expect(searchRequests.single.url.queryParameters, {'since': days7Since, 'kind': 'any'});

      // Help text no longer mentions "recent".
      expect(find.textContaining('recent'), findsNothing);

      // Chips from countFlows: All = 1 + 3 = 4; only non-zero kinds visible.
      expect(find.text('All · 4'), findsOneWidget);
      expect(find.text('DLP · 1'), findsOneWidget);
      expect(find.text('SafeSearch · 3'), findsOneWidget);
      expect(find.byKey(const Key('sec_malware')), findsNothing);
      expect(find.byKey(const Key('flow_complete_from_notice')), findsOneWidget);

      // Tap SafeSearch chip -> searches with wire name 'safesearch' and loads more with same period.
      await t.tap(find.byKey(const Key('sec_safeSearch')));
      await t.pumpAndSettle();
      expect(searchRequests.last.url.queryParameters, {'since': days7Since, 'kind': 'safesearch'});
      expect(find.text('ss.example'), findsOneWidget);
      expect(find.text('dlp.example'), findsNothing);

      await t.tap(find.byKey(const Key('flow_load_more')));
      await t.pumpAndSettle();
      expect(searchRequests.last.url.queryParameters, {'since': days7Since, 'kind': 'safesearch', 'after': 'p2'});
      expect(find.text('older-ss.example'), findsOneWidget);
      expect(find.text('No older events in this period'), findsOneWidget);

      // Switch to Last hour where SafeSearch has 0 events: selected SafeSearch chip stays visible at 0.
      await t.tap(find.byKey(const Key('flow_period')));
      await t.pumpAndSettle();
      await t.tap(find.text('Last hour').last);
      await t.pumpAndSettle();
      expect(find.text('All · 2'), findsOneWidget);
      expect(find.text('SafeSearch · 0'), findsOneWidget);
      expect(find.text('Category · 2'), findsOneWidget);
      expect(find.text('No security events in this period.'), findsOneWidget);
    });

    testWidgets('shows 422/429 texts and fits at 360 px width without overflow', (t) async {
      final cp422 = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/flows/counts', {'error': 'slow'}, status: 422)
        ..json('GET /v1/admin/tenants/acme/flows/search', {'error': 'slow'}, status: 422);
      await _pumpScreen(t, cp422, const SecurityEventsScreen());
      expect(find.text('The search took too long. Choose a shorter period or add a filter.'), findsOneWidget);

      final cp429 = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/flows/counts', {'error': 'many'}, status: 429)
        ..json('GET /v1/admin/tenants/acme/flows/search', {'error': 'many'}, status: 429);
      await _pumpScreen(t, cp429, const SecurityEventsScreen());
      expect(find.text('Too many searches at once. Try again in a moment.'), findsOneWidget);

      final cpNarrow = _AsyncControlPlane()
        ..json('GET /v1/admin/tenants/acme/flows/counts', {
          'blocked': 7,
          'kinds': {'dlp': 2, 'malware': 1, 'category': 4},
          'completeFrom': '2026-12-20T08:00:00Z',
        })
        ..json('GET /v1/admin/tenants/acme/flows/search', {
          'records': [_flowJson(domain: 'narrow-sec.example', action: 'block', ruleId: 'dlp:pci')],
          'next': 'cur-1',
        });
      await _pumpScreen(t, cpNarrow, const SecurityEventsScreen(), size: const Size(360, 640));
      expect(t.takeException(), isNull);
      expect(find.text('All · 7'), findsOneWidget);
      expect(find.byKey(const Key('flow_complete_from_notice')), findsOneWidget);
      final vertical = find.byWidgetPredicate((w) => w is Scrollable && w.axisDirection == AxisDirection.down);
      await t.scrollUntilVisible(find.byKey(const Key('flow_load_more')), 200, scrollable: vertical);
      await t.pumpAndSettle();
      expect(t.takeException(), isNull);
      expect(find.byKey(const Key('flow_load_more')), findsOneWidget);
    });
  });

  group('OverviewScreen blocks tile', () {
    testWidgets('uses countFlows(since: now - 1h), refreshes on tap, and shows ! on error', (t) async {
      var now = DateTime.utc(2026, 12, 24, 12, 0);
      var blockedCount = 19;
      var failCounts = false;
      final countRequests = <http.Request>[];

      final cp = _AsyncControlPlane()
        ..json('GET /v1/admin/edges', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
        ..json('GET /v1/admin/tenants/acme/flows', {
          'records': [_flowJson(domain: 'chart.example', action: 'allow', layer: 'default')],
        });
      cp.routes['GET /v1/admin/tenants/acme/flows/counts'] = (r) {
        countRequests.add(r);
        if (failCounts) return _jsonResp({'error': 'busy'}, status: 500);
        return _jsonResp({'blocked': blockedCount, 'kinds': const <String, int>{}});
      };

      final tab = MemoryStore()..write(onboardingSessionKey, '1');
      await _pumpScreen(t, cp, const OverviewScreen(), clock: () => now, tab: tab);

      final statBlocks = find.byKey(const Key('stat_blocks'));
      expect(find.descendant(of: statBlocks, matching: find.text('19')), findsOneWidget);
      expect(countRequests, hasLength(1));
      expect(countRequests.single.url.queryParameters, {
        'since': '${now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000}',
      });

      // Refresh updates the count with a fresh since timestamp.
      now = now.add(const Duration(minutes: 10));
      blockedCount = 27;
      await t.tap(find.byKey(const Key('overview_refresh')));
      await t.pumpAndSettle();
      expect(find.descendant(of: statBlocks, matching: find.text('27')), findsOneWidget);
      expect(countRequests, hasLength(2));
      expect(countRequests.last.url.queryParameters, {
        'since': '${now.subtract(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000}',
      });

      // Error shows '!' in the tile while the chart stays on listFlows.
      failCounts = true;
      await t.tap(find.byKey(const Key('overview_refresh')));
      await t.pumpAndSettle();
      expect(find.descendant(of: statBlocks, matching: find.text('!')), findsOneWidget);
      expect(find.text('Verdicts by layer (last 1 flows)'), findsOneWidget);
    });
  });
}
