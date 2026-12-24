import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_api.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/app.dart';
import 'package:opensase_admin/src/data/policy_history.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/l10n/app_localizations_en.dart';
import 'package:opensase_admin/src/l10n/app_localizations_it.dart';
import 'package:opensase_admin/src/ui/policy_history.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';
import 'models_test.dart' show tenantPolicyJson;

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Map<String, dynamic> _versionJson(
  int version, {
  String at = '2026-12-20T10:00:00Z',
  String actor = 'super',
  String note = '',
  String origin = 'save',
  int restoredFrom = 0,
  bool current = false,
  bool erased = false,
}) => <String, dynamic>{
  'version': version,
  'at': at,
  if (actor.isNotEmpty) 'actor': actor,
  if (note.isNotEmpty) 'note': note,
  'origin': origin,
  if (restoredFrom > 0) 'restoredFrom': restoredFrom,
  'sha256': 'a' * 64,
  if (current) 'current': true,
  if (erased) 'erased': true,
};

Future<void> _pumpWithPlane(
  WidgetTester t,
  FakeControlPlane cp,
  Widget home, {
  Size size = const Size(1600, 1200),
}) async {
  t.view.physicalSize = size;
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.reset);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(home),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  group('Policy history model parsing', () {
    test('missing, null and odd fields never throw', () {
      final vEmpty = PolicyVersion.fromJson(<String, dynamic>{});
      expect(vEmpty.version, 0);
      expect(vEmpty.at, isNull);
      expect(vEmpty.actor, '');
      expect(vEmpty.note, '');
      expect(vEmpty.origin, '');
      expect(vEmpty.restoredFrom, 0);
      expect(vEmpty.current, isFalse);
      expect(vEmpty.erased, isFalse);

      final vOdd = PolicyVersion.fromJson(<String, dynamic>{
        'version': 'bad',
        'at': 'not-a-date',
        'actor': 123,
        'note': null,
        'origin': false,
        'restoredFrom': 'nope',
        'current': 'yes',
        'erased': 1,
      });
      expect(vOdd.version, 0);
      expect(vOdd.at, isNull);
      expect(vOdd.actor, '');
      expect(vOdd.current, isFalse);
      expect(vOdd.erased, isFalse);

      final page = PolicyVersions.fromJson(<String, dynamic>{
        'versions': [
          'ignored',
          {'version': 2},
          null,
        ],
        'next': null,
      });
      expect(page.versions, hasLength(1));
      expect(page.versions.single.version, 2);
      expect(page.next, 0);

      final diff = PolicyDiff.fromJson(<String, dynamic>{
        'changes': [
          42,
          {
            'section': 'lockdown',
            'kind': 'changed',
            'new': true,
            'added': ['a', 99],
            'addedCount': 'x',
          },
        ],
        'omitted': null,
      });
      expect(diff.from, 0);
      expect(diff.to, 0);
      expect(diff.omitted, 0);
      expect(diff.changes, hasLength(1));
      expect(diff.changes.single.section, 'lockdown');
      expect(diff.changes.single.newValue, isTrue);
      expect(diff.changes.single.added, ['a']);
      expect(diff.changes.single.addedCount, 0);
    });

    test('section titles resolve known sections in English and Italian and keep raw unknown paths', () {
      final en = AppLocalizationsEn();
      final it = AppLocalizationsIt();
      expect(policySectionTitle('rules', en), 'Tenant rules');
      expect(policySectionTitle('rules', it), 'Regole tenant');
      expect(policySectionTitle('dns.records', en), 'DNS · Records');
      expect(policySectionTitle('web.headers', it), 'Ispezione web · Header delle richieste');
      expect(policySectionTitle('saas.blockApps', en), 'SaaS apps · Blocked apps');
      expect(policySectionTitle('mesh.rules', en), 'Mesh rules');
      expect(policySectionTitle('mesh.rules', it), 'Regole mesh');
      expect(policySectionTitle('privateApps', en), 'Private apps');
      expect(policySectionTitle('posture.minOsVersion.android', en), 'Device posture · Minimum OS versions (android)');
      expect(policySectionTitle('future.unknownField', en), 'future.unknownField');
      expect(policySectionTitle('future.unknownField', it), 'future.unknownField');
    });
  });

  group('AdminApi policy history requests', () {
    test('listPolicyVersions, policyDiff, restorePolicy and putPolicy note send expected requests', () async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [_versionJson(5, current: true)],
          'next': 4,
        })
        ..json('GET /v1/admin/tenants/acme/policy/diff', {
          'from': 4,
          'to': 5,
          'changes': [
            {'section': 'lockdown', 'kind': 'changed', 'new': true},
          ],
        })
        ..json(
          'POST /v1/admin/tenants/acme/policy/versions/3/restore',
          _versionJson(6, origin: 'restore', restoredFrom: 3, note: 'revert', current: true),
        );
      cp.routes['PUT /v1/admin/tenants/acme/policy'] = (_) => http204(headers: {'etag': '"v6"'});

      final api = AdminApi(token: 'good-token', client: cp.client, base: Uri.parse('https://cp.test:9443/admin/'));

      final page1 = await api.listPolicyVersions('acme');
      expect(page1.versions.single.version, 5);
      expect(page1.next, 4);
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/versions');
      expect(cp.requests.last.url.queryParameters, isEmpty);

      await api.listPolicyVersions('acme', before: 4);
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/versions');
      expect(cp.requests.last.url.queryParameters, {'before': '4'});

      final diff = await api.policyDiff('acme', 4, 5);
      expect(diff.from, 4);
      expect(diff.to, 5);
      expect(diff.changes.single.section, 'lockdown');
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/diff');
      expect(cp.requests.last.url.queryParameters, {'from': '4', 'to': '5'});

      final restored = await api.restorePolicy('acme', 3, note: '  revert  ', etag: '"v5"');
      expect(restored.version, 6);
      expect(restored.restoredFrom, 3);
      expect(cp.requests.last.method, 'POST');
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/versions/3/restore');
      expect(cp.requests.last.headers['If-Match'], '"v5"');
      expect(jsonDecode(cp.requests.last.body), {'note': 'revert'});

      await api.restorePolicy('acme', 3, etag: '"v6"');
      expect(jsonDecode(cp.requests.last.body), <String, dynamic>{});

      final policy = TenantPolicy(defaultAction: 'allow')..etag = '"v6"';
      await api.putPolicy('acme', policy, note: '   ');
      expect(cp.requests.last.url.queryParameters, isEmpty);
      expect(cp.requests.last.headers['If-Match'], '"v6"');

      policy.etag = '"v7"';
      await api.putPolicy('acme', policy, note: 'block risky sites');
      expect(cp.requests.last.url.queryParameters, {'note': 'block risky sites'});
      expect(cp.requests.last.headers['If-Match'], '"v7"');
    });
  });

  group('PolicyScreen history and save-with-note controls', () {
    testWidgets('History and Save-with-note controls are hidden without policy-history feature', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {'version': '1.0.0', 'features': <String>[]})
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v1"'});

      await _pumpWithPlane(t, cp, const PolicyScreen());

      expect(find.byKey(const Key('policy_history')), findsNothing);
      expect(find.byKey(const Key('policy_save_note')), findsNothing);
      expect(find.byKey(const Key('policy_save')), findsOneWidget);
    });

    testWidgets('Save with note dialog sends PUT with note query while normal Save opens no dialog', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.5.0',
          'features': ['policy-history'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v1"'});
      cp.routes['PUT /v1/admin/tenants/acme/policy'] = (_) => http204(headers: {'etag': '"v2"'});

      await _pumpWithPlane(t, cp, const PolicyScreen());

      expect(find.byKey(const Key('policy_history')), findsOneWidget);
      expect(find.byKey(const Key('policy_save_note')), findsOneWidget);

      // Normal Save saves directly without opening a dialog.
      await t.tap(find.byKey(const Key('policy_save')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_save_note_dialog')), findsNothing);
      expect(cp.requests.where((r) => r.method == 'PUT'), hasLength(1));
      expect(cp.requests.lastWhere((r) => r.method == 'PUT').url.queryParameters, isEmpty);

      // Save with note opens dialog and sends ?note=.
      await t.tap(find.byKey(const Key('policy_save_note')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('policy_save_note_item')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_save_note_dialog')), findsOneWidget);
      await t.enterText(find.byKey(const Key('policy_save_note_field')), 'tighten rules');
      await t.tap(find.byKey(const Key('policy_save_note_confirm')));
      await t.pumpAndSettle();

      final lastPut = cp.requests.lastWhere((r) => r.method == 'PUT');
      expect(lastPut.url.queryParameters, {'note': 'tighten rules'});
    });
  });

  group('PolicyHistoryScreen list, pagination and comparisons', () {
    testWidgets('shows every kind of version, authors, erased state, load more and load more failure', (t) async {
      var failPage2 = true;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/admin-tokens', [
          {
            'id': 't1',
            'tenantId': 'acme',
            'name': 'ops team',
            'createdAt': '2026-11-20T09:00:00Z',
            'expiresAt': '2027-02-18T09:00:00Z',
            'revoked': false,
          },
        ]);
      cp.routes['GET /v1/admin/tenants/acme/policy/versions'] = (r) {
        if (r.url.queryParameters['before'] == '3') {
          if (failPage2) {
            return http.Response(jsonEncode({'error': 'temporary outage'}), 503);
          }
          return http.Response(
            jsonEncode({
              'versions': [
                _versionJson(2, actor: '', origin: 'save', erased: true),
                _versionJson(1, actor: '', origin: 'baseline'),
              ],
              'next': 0,
            }),
            200,
            headers: {'content-type': 'application/json'},
          );
        }
        return http.Response(
          jsonEncode({
            'versions': [
              _versionJson(
                4,
                actor: 'token:t1',
                note: 'after incident',
                origin: 'restore',
                restoredFrom: 2,
                current: true,
              ),
              _versionJson(3, actor: 'super', note: 'enable lockdown', origin: 'save'),
            ],
            'next': 3,
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpWithPlane(t, cp, const PolicyHistoryScreen(tenant: 'acme'));

      expect(find.text('Policy history'), findsOneWidget);
      expect(find.text('Version 4'), findsOneWidget);
      expect(find.text('In force'), findsOneWidget);
      expect(find.text('ops team'), findsOneWidget);
      expect(find.text('Restored from version 2'), findsOneWidget);
      expect(find.text('after incident'), findsOneWidget);

      expect(find.text('Version 3'), findsOneWidget);
      expect(find.text('super-admin'), findsOneWidget);
      expect(find.text('enable lockdown'), findsOneWidget);
      expect(find.byKey(const Key('policy_history_load_more')), findsOneWidget);

      // Failed load more keeps existing versions and lets the user retry.
      await t.tap(find.byKey(const Key('policy_history_load_more')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_history_load_more_error')), findsOneWidget);
      expect(find.text('Version 4'), findsOneWidget);
      expect(find.text('Version 3'), findsOneWidget);

      // Retry succeeds and shows erased + baseline versions.
      failPage2 = false;
      await t.tap(find.byKey(const Key('policy_history_load_more')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_history_load_more')), findsNothing);
      expect(find.text('Version 2'), findsOneWidget);
      expect(find.text('Content removed with a user it named'), findsOneWidget);
      expect(find.text('Version 1'), findsOneWidget);
      expect(find.text('In force when the history started'), findsOneWidget);
      expect(find.text('Unknown author'), findsNWidgets(2));

      // Tapping an erased version does not open it or call diff.
      await t.tap(find.byKey(const Key('policy_version_2')));
      await t.pumpAndSettle();
      expect(cp.requests.where((r) => r.url.path.endsWith('/policy/diff')), isEmpty);
    });

    testWidgets('compares with previous version (loading next page if needed), oldest version, and version in force', (
      t,
    ) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/admin-tokens', <Object>[]);
      cp.routes['GET /v1/admin/tenants/acme/policy/versions'] = (r) {
        if (r.url.queryParameters['before'] == '2') {
          return http.Response(
            jsonEncode({
              'versions': [_versionJson(1, actor: '', origin: 'baseline')],
              'next': 0,
            }),
            200,
            headers: {'content-type': 'application/json'},
          );
        }
        return http.Response(
          jsonEncode({
            'versions': [_versionJson(3, current: true), _versionJson(2)],
            'next': 2,
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      };
      cp.routes['GET /v1/admin/tenants/acme/policy/diff'] = (r) {
        final from = int.parse(r.url.queryParameters['from']!);
        final to = int.parse(r.url.queryParameters['to']!);
        return http.Response(
          jsonEncode({
            'from': from,
            'to': to,
            'changes': [
              {'section': 'lockdown', 'kind': 'changed', 'old': from == 3, 'new': to == 2},
            ],
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpWithPlane(t, cp, const PolicyHistoryScreen(tenant: 'acme'));

      // Version 2 is at the end of page 1 while next=2: selecting it loads page 2 to compare 1 -> 2.
      await t.tap(find.byKey(const Key('policy_version_2')));
      await t.pumpAndSettle();
      final diffReq1 = cp.requests.lastWhere((r) => r.url.path.endsWith('/policy/diff'));
      expect(diffReq1.url.queryParameters, {'from': '1', 'to': '2'});
      expect(find.text('Version 1 to version 2'), findsOneWidget);

      // Switch comparison to "Version in force": compares 3 -> 2.
      await t.tap(find.byKey(const Key('policy_diff_compare_with')));
      await t.pumpAndSettle();
      await t.tap(find.text('Version in force').last);
      await t.pumpAndSettle();
      final diffReq2 = cp.requests.lastWhere((r) => r.url.path.endsWith('/policy/diff'));
      expect(diffReq2.url.queryParameters, {'from': '3', 'to': '2'});
      expect(find.text('Version 3 to version 2'), findsOneWidget);

      // Switch back to "Previous version" and pick the oldest version (1): shows no-previous text.
      await t.tap(find.byKey(const Key('policy_diff_compare_with')));
      await t.pumpAndSettle();
      await t.tap(find.text('Previous version').last);
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('policy_version_1')));
      await t.pumpAndSettle();
      expect(find.textContaining('oldest version kept'), findsOneWidget);
    });

    testWidgets('a slow old diff answer never replaces a newer selection', (t) async {
      final slowDiff = Completer<http.Response>();
      final client = MockClient((r) async {
        if (r.url.path == '/v1/admin/whoami') {
          return http.Response(jsonEncode({'role': 'super'}), 200);
        }
        if (r.url.path == '/v1/admin/tenants/acme/admin-tokens') {
          return http.Response(jsonEncode(<Object>[]), 200);
        }
        if (r.url.path == '/v1/admin/tenants/acme/policy/versions') {
          return http.Response(
            jsonEncode({
              'versions': [_versionJson(3, current: true), _versionJson(2), _versionJson(1, origin: 'baseline')],
              'next': 0,
            }),
            200,
          );
        }
        if (r.url.path == '/v1/admin/tenants/acme/policy/diff') {
          if (r.url.queryParameters['to'] == '3') {
            return slowDiff.future;
          }
          return http.Response(
            jsonEncode({
              'from': 1,
              'to': 2,
              'changes': [
                {'section': 'defaultAction', 'kind': 'changed', 'old': 'allow', 'new': 'block'},
              ],
            }),
            200,
          );
        }
        return http.Response(jsonEncode({'error': 'not found'}), 404);
      });

      desktopView(t);
      await t.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            httpClientProvider.overrideWithValue(client),
            apiBaseProvider.overrideWithValue(Uri.parse('https://cp.test:9443/admin/')),
            sessionProvider.overrideWith(_SignedIn.new),
          ],
          child: testApp(const PolicyHistoryScreen(tenant: 'acme')),
        ),
      );
      await t.pumpAndSettle();

      // Tap version 3 (starts slow diff), then immediately tap version 2 (fast diff).
      await t.tap(find.byKey(const Key('policy_version_3')));
      await t.pump();
      await t.tap(find.byKey(const Key('policy_version_2')));
      await t.pumpAndSettle();
      expect(find.text('Default action'), findsOneWidget);
      expect(find.text('block'), findsOneWidget);

      // Complete the slow answer for version 3: version 2's diff must stay shown.
      slowDiff.complete(
        http.Response(
          jsonEncode({
            'from': 2,
            'to': 3,
            'changes': [
              {'section': 'safeSearch', 'kind': 'changed', 'new': true},
            ],
          }),
          200,
        ),
      );
      await t.pumpAndSettle();
      expect(find.text('Default action'), findsOneWidget);
      expect(find.text('Force SafeSearch'), findsNothing);
    });
  });

  group('PolicyDiffView', () {
    testWidgets('renders every kind of change, hidden values, long lists, JSON toggle, omitted and empty', (t) async {
      desktopView(t);
      final diff = PolicyDiff.fromJson({
        'from': 1,
        'to': 2,
        'changes': [
          {'section': 'lockdown', 'kind': 'changed', 'new': true},
          {'section': 'dns.logQueries', 'kind': 'changed', 'old': true},
          {'section': 'ips.mode', 'kind': 'changed', 'old': 'prevent'},
          {
            'section': 'rules',
            'id': 'r1',
            'kind': 'added',
            'new': {'id': 'r1', 'action': 'allow', 'priority': 10},
          },
          {
            'section': 'rules',
            'kind': 'reordered',
            'old': ['a', 'b'],
            'new': ['b', 'a'],
          },
          {
            'section': 'mesh.rules',
            'id': 'm1',
            'kind': 'removed',
            'old': {'id': 'm1', 'protocol': 'tcp'},
          },
          {'section': 'web.headers', 'id': 'X-Org (a.example)', 'field': 'value', 'kind': 'changed', 'hidden': true},
          {
            'section': 'web.headers',
            'id': 'X-New (b.example)',
            'kind': 'added',
            'hidden': true,
            'new': {
              'domains': ['b.example'],
              'name': 'X-New',
              'value': null,
            },
          },
          {
            'section': 'categories',
            'kind': 'changed',
            'added': ['ads', 'malware'],
            'addedCount': 5,
            'removed': ['news'],
            'removedCount': 3,
          },
          {'section': 'customFuture.section', 'kind': 'changed', 'old': 'x', 'new': 'y'},
        ],
        'omitted': 4,
      });

      await t.pumpWidget(testApp(SingleChildScrollView(child: PolicyDiffView(diff: diff))));
      await t.pumpAndSettle();

      // Section titles (known and unknown raw path).
      expect(find.text('Lockdown'), findsOneWidget);
      expect(find.text('DNS · Log allowed queries'), findsOneWidget);
      expect(find.text('Intrusion prevention'), findsOneWidget);
      expect(find.text('Tenant rules'), findsOneWidget);
      expect(find.text('Mesh rules'), findsOneWidget);
      expect(find.text('Web inspection · Request headers'), findsOneWidget);
      expect(find.text('Web categories'), findsOneWidget);
      expect(find.text('customFuture.section'), findsOneWidget);

      // Kind badges.
      expect(find.text('Added'), findsNWidgets(2));
      expect(find.text('Removed'), findsOneWidget);
      expect(find.text('Changed'), findsNWidgets(6));
      expect(find.text('Order changed'), findsOneWidget);

      // Missing old/new values: off/on for booleans, not set otherwise.
      expect(find.text('off'), findsNWidgets(2));
      expect(find.text('on'), findsNWidgets(2));
      expect(find.text('prevent'), findsOneWidget);
      expect(find.text('not set'), findsOneWidget);

      // Hidden values.
      expect(find.text('The value changed (hidden)'), findsOneWidget);
      expect(find.textContaining('(hidden value)'), findsOneWidget);

      // Lists of values with truncation counts.
      expect(find.text('+ ads'), findsOneWidget);
      expect(find.text('+ malware'), findsOneWidget);
      expect(find.text('and 3 more'), findsOneWidget);
      expect(find.text('- news'), findsOneWidget);
      expect(find.text('and 2 more'), findsOneWidget);

      // Omitted changes.
      expect(find.text('4 more changes are not shown'), findsOneWidget);

      // Expandable JSON on added rule.
      final toggle = find.byKey(const Key('policy_diff_json_toggle_rules_0'));
      await t.ensureVisible(toggle);
      await t.tap(toggle);
      await t.pumpAndSettle();
      expect(find.textContaining('"priority": 10'), findsOneWidget);

      // A long list starts folded; unfolded, it still says how many names the server left out.
      final long = PolicyDiff(
        from: 1,
        to: 2,
        changes: [
          PolicyDiffEntry.fromJson({
            'section': 'categories',
            'kind': 'changed',
            'removed': [for (var i = 0; i < 20; i++) 'cat$i'],
            'removedCount': 25,
          }),
        ],
      );
      await t.pumpWidget(
        testApp(
          SingleChildScrollView(
            child: PolicyDiffView(key: UniqueKey(), diff: long),
          ),
        ),
      );
      await t.pumpAndSettle();
      expect(find.text('- cat7'), findsOneWidget);
      expect(find.text('- cat8'), findsNothing);
      await t.tap(find.text('Show 17 more'));
      await t.pumpAndSettle();
      expect(find.text('- cat19'), findsOneWidget);
      expect(find.text('and 5 more'), findsOneWidget);

      // Empty diff shows "No differences".
      await t.pumpWidget(testApp(PolicyDiffView(diff: PolicyDiff(from: 1, to: 1))));
      await t.pumpAndSettle();
      expect(find.text('No differences'), findsOneWidget);
    });
  });

  group('Restore flow, error handling, roles, unsaved edits and narrow layout', () {
    testWidgets('restore dialog runs requests in exact order, sends etag, and handles 412 reload', (t) async {
      var etag = '"v3"';
      var currentVersion = 3;
      var conflictOnce = true;
      final calls = <String>[];

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/admin-tokens', <Object>[]);
      cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) {
        calls.add('getPolicy:$etag');
        return http.Response(tenantPolicyJson, 200, headers: {'content-type': 'application/json', 'etag': etag});
      };
      cp.routes['GET /v1/admin/tenants/acme/policy/versions'] = (_) {
        calls.add('listVersions:$currentVersion');
        return http.Response(
          jsonEncode({
            'versions': [_versionJson(currentVersion, current: true), _versionJson(1, origin: 'baseline')],
            'next': 0,
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      };
      cp.routes['GET /v1/admin/tenants/acme/policy/diff'] = (r) {
        calls.add('diff:${r.url.queryParameters['from']}->${r.url.queryParameters['to']}');
        return http.Response(
          jsonEncode({
            'from': int.parse(r.url.queryParameters['from']!),
            'to': int.parse(r.url.queryParameters['to']!),
            'changes': [
              {'section': 'lockdown', 'kind': 'changed', 'old': true},
            ],
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      };
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/1/restore'] = (r) {
        calls.add('restore:${r.headers['If-Match']}');
        if (conflictOnce) {
          conflictOnce = false;
          etag = '"v4"';
          currentVersion = 4;
          return http.Response(jsonEncode({'error': 'policy changed'}), 412);
        }
        currentVersion = 5;
        etag = '"v5"';
        return http.Response(
          jsonEncode(_versionJson(5, origin: 'restore', restoredFrom: 1, current: true)),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpWithPlane(t, cp, const PolicyHistoryScreen(tenant: 'acme'));
      await t.tap(find.byKey(const Key('policy_version_1')));
      await t.pumpAndSettle();
      calls.clear();

      await t.tap(find.byKey(const Key('policy_history_restore')));
      await t.pumpAndSettle();

      expect(calls, ['getPolicy:"v3"', 'listVersions:3', 'diff:3->1']);
      expect(find.text('These settings change on all devices as soon as you restore:'), findsOneWidget);

      // First restore gets 412, shows message, and reloads the 3 requests in order.
      await t.enterText(find.byKey(const Key('policy_restore_note')), 'back to baseline');
      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pumpAndSettle();

      expect(find.text('The policy changed in the meantime. Check the changes again.'), findsOneWidget);
      expect(calls, [
        'getPolicy:"v3"',
        'listVersions:3',
        'diff:3->1',
        'restore:"v3"',
        'getPolicy:"v4"',
        'listVersions:4',
        'diff:4->1',
      ]);

      // Second restore uses the new etag and shows the snackbar.
      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pumpAndSettle();
      expect(calls, contains('restore:"v4"'));
      expect(calls.last, 'listVersions:5');
      expect(find.text('Version 1 restored as version 5'), findsOneWidget);
    });

    testWidgets('restore dialog handles 400 validation error and 410 erased error', (t) async {
      var status = 400;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v2"'})
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [_versionJson(2, current: true), _versionJson(1)],
          'next': 0,
        })
        ..json('GET /v1/admin/tenants/acme/policy/diff', {
          'from': 2,
          'to': 1,
          'changes': [
            {'section': 'lockdown', 'kind': 'changed', 'old': true},
          ],
        });
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/1/restore'] = (_) {
        if (status == 400) {
          return http.Response(jsonEncode({'error': 'unknown site', 'field': 'forwarding[0].via.site'}), 400);
        }
        return http.Response(jsonEncode({'error': 'erased'}), 410);
      };

      await _pumpWithPlane(t, cp, const PolicyRestoreDialog(tenant: 'acme', targetVersion: 1));

      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pumpAndSettle();
      expect(find.text('This version is no longer valid: forwarding[0].via.site: unknown site'), findsOneWidget);

      status = 410;
      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pumpAndSettle();
      expect(find.text('Content removed with a user it named'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_restore_confirm'))).onPressed, isNull);
    });

    testWidgets('restore button is disabled when there are no differences and while restoring', (t) async {
      final cpNoDiff = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v2"'})
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [_versionJson(2, current: true), _versionJson(1)],
          'next': 0,
        })
        ..json('GET /v1/admin/tenants/acme/policy/diff', {'from': 2, 'to': 1, 'changes': <Object>[]});

      await _pumpWithPlane(t, cpNoDiff, const PolicyRestoreDialog(tenant: 'acme', targetVersion: 1));
      expect(find.text('No differences'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_restore_confirm'))).onPressed, isNull);

      await t.pumpWidget(const SizedBox()); // a new ProviderScope below

      final restoreCompleter = Completer<http.Response>();
      final client = MockClient((r) async {
        if (r.url.path == '/v1/admin/tenants/acme/policy') {
          return http.Response(tenantPolicyJson, 200, headers: {'etag': '"v2"'});
        }
        if (r.url.path == '/v1/admin/tenants/acme/policy/versions') {
          return http.Response(
            jsonEncode({
              'versions': [_versionJson(2, current: true), _versionJson(1)],
              'next': 0,
            }),
            200,
          );
        }
        if (r.url.path == '/v1/admin/tenants/acme/policy/diff') {
          return http.Response(
            jsonEncode({
              'from': 2,
              'to': 1,
              'changes': [
                {'section': 'lockdown', 'kind': 'changed', 'old': true},
              ],
            }),
            200,
          );
        }
        if (r.url.path == '/v1/admin/tenants/acme/policy/versions/1/restore') {
          return restoreCompleter.future;
        }
        return http.Response(jsonEncode({'error': 'not found'}), 404);
      });

      desktopView(t);
      await t.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            httpClientProvider.overrideWithValue(client),
            apiBaseProvider.overrideWithValue(Uri.parse('https://cp.test:9443/admin/')),
            sessionProvider.overrideWith(_SignedIn.new),
          ],
          child: testApp(
            Builder(
              builder: (ctx) => TextButton(
                key: const Key('open_restore_dialog'),
                onPressed: () => showDialog<PolicyVersion>(
                  context: ctx,
                  barrierDismissible: false,
                  builder: (_) => const PolicyRestoreDialog(tenant: 'acme', targetVersion: 1),
                ),
                child: const Text('Open'),
              ),
            ),
          ),
        ),
      );
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('open_restore_dialog')));
      await t.pumpAndSettle();

      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pump();
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_restore_confirm'))).onPressed, isNull);
      expect(t.widget<TextButton>(find.byKey(const Key('policy_restore_cancel'))).onPressed, isNull);

      restoreCompleter.complete(
        http.Response(jsonEncode(_versionJson(3, origin: 'restore', restoredFrom: 1, current: true)), 200),
      );
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_restore_dialog')), findsNothing);
    });

    testWidgets('viewer role sees history and diffs but not the Restore button', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 'v1', 'tenantRole': 'viewer'})
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [_versionJson(2, current: true), _versionJson(1, origin: 'baseline')],
          'next': 0,
        })
        ..json('GET /v1/admin/tenants/acme/policy/diff', {
          'from': 1,
          'to': 2,
          'changes': [
            {'section': 'lockdown', 'kind': 'changed', 'new': true},
          ],
        });

      await _pumpWithPlane(t, cp, const PolicyHistoryScreen(tenant: 'acme'));
      await t.tap(find.byKey(const Key('policy_version_1')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_history_restore')), findsNothing);
    });

    testWidgets('unsaved edits are kept when looking, asked before Restore, and editor shows restored policy', (
      t,
    ) async {
      var restoredOnServer = false;
      final policyInitial = Map<String, dynamic>.from(jsonDecode(tenantPolicyJson) as Map<String, dynamic>)
        ..['lockdown'] = false;
      final policyRestored = Map<String, dynamic>.from(jsonDecode(tenantPolicyJson) as Map<String, dynamic>)
        ..['lockdown'] = true;

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.5.0',
          'features': ['policy-history'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[])
        ..json('GET /v1/admin/tenants/acme/admin-tokens', <Object>[]);
      cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) => http.Response(
        jsonEncode(restoredOnServer ? policyRestored : policyInitial),
        200,
        headers: {'content-type': 'application/json', 'etag': restoredOnServer ? '"v3"' : '"v2"'},
      );
      cp.routes['GET /v1/admin/tenants/acme/policy/versions'] = (_) => http.Response(
        jsonEncode({
          'versions': [
            if (restoredOnServer) _versionJson(3, origin: 'restore', restoredFrom: 1, current: true),
            _versionJson(2, current: !restoredOnServer),
            _versionJson(1, origin: 'baseline'),
          ],
          'next': 0,
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['GET /v1/admin/tenants/acme/policy/diff'] = (r) => http.Response(
        jsonEncode({
          'from': int.parse(r.url.queryParameters['from']!),
          'to': int.parse(r.url.queryParameters['to']!),
          'changes': [
            {'section': 'lockdown', 'kind': 'changed', 'new': true},
          ],
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/1/restore'] = (_) {
        restoredOnServer = true;
        return http.Response(
          jsonEncode(_versionJson(3, origin: 'restore', restoredFrom: 1, current: true)),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpWithPlane(t, cp, const PolicyScreen());

      // Edit the policy so it has unsaved changes.
      await t.tap(find.byKey(const Key('allow_user_rules')));
      await t.pumpAndSettle();
      expect(find.text('Unsaved changes'), findsOneWidget);

      // Opening History does not ask to discard changes.
      await t.tap(find.byKey(const Key('policy_history')));
      await t.pumpAndSettle();
      expect(find.text('Policy history'), findsOneWidget);
      expect(find.text('Discard unsaved changes?'), findsNothing);

      // Going back without restoring keeps unsaved changes.
      await t.tap(find.byKey(const Key('policy_history_back')));
      await t.pumpAndSettle();
      expect(find.text('Unsaved changes'), findsOneWidget);

      // Open History again, select version 1, tap Restore: asks with confirmDiscardChanges first.
      await t.tap(find.byKey(const Key('policy_history')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('policy_version_1')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('policy_history_restore')));
      await t.pumpAndSettle();
      expect(find.text('Discard unsaved changes?'), findsOneWidget);

      // Cancel keeps us out of the Restore dialog.
      await t.tap(find.text('Cancel'));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_restore_dialog')), findsNothing);

      // Confirm opens Restore dialog and completes restore.
      await t.tap(find.byKey(const Key('policy_history_restore')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('confirm_discard')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_restore_dialog')), findsOneWidget);

      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pumpAndSettle();
      expect(find.text('Version 1 restored as version 3'), findsOneWidget);

      // Going back to the Policy editor shows the restored policy (lockdown is now true, no unsaved edits).
      await t.tap(find.byKey(const Key('policy_history_back')));
      await t.pumpAndSettle();
      expect(t.widget<SwitchListTile>(find.byKey(const Key('lockdown'))).value, isTrue);
      expect(find.text('Unsaved changes'), findsNothing);
    });

    testWidgets('closes when another screen or another tenant is chosen', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
          {'id': 'beta', 'name': 'Beta'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.5.0',
          'features': ['policy-history'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'});
      for (final id in ['acme', 'beta']) {
        cp
          ..json('GET /v1/admin/tenants/$id/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v1"'})
          ..json('GET /v1/admin/tenants/$id/sites', <Object>[])
          ..json('GET /v1/admin/tenants/$id/admin-tokens', <Object>[])
          ..json('GET /v1/admin/tenants/$id/users', <Object>[])
          ..json('GET /v1/admin/tenants/$id/policy/versions', {
            'versions': [_versionJson(1, current: true)],
            'next': 0,
          });
      }
      desktopView(t);
      await t.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
          child: const AdminApp(),
        ),
      );
      await t.pumpAndSettle();
      final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));

      Future<void> openHistory() async {
        container.read(routerProvider).go('/policy');
        await t.pumpAndSettle();
        await t.tap(find.byKey(const Key('policy_history')));
        await t.pumpAndSettle();
        expect(find.byType(PolicyHistoryScreen), findsOneWidget);
      }

      await openHistory();
      container.read(routerProvider).go('/users');
      await t.pumpAndSettle();
      expect(find.byType(PolicyHistoryScreen, skipOffstage: false), findsNothing);

      await openHistory();
      container.read(selectedTenantProvider.notifier).select('beta');
      await t.pumpAndSettle();
      expect(find.byType(PolicyHistoryScreen, skipOffstage: false), findsNothing);
      expect(find.byType(PolicyScreen), findsOneWidget);
    });

    testWidgets('works at 360 px width without overflow', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/admin-tokens', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v3"'})
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [
            _versionJson(3, note: 'A fairly long note describing why this policy change happened', current: true),
            _versionJson(2, note: 'Previous change'),
            _versionJson(1, origin: 'baseline'),
          ],
          'next': 0,
        })
        ..json('GET /v1/admin/tenants/acme/policy/diff', {
          'from': 1,
          'to': 2,
          'changes': [
            {
              'section': 'rules',
              'id': 'very-long-rule-identifier-for-narrow-screens',
              'field': 'match.domains',
              'kind': 'changed',
              'added': ['sub.very-long-domain-name.example.com'],
              'addedCount': 2,
              'removed': ['old.example.com'],
              'removedCount': 1,
            },
            {'section': 'lockdown', 'kind': 'changed', 'new': true},
          ],
          'omitted': 2,
        });

      await _pumpWithPlane(t, cp, const PolicyHistoryScreen(tenant: 'acme'), size: const Size(360, 800));
      expect(find.text('Version 3'), findsOneWidget);

      // Tap version 2 -> switches to single-pane detail view with diff at 360 px.
      await t.tap(find.byKey(const Key('policy_version_2')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_history_back_to_list')), findsOneWidget);
      expect(find.byKey(const Key('policy_history_restore')), findsOneWidget);
      expect(find.text('Tenant rules'), findsOneWidget);

      // Open Restore dialog at 360 px width.
      await t.tap(find.byKey(const Key('policy_history_restore')));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('policy_restore_dialog')), findsOneWidget);
      expect(find.text('These settings change on all devices as soon as you restore:'), findsOneWidget);
    });
  });
}
