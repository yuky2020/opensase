import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:http/http.dart' as http;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/app.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/infra_screens.dart';
import 'package:opensase_admin/src/ui/overview_screen.dart';
import 'package:opensase_admin/src/ui/web_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

final _now = DateTime.utc(2026, 12, 19, 10);

Future<void> _pump(WidgetTester t, FakeControlPlane cp, Widget screen) async {
  desktopView(t);
  cp.json('GET /v1/admin/tenants', [
    {'id': 'acme', 'name': 'Acme'},
  ]);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        ...overridesFor(cp),
        sessionProvider.overrideWith(_SignedIn.new),
        clockProvider.overrideWithValue(() => _now),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

Map<String, Object?> _node(
  String id, {
  List<String> edges = const ['edge-1'],
  List<String> connected = const ['edge-1'],
  String lastSeen = '2026-12-19T09:59:30Z',
  String built = '2026-12-10T00:00:00Z',
  bool revoked = false,
  bool safeCopies = false,
}) => {
  'id': id,
  'name': 'node-$id',
  'edges': edges,
  'createdAt': '2026-12-01T00:00:00Z',
  'enrolled': true,
  'revoked': revoked,
  'lastSeen': lastSeen,
  'edgesConnected': connected,
  'slots': 2,
  'inUse': 1,
  'version': 'v0.9.0',
  'chromiumVersion': '142.0.7444.59',
  'chromiumBuilt': built,
  if (safeCopies) 'safeCopies': true,
};

void main() {
  test('WebPolicy isolate outcome', () {
    final p = WebPolicy.fromJson({
      'inspect': true,
      'rules': [
        {
          'id': 'iso',
          'domains': ['risky.example'],
          'action': 'isolate',
        },
      ],
      'categoryRules': [
        {'category': 'newly-registered', 'action': 'isolate'},
        {'category': 'gambling', 'action': 'readonly'},
      ],
    });
    expect(p.isolateCategories, ['newly-registered']);
    expect(p.readOnlyCategories, ['gambling']);
    expect(p.usesIsolate, isTrue);
    expect(WebPolicy().usesIsolate, isFalse);
  });

  test('WebPolicy isolation safe-copy round-trip', () {
    final raw = <String, dynamic>{
      'inspect': true,
      'isolation': {'downloads': 'safe-copy'},
    };
    final p = WebPolicy.fromJson(raw);
    expect(p.isolationDownloads, 'safe-copy');
    expect(p.safeCopies, isTrue);
    expect(p.toJson(), raw);
    expect(WebPolicy().toJson().containsKey('isolation'), isFalse);
    expect(WebPolicy(isolationDownloads: 'safe-copy').isEmpty, isFalse);
  });

  test('isolation node health', () {
    final n = AdminIsolationNode.fromJson(_node('a', built: '2026-11-20T00:00:00Z'));
    expect(n.isOnline(_now), isTrue);
    expect(n.isOnline(_now.add(const Duration(minutes: 5))), isFalse);
    expect(n.chromiumOutdated(_now), isTrue, reason: '29 days old');
    expect(AdminIsolationNode.fromJson(_node('b')).chromiumOutdated(_now), isFalse, reason: '9 days old');
    expect(AdminIsolationNode.fromJson(_node('c', revoked: true)).isOnline(_now), isFalse);
  });

  testWidgets('isolation nodes: status, capacity, old Chromium and an Edge without a node', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/isolation-nodes', [
        _node('a', edges: ['edge-1', 'edge-2'], built: '2026-11-20T00:00:00Z'),
        _node('b', lastSeen: '2026-12-19T09:00:00Z', connected: []),
      ]);
    await _pump(t, cp, const IsolationNodesScreen());
    expect(find.text('node-a'), findsOneWidget);
    expect(find.text('Online'), findsOneWidget);
    expect(find.text('Offline'), findsOneWidget);
    expect(find.text('1/2'), findsNWidgets(3)); // node a: edges and sessions; node b: sessions
    expect(find.text('v0.9.0 · Chromium 142.0.7444.59'), findsNWidgets(2));
    expect(find.byKey(const Key('isolation_chromium_old_a')), findsOneWidget);
    expect(find.byKey(const Key('isolation_chromium_old_b')), findsNothing);
    // edge-2 is assigned to node a, which is connected only to edge-1; node b is connected to none.
    expect(find.byKey(const Key('isolation_uncovered_edge-2')), findsOneWidget);
    expect(find.byKey(const Key('isolation_uncovered_edge-1')), findsNothing);
  });

  testWidgets('isolation nodes: shows safe copies when a node has a converter', (t) async {
    final cp = FakeControlPlane()..json('GET /v1/admin/isolation-nodes', [_node('a', safeCopies: true), _node('b')]);
    await _pump(t, cp, const IsolationNodesScreen());
    expect(find.text('v0.9.0 · Chromium 142.0.7444.59 · safe copies'), findsOneWidget);
    expect(find.text('v0.9.0 · Chromium 142.0.7444.59'), findsOneWidget);
  });

  testWidgets('isolation nodes: the key is shown once; revoke asks first', (t) async {
    Object? body;
    final cp = FakeControlPlane()..json('GET /v1/admin/isolation-nodes', [_node('a')]);
    cp.routes['POST /v1/admin/isolation-nodes'] = (r) {
      body = jsonDecode(r.body);
      return http.Response(
        jsonEncode({'node': _node('n2', connected: []), 'provisioningKey': 'iso_secret'}),
        201,
        headers: {'content-type': 'application/json'},
      );
    };
    cp.routes['POST /v1/admin/isolation-nodes/a/revoke'] = (_) => http204();
    await _pump(t, cp, const IsolationNodesScreen());

    await t.tap(find.byKey(const Key('isolation_node_create')));
    await t.pumpAndSettle();
    final fields = find.byType(TextFormField);
    await t.enterText(fields.at(0), 'node-2');
    await t.enterText(fields.at(1), 'edge-1, edge-2');
    await t.tap(find.descendant(of: find.byType(AlertDialog), matching: find.byType(FilledButton)));
    await t.pumpAndSettle();
    expect(body, {
      'name': 'node-2',
      'edges': ['edge-1', 'edge-2'],
    });
    expect(find.text('iso_secret'), findsOneWidget);
    await t.tap(find.text('Close'));
    await t.pumpAndSettle();
    expect(find.text('iso_secret'), findsNothing);

    await t.ensureVisible(find.byKey(const Key('revoke_a')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('revoke_a')));
    await t.pumpAndSettle();
    expect(find.text('Revoke node-a?'), findsOneWidget);
    await t.tap(find.byKey(const Key('confirm_revoke')));
    await t.pumpAndSettle();
    expect(
      cp.requests.where((r) => r.url.path.endsWith('/revoke')).single.url.path,
      '/v1/admin/isolation-nodes/a/revoke',
    );
  });

  group('web: isolate outcome', () {
    FakeControlPlane cp({
      required bool available,
      required bool inspect,
      int oldClients = 0,
      bool safeCopies = false,
      String isolationDownloads = '',
    }) => FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/isolation', {
        'available': available,
        'sessions': 3,
        'oldClients': oldClients,
        'safeCopies': safeCopies,
      })
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        {
          'defaultAction': 'allow',
          'decideDefault': 'allow',
          'web': {
            'inspect': inspect,
            if (isolationDownloads.isNotEmpty) 'isolation': {'downloads': isolationDownloads},
          },
        },
        headers: {'etag': '"v1"'},
      );

    Future<void> reveal(WidgetTester t) async {
      await t.scrollUntilVisible(
        find.byKey(const Key('web_isolate_categories')),
        300,
        scrollable: find.byType(Scrollable).first,
      );
      await t.pumpAndSettle();
    }

    Future<void> revealSafeCopies(WidgetTester t) async {
      await t.scrollUntilVisible(
        find.byKey(const Key('web_isolate_safe_copies')),
        300,
        scrollable: find.byType(Scrollable).first,
      );
      await t.pumpAndSettle();
    }

    Future<String?> addIsolateRule(WidgetTester t) async {
      await t.scrollUntilVisible(
        find.byKey(const Key('web_add_rule')),
        -300,
        scrollable: find.byType(Scrollable).first,
      );
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('web_add_rule')));
      await t.pumpAndSettle();
      final fields = find.byType(TextFormField);
      await t.enterText(fields.at(0), 'iso');
      await t.enterText(fields.at(1), 'risky.example');
      await t.enterText(fields.at(4), 'isolate');
      await t.tap(find.descendant(of: find.byType(AlertDialog), matching: find.byType(FilledButton)));
      await t.pumpAndSettle();
      final err = find.descendant(of: find.byType(AlertDialog), matching: find.textContaining('isolat'));
      return err.evaluate().isEmpty ? null : 'dialog still open';
    }

    testWidgets('no node: the reason is shown and the rule is refused', (t) async {
      await _pump(t, cp(available: false, inspect: true), const WebScreen());
      await reveal(t);
      expect(find.byKey(const Key('web_isolate_blocked')), findsOneWidget);
      expect(find.text('No isolation node is available'), findsOneWidget);
      await addIsolateRule(t);
      expect(find.text('No isolation node is available'), findsWidgets);
      expect(find.byKey(const Key('web_rule_iso')), findsNothing);
    });

    testWidgets('inspection off: asks to turn it on first', (t) async {
      await _pump(t, cp(available: true, inspect: false), const WebScreen());
      await reveal(t);
      expect(find.text('Turn on TLS inspection first'), findsOneWidget);
      await addIsolateRule(t);
      expect(find.byKey(const Key('web_rule_iso')), findsNothing);
    });

    testWidgets('available: rule and category are saved; old clients and sessions are shown', (t) async {
      Object? put;
      final c = cp(available: true, inspect: true, oldClients: 4)
        ..json(
          'GET /v1/admin/tenants/acme/policy',
          {
            'defaultAction': 'allow',
            'decideDefault': 'allow',
            'web': {'inspect': true},
          },
          headers: {'etag': '"v1"'},
        );
      c.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
        put = jsonDecode(r.body);
        return http204();
      };
      await _pump(t, c, const WebScreen());
      await reveal(t);
      expect(find.byKey(const Key('web_isolate_blocked')), findsNothing);
      expect(find.text('4 devices run a client too old for isolation: they get a block'), findsOneWidget);
      expect(find.text('Open sessions: 3'), findsOneWidget);
      expect(await addIsolateRule(t), isNull);
      expect(find.byKey(const Key('web_rule_iso')), findsOneWidget);
      expect(find.text('Isolate'), findsOneWidget);
      await reveal(t);

      final cats = find.descendant(
        of: find.byKey(const Key('web_isolate_categories')),
        matching: find.byType(TextField),
      );
      await t.ensureVisible(cats);
      await t.enterText(cats, 'newly-registered');
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('web_save')));
      await t.pumpAndSettle();
      final web = (put! as Map)['web'] as Map;
      expect(web['rules'], [
        {
          'id': 'iso',
          'domains': ['risky.example'],
          'action': 'isolate',
        },
      ]);
      expect(web['categoryRules'], [
        {'category': 'newly-registered', 'action': 'isolate'},
      ]);
    });

    testWidgets('safe copies: available with converter turns on and saves', (t) async {
      Object? put;
      final c = cp(available: true, inspect: true, safeCopies: true);
      c.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
        put = jsonDecode(r.body);
        return http204();
      };
      await _pump(t, c, const WebScreen());
      await revealSafeCopies(t);
      final tile = find.byKey(const Key('web_isolate_safe_copies'));
      expect(t.widget<SwitchListTile>(tile).value, isFalse);
      expect(t.widget<SwitchListTile>(tile).onChanged, isNotNull);
      expect(find.byKey(const Key('web_safe_copies_unavailable')), findsNothing);
      await t.ensureVisible(tile);
      await t.pumpAndSettle();
      await t.tap(tile);
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('web_save')));
      await t.pumpAndSettle();
      final web = (put! as Map)['web'] as Map;
      expect(web['isolation'], {'downloads': 'safe-copy'});
    });

    testWidgets('safe copies: without converter the switch is disabled and unavailable text is shown', (t) async {
      await _pump(t, cp(available: true, inspect: true, safeCopies: false), const WebScreen());
      await revealSafeCopies(t);
      final tile = find.byKey(const Key('web_isolate_safe_copies'));
      expect(t.widget<SwitchListTile>(tile).value, isFalse);
      expect(t.widget<SwitchListTile>(tile).onChanged, isNull);
      expect(find.byKey(const Key('web_safe_copies_unavailable')), findsOneWidget);
      expect(find.text('No connected isolation node can make safe copies'), findsOneWidget);
    });

    testWidgets('safe copies: on without converter can be turned off and clears isolation', (t) async {
      Object? put;
      final c = cp(available: true, inspect: true, safeCopies: false, isolationDownloads: 'safe-copy');
      c.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
        put = jsonDecode(r.body);
        return http204();
      };
      await _pump(t, c, const WebScreen());
      await revealSafeCopies(t);
      final tile = find.byKey(const Key('web_isolate_safe_copies'));
      expect(t.widget<SwitchListTile>(tile).value, isTrue);
      expect(t.widget<SwitchListTile>(tile).onChanged, isNotNull);
      expect(find.byKey(const Key('web_safe_copies_unavailable')), findsOneWidget);
      await t.ensureVisible(tile);
      await t.pumpAndSettle();
      await t.tap(tile);
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('web_save')));
      await t.pumpAndSettle();
      final web = (put! as Map)['web'] as Map;
      expect(web.containsKey('isolation'), isFalse);
    });
  });

  testWidgets('only the super-admin sees the Isolation nodes page', (t) async {
    Future<void> app(String role) async {
      final tab = MemoryStore()
        ..write(tokenKey, 'good-token')
        ..write(onboardingSessionKey, '1');
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/whoami', {'role': role, if (role == 'tenant') 'tenantId': 'acme'})
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ]);
      desktopView(t);
      await t.pumpWidget(
        ProviderScope(
          key: UniqueKey(),
          retry: (_, _) => null,
          overrides: [
            ...overridesFor(cp, tab: tab),
            clockProvider.overrideWithValue(() => _now),
          ],
          child: const AdminApp(),
        ),
      );
      await t.pumpAndSettle();
    }

    await app('tenant');
    expect(find.text('Isolation nodes'), findsNothing);
    await app('super');
    expect(find.text('Isolation nodes'), findsOneWidget);
  });
}
