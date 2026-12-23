import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/dns_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pump(WidgetTester t, FakeControlPlane cp, Widget screen, {KeyValueStore? persistent}) async {
  desktopView(t);
  cp.json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't1'});
  cp.json('GET /v1/admin/tenants', [
    {'id': 'acme', 'name': 'Acme'},
  ]);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        ...overridesFor(cp, persistent: persistent),
        sessionProvider.overrideWith(_SignedIn.new),
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 11, 20, 10)),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

Map<String, dynamic> _policyVersion({required String ruleId, required String domain, required String zone}) => {
  'defaultAction': 'allow',
  'decideDefault': 'allow',
  'rules': [
    {
      'id': ruleId,
      'source': 'tenant',
      'priority': 10,
      'action': 'block',
      'match': {
        'domains': [domain],
      },
      'log': false,
    },
  ],
  'dns': {
    'blockResponse': 'nxdomain',
    'redirectQueries': false,
    'zone': zone,
    'records': <Object>[],
    'forwarders': <Object>[],
    'allowDomains': <Object>[],
    'blockDomains': <Object>[],
    'logQueries': false,
  },
  'customLists': <Object>[],
  'builtinLists': <Object>[],
};

void main() {
  testWidgets('Reload then edit DNS and Save keeps the reloaded non-DNS policy and sends the new If-Match', (t) async {
    var gets = 0;
    Map<String, dynamic>? putBody;
    String? putIfMatch;

    final versionA = _policyVersion(ruleId: 'rule-a', domain: 'old.example', zone: 'a.internal');
    final versionB = _policyVersion(ruleId: 'rule-b', domain: 'new.example', zone: 'b.internal');

    final cp = FakeControlPlane()
      ..json('GET /v1/admin/blocklists', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[]);

    cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) {
      gets++;
      if (gets == 1) {
        return http.Response(jsonEncode(versionA), 200, headers: {'content-type': 'application/json', 'etag': '"a"'});
      }
      return http.Response(jsonEncode(versionB), 200, headers: {'content-type': 'application/json', 'etag': '"b"'});
    };

    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      putBody = jsonDecode(r.body) as Map<String, dynamic>;
      putIfMatch = r.headers['If-Match'];
      return http204(headers: {'etag': '"c"'});
    };

    await _pump(t, cp, const DnsScreen());

    expect(t.widget<TextFormField>(find.byKey(const ValueKey('dns_zone'))).controller!.text, 'a.internal');

    await t.tap(find.byKey(const ValueKey('dns_reload')));
    await t.pumpAndSettle();

    expect(t.widget<TextFormField>(find.byKey(const ValueKey('dns_zone'))).controller!.text, 'b.internal');

    await t.tap(find.byKey(const ValueKey('dns_redirect_queries')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const ValueKey('dns_save')));
    await t.pumpAndSettle();

    expect(putIfMatch, '"b"');
    expect(putBody, isNotNull);
    final rules = (putBody!['rules'] as List).cast<Map<String, dynamic>>();
    expect(rules, hasLength(1));
    expect(rules.single['id'], 'rule-b');
    final dns = putBody!['dns'] as Map<String, dynamic>;
    expect(dns['zone'], 'b.internal');
    expect(dns['redirectQueries'], isTrue);
  });

  testWidgets('a second save uses the saved policy base and updated ETag', (t) async {
    final puts = <(String?, Map<String, dynamic>)>[];

    final cp = FakeControlPlane()
      ..json('GET /v1/admin/blocklists', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[]);

    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      puts.add((r.headers['If-Match'], jsonDecode(r.body) as Map<String, dynamic>));
      return http204(headers: {'etag': puts.length == 1 ? '"b"' : '"c"'});
    };

    final initial = TenantPolicy.fromJson(_policyVersion(ruleId: 'rule-a', domain: 'old.example', zone: 'a.internal'))
      ..etag = '"a"';

    await _pump(t, cp, DnsEditorView(tenant: 'acme', initial: initial));

    await t.tap(find.byKey(const ValueKey('dns_redirect_queries')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const ValueKey('dns_save')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const ValueKey('dns_log_queries')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const ValueKey('dns_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(2));
    expect(puts[0].$1, '"a"');
    expect((puts[0].$2['dns'] as Map<String, dynamic>)['redirectQueries'], isTrue);
    expect((puts[0].$2['dns'] as Map<String, dynamic>)['logQueries'], isNot(isTrue));

    expect(puts[1].$1, '"b"');
    expect((puts[1].$2['dns'] as Map<String, dynamic>)['redirectQueries'], isTrue);
    expect((puts[1].$2['dns'] as Map<String, dynamic>)['logQueries'], isTrue);
  });

  testWidgets('Reload with unsaved edits asks first and Cancel discards nothing', (t) async {
    var gets = 0;
    final versionA = _policyVersion(ruleId: 'rule-a', domain: 'old.example', zone: 'a.internal');
    final versionB = _policyVersion(ruleId: 'rule-b', domain: 'new.example', zone: 'b.internal');

    final cp = FakeControlPlane()
      ..json('GET /v1/admin/blocklists', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[]);

    cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) {
      gets++;
      final body = gets == 1 ? versionA : versionB;
      return http.Response(jsonEncode(body), 200, headers: {'content-type': 'application/json', 'etag': '"$gets"'});
    };

    await _pump(t, cp, const DnsScreen());
    expect(gets, 1);

    await t.tap(find.byKey(const ValueKey('dns_redirect_queries')));
    await t.pumpAndSettle();
    expect(t.widget<SwitchListTile>(find.byKey(const ValueKey('dns_redirect_queries'))).value, isTrue);

    await t.tap(find.byKey(const ValueKey('dns_reload')));
    await t.pumpAndSettle();

    expect(find.text('Discard unsaved changes?'), findsOneWidget);
    expect(find.byKey(const Key('confirm_discard')), findsOneWidget);

    await t.tap(find.text('Cancel'));
    await t.pumpAndSettle();

    expect(gets, 1);
    expect(t.widget<SwitchListTile>(find.byKey(const ValueKey('dns_redirect_queries'))).value, isTrue);

    await t.tap(find.byKey(const ValueKey('dns_reload')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('confirm_discard')));
    await t.pumpAndSettle();

    expect(gets, 2);
    expect(t.widget<TextFormField>(find.byKey(const ValueKey('dns_zone'))).controller!.text, 'b.internal');
    expect(t.widget<SwitchListTile>(find.byKey(const ValueKey('dns_redirect_queries'))).value, isFalse);
  });
}
