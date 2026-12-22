import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/policy_models.dart';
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

Map<String, dynamic> _policy({List<Map<String, dynamic>> forwarders = const []}) => {
  'defaultAction': 'allow',
  'decideDefault': 'allow',
  'dns': {
    'blockResponse': 'nxdomain',
    'redirectQueries': true,
    'zone': 'corp.internal',
    'records': <Object>[],
    'forwarders': forwarders,
    'allowDomains': <Object>[],
    'blockDomains': <Object>[],
    'logQueries': false,
  },
  'customLists': <Object>[],
  'builtinLists': <Object>[],
};

void main() {
  test('DnsForwarder JSON round trip omits empty connectorGroup and keeps non-empty', () {
    final withoutGroup = DnsForwarder.fromJson({
      'zone': 'public.example.com',
      'servers': ['1.1.1.1', '8.8.8.8:53'],
    });
    expect(withoutGroup.connectorGroup, '');
    final withoutJson = withoutGroup.toJson();
    expect(withoutJson.containsKey('connectorGroup'), isFalse);
    expect(withoutJson['zone'], 'public.example.com');
    expect(withoutJson['servers'], ['1.1.1.1', '8.8.8.8:53']);
    expect(withoutGroup.copy().connectorGroup, '');

    final withGroup = DnsForwarder.fromJson({
      'zone': 'corp.internal',
      'servers': ['10.0.0.53'],
      'connectorGroup': 'dc1',
    });
    expect(withGroup.connectorGroup, 'dc1');
    final withJson = withGroup.toJson();
    expect(withJson['connectorGroup'], 'dc1');
    expect(DnsForwarder.fromJson(withJson).connectorGroup, 'dc1');
    expect(withGroup.copy().connectorGroup, 'dc1');

    final policyCopy = DnsPolicy(forwarders: [withGroup, withoutGroup]).copy();
    expect(policyCopy.forwarders.map((f) => f.connectorGroup).toList(), ['dc1', '']);
  });

  test('isPrivateIPOrIPPort distinguishes private and public servers', () {
    for (final priv in [
      '10.0.0.53',
      '10.0.0.53:53',
      '172.16.0.1',
      '172.31.255.254:5353',
      '192.168.1.1',
      '100.64.0.1',
      '100.127.255.254:53',
      '127.0.0.1',
      '169.254.1.1',
      '0.0.0.0',
      'fc00::1',
      '[fd12::1]:53',
      'fe80::1',
      '[febf::1]:5353',
      '::1',
      '[::1]:53',
      '::',
    ]) {
      expect(isPrivateIPOrIPPort(priv), isTrue, reason: priv);
    }
    for (final pub in [
      '1.1.1.1',
      '8.8.8.8:53',
      '172.15.255.255',
      '172.32.0.1',
      '100.63.255.255',
      '100.128.0.1',
      '2001:4860:4860::8888',
      '[2606:4700:4700::1111]:53',
    ]) {
      expect(isPrivateIPOrIPPort(pub), isFalse, reason: pub);
    }
  });

  testWidgets('private server with Edge selected shows error and does not close dialog', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/blocklists', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/policy', _policy())
      ..json('GET /v1/admin/tenants/acme/connectors', [
        {'id': 'c1', 'tenantId': 'acme', 'name': 'dc1-a', 'group': 'dc1', 'revoked': false},
        {'id': 'c2', 'tenantId': 'acme', 'name': 'rev-a', 'group': 'revoked-grp', 'revoked': true},
      ]);

    await _pump(t, cp, const DnsScreen());

    await t.scrollUntilVisible(
      find.byKey(const ValueKey('forwarder_add')),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await t.ensureVisible(find.byKey(const ValueKey('forwarder_add')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const ValueKey('forwarder_add')));
    await t.pumpAndSettle();

    expect(find.text('A connector of this group asks the servers from the company network.'), findsOneWidget);

    await t.enterText(find.byKey(const ValueKey('forwarder_zone')), 'ad.example.com');
    await t.enterText(find.byKey(const ValueKey('forwarder_servers')), '10.0.0.53');

    await t.tap(find.byKey(const ValueKey('forwarder_connector_group')));
    await t.pumpAndSettle();
    expect(find.text('revoked-grp'), findsNothing);
    await t.tap(find.text('Edge (public servers only)').last);
    await t.pumpAndSettle();

    await t.tap(find.byKey(const ValueKey('forwarder_dialog_submit')));
    await t.pumpAndSettle();

    expect(find.text('These servers are not public: choose the connector group that reaches them'), findsOneWidget);
    expect(find.byKey(const ValueKey('forwarder_dialog_submit')), findsOneWidget);
    expect(cp.requests.where((r) => r.method == 'PUT'), isEmpty);
  });

  testWidgets('forwarder with connector group selected is saved with that group', (t) async {
    Map<String, dynamic>? putBody;

    final cp = FakeControlPlane()
      ..json('GET /v1/admin/blocklists', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', [
        {'id': 'c1', 'tenantId': 'acme', 'name': 'dc1-a', 'group': 'dc1', 'revoked': false},
        {'id': 'c2', 'tenantId': 'acme', 'name': 'eu-a', 'group': 'eu-west', 'revoked': false},
      ]);

    cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) =>
        http.Response(jsonEncode(_policy()), 200, headers: {'content-type': 'application/json', 'etag': '"etag-1"'});

    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      putBody = jsonDecode(r.body) as Map<String, dynamic>;
      return http204();
    };

    await _pump(t, cp, const DnsScreen());

    await t.scrollUntilVisible(
      find.byKey(const ValueKey('forwarder_add')),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await t.ensureVisible(find.byKey(const ValueKey('forwarder_add')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const ValueKey('forwarder_add')));
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const ValueKey('forwarder_zone')), 'ad.example.com');
    await t.enterText(find.byKey(const ValueKey('forwarder_servers')), '10.0.0.53:53');

    await t.tap(find.byKey(const ValueKey('forwarder_connector_group')));
    await t.pumpAndSettle();
    await t.tap(find.text('eu-west').last);
    await t.pumpAndSettle();

    await t.tap(find.byKey(const ValueKey('forwarder_dialog_submit')));
    await t.pumpAndSettle();

    expect(find.byKey(const ValueKey('forwarder_dialog_submit')), findsNothing);
    expect(find.text('Through'), findsOneWidget);
    expect(find.text('ad.example.com'), findsOneWidget);
    expect(find.text('eu-west'), findsOneWidget);

    await t.tap(find.byKey(const ValueKey('dns_save')));
    await t.pumpAndSettle();

    expect(putBody, isNotNull);
    final dns = putBody!['dns'] as Map<String, dynamic>;
    final forwarders = dns['forwarders'] as List;
    expect(forwarders.length, 1);
    expect(forwarders.first, {
      'zone': 'ad.example.com',
      'servers': ['10.0.0.53:53'],
      'connectorGroup': 'eu-west',
    });
  });

  testWidgets('existing forwarder keeps group even if missing from tenant connector list', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/blocklists', const <Object>[])
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        _policy(
          forwarders: [
            {
              'zone': 'pub.example.com',
              'servers': ['1.1.1.1'],
            },
            {
              'zone': 'legacy.internal',
              'servers': ['10.0.0.53'],
              'connectorGroup': 'removed-group',
            },
          ],
        ),
      )
      ..json('GET /v1/admin/tenants/acme/connectors', [
        {'id': 'c1', 'tenantId': 'acme', 'name': 'dc1-a', 'group': 'dc1', 'revoked': false},
      ]);

    await _pump(t, cp, const DnsScreen());

    await t.scrollUntilVisible(
      find.byKey(const ValueKey('forwarder_edit_legacy.internal')),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await t.ensureVisible(find.byKey(const ValueKey('forwarder_edit_legacy.internal')));
    await t.pumpAndSettle();

    expect(find.text('Edge (public servers only)'), findsOneWidget);
    expect(find.text('removed-group'), findsOneWidget);

    await t.tap(find.byKey(const ValueKey('forwarder_edit_legacy.internal')));
    await t.pumpAndSettle();

    expect(find.byKey(const ValueKey('forwarder_connector_group')), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('forwarder_dialog_submit')));
    await t.pumpAndSettle();

    expect(find.byKey(const ValueKey('forwarder_dialog_submit')), findsNothing);
    expect(find.text('removed-group'), findsOneWidget);
  });
}
