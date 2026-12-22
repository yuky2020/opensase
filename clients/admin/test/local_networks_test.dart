import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/policy_editor.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/data/validation.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pumpPolicy(WidgetTester t, FakeControlPlane cp) async {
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
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 12, 9, 12)),
      ],
      child: testApp(const PolicyScreen()),
    ),
  );
  await t.pumpAndSettle();
}

Future<PolicyEditor> _pumpForm(WidgetTester t, TenantPolicy initial) async {
  desktopView(t);
  final editor = PolicyEditor(initial);
  addTearDown(editor.dispose);
  await t.pumpWidget(
    testApp(
      ListenableBuilder(
        listenable: editor,
        builder: (context, _) => PolicyForm(editor: editor),
      ),
    ),
  );
  await t.pumpAndSettle();
  return editor;
}

void main() {
  test('TenantPolicy JSON round trip for excludedNetworks and enforceFullTunnel', () {
    final empty = TenantPolicy();
    final emptyJson = empty.toJson();
    expect(emptyJson.containsKey('excludedNetworks'), isFalse);
    expect(emptyJson.containsKey('enforceFullTunnel'), isFalse);

    final policy = TenantPolicy(
      defaultAction: 'allow',
      excludedNetworks: ['192.168.1.0/24', 'fe80::/10'],
      enforceFullTunnel: true,
    );
    final encoded = policy.toJson();
    expect(encoded['excludedNetworks'], ['192.168.1.0/24', 'fe80::/10']);
    expect(encoded['enforceFullTunnel'], isTrue);

    final decoded = TenantPolicy.fromJson(encoded);
    expect(decoded.excludedNetworks, ['192.168.1.0/24', 'fe80::/10']);
    expect(decoded.enforceFullTunnel, isTrue);

    final copy = decoded.copy();
    copy.excludedNetworks.add('10.0.0.0/8');
    expect(decoded.excludedNetworks, ['192.168.1.0/24', 'fe80::/10']);
    expect(copy.enforceFullTunnel, isTrue);
  });

  test('validateTenantPolicy checks excludedNetworks rules', () {
    for (final bad in const [
      '10.1.2.3/16',
      '100.64.0.0/16',
      '0.0.0.0/0',
      'fd7a:5a5e:1::/48',
      '::ffff:192.168.1.0/120',
      'fc00::/6',
    ]) {
      final issues = validateTenantPolicy(TenantPolicy(excludedNetworks: [bad]));
      expect(issues, isNotEmpty, reason: 'expected $bad to be rejected');
      expect(issues.first.field, 'excludedNetworks[0]', reason: 'field for $bad');
    }

    for (final good in const ['fe80::/10', 'fd00::/8', 'fc00::/7']) {
      final issues = validateTenantPolicy(TenantPolicy(excludedNetworks: [good]));
      expect(issues, isEmpty, reason: 'expected $good to be accepted');
    }

    final tooMany = List<String>.generate(65, (i) => '10.$i.0.0/16');
    final countIssues = validateTenantPolicy(TenantPolicy(excludedNetworks: tooMany));
    expect(countIssues.any((i) => i.field == 'excludedNetworks'), isTrue);
  });

  testWidgets('Local networks card shows default chips when list is empty', (t) async {
    await _pumpForm(t, TenantPolicy(defaultAction: 'allow'));

    expect(find.byKey(const Key('policy_local_networks_card')), findsOneWidget);
    expect(find.text('Local networks'), findsOneWidget);
    expect(find.text('Default list'), findsOneWidget);
    for (final cidr in const ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fe80::/10']) {
      expect(find.widgetWithText(Chip, cidr), findsOneWidget);
    }
    expect(find.byKey(const Key('excluded_network_public_warning')), findsNothing);
  });

  testWidgets('Adding a CIDR updates editor.policy.excludedNetworks and Restore defaults clears it', (t) async {
    final editor = await _pumpForm(t, TenantPolicy(defaultAction: 'allow'));

    await t.enterText(find.byKey(const Key('excluded_network_input')), ' 192.168.1.0/24 ');
    await t.tap(find.byKey(const Key('excluded_network_add')));
    await t.pumpAndSettle();

    expect(editor.policy.excludedNetworks, ['192.168.1.0/24']);
    expect(find.text('Default list'), findsNothing);
    expect(find.widgetWithText(InputChip, '192.168.1.0/24'), findsOneWidget);
    expect(find.byKey(const Key('excluded_network_public_warning')), findsNothing);

    await t.tap(find.byKey(const Key('excluded_network_defaults')));
    await t.pumpAndSettle();

    expect(editor.policy.excludedNetworks, isEmpty);
    expect(find.text('Default list'), findsOneWidget);
  });

  testWidgets('Enforce full tunnel switch hides the list and saves to the server', (t) async {
    final puts = <Map<String, dynamic>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't1', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        {
          'defaultAction': 'allow',
          'allowUserRules': false,
          'lockdown': false,
          'rules': const <Object>[],
          'apps': const <String, Object>{},
          'dns': {'blockResponse': 'nxdomain', 'blocklists': const <Object>[]},
          'decideDefault': 'allow',
        },
        headers: {'etag': '"v1"'},
      );
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      puts.add(jsonDecode(r.body) as Map<String, dynamic>);
      return http204();
    };

    await _pumpPolicy(t, cp);

    expect(find.byKey(const Key('excluded_network_input')), findsOneWidget);

    await t.tap(find.byKey(const Key('enforce_full_tunnel')));
    await t.pumpAndSettle();

    expect(find.byKey(const Key('excluded_network_input')), findsNothing);
    expect(find.byKey(const Key('excluded_network_add')), findsNothing);
    expect(find.byKey(const Key('excluded_network_defaults')), findsNothing);

    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(1));
    expect(puts.last['enforceFullTunnel'], isTrue);
  });

  testWidgets('Enforce full tunnel switch sets editor.policy.enforceFullTunnel', (t) async {
    final editor = await _pumpForm(t, TenantPolicy(defaultAction: 'allow'));

    expect(editor.policy.enforceFullTunnel, isFalse);
    await t.tap(find.byKey(const Key('enforce_full_tunnel')));
    await t.pumpAndSettle();

    expect(editor.policy.enforceFullTunnel, isTrue);
    expect(find.byKey(const Key('excluded_network_input')), findsNothing);
  });

  testWidgets('Public network warning shows for 203.0.113.0/24', (t) async {
    final editor = await _pumpForm(t, TenantPolicy(defaultAction: 'allow'));

    expect(find.byKey(const Key('excluded_network_public_warning')), findsNothing);

    await t.enterText(find.byKey(const Key('excluded_network_input')), '203.0.113.0/24');
    await t.tap(find.byKey(const Key('excluded_network_add')));
    await t.pumpAndSettle();

    expect(editor.policy.excludedNetworks, ['203.0.113.0/24']);
    expect(find.byKey(const Key('excluded_network_public_warning')), findsOneWidget);
    expect(find.text('Traffic to public networks in this list leaves without protection.'), findsOneWidget);
  });
}
