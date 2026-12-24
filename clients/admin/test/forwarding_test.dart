import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/api/json.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/l10n/app_localizations.dart';
import 'package:opensase_admin/src/ui/activity_screen.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';
import 'package:opensase_admin/src/ui/policy_test_screen.dart';
import 'package:opensase_admin/src/ui/theme.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Map<String, dynamic> _basePolicy({List<Map<String, dynamic>>? forwarding, Map<String, dynamic>? extra}) => {
  'defaultAction': 'allow',
  'allowUserRules': false,
  'lockdown': false,
  'rules': const <Object>[],
  'apps': const <String, Object>{},
  'dns': {'blockResponse': 'nxdomain', 'blocklists': const <Object>[]},
  'decideDefault': 'allow',
  'forwarding': ?forwarding,
  ...?extra,
};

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
        activityRefreshProvider.overrideWithValue(null),
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 12, 21, 12)),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  test('TenantPolicy and ForwardingRule JSON round trip keeps unknown and unshown fields', () {
    final emptyPolicy = TenantPolicy().toJson();
    expect(emptyPolicy.containsKey('forwarding'), isFalse);

    final raw = <String, dynamic>{
      'defaultAction': 'allow',
      'allowUserRules': false,
      'lockdown': false,
      'rules': <Object>[],
      'apps': <String, Object>{},
      'dns': {'blockResponse': 'nxdomain', 'blocklists': <Object>[]},
      'decideDefault': 'allow',
      'futurePolicyFlag': {'nested': true},
      'forwarding': [
        {
          'id': 'via-dc',
          'priority': 10,
          'description': 'Partner APIs',
          'match': {
            'protocols': ['tcp'],
            'cidrs': ['198.51.100.0/24'],
            'ports': [
              {'from': 443, 'to': 0},
            ],
            'domains': ['api.partner.example', '*.saas.example'],
            'countries': ['IT'],
            'asns': [64500],
            'srcCidrs': ['10.2.0.0/24'],
            'futureMatchField': 'keep-match',
          },
          'users': ['alice@acme.test'],
          'groups': ['finance'],
          'posture': 'compliant',
          'via': {'kind': 'connector', 'connectorGroup': 'dc1', 'futureViaField': 99},
          'fallback': 'block',
          'futureRuleField': 'keep-rule',
        },
        {
          'id': 'via-site',
          'priority': 20,
          'match': <String, dynamic>{},
          'via': {'kind': 'site', 'site': 'milan'},
        },
      ],
    };

    final decoded = TenantPolicy.fromJson(raw);
    expect(decoded.forwarding, hasLength(2));
    expect(decoded.forwarding[0].via.kind, 'connector');
    expect(decoded.forwarding[0].via.connectorGroup, 'dc1');
    expect(decoded.forwarding[0].fallback, 'block');
    expect(decoded.forwarding[1].via.kind, 'site');
    expect(decoded.forwarding[1].via.site, 'milan');

    final back = jsonDecode(jsonEncode(decoded.toJson())) as Json;
    expect(back, equals(raw));

    final copy = decoded.copy();
    expect(jsonDecode(jsonEncode(copy.toJson())), equals(raw));
  });

  test('FlowRecord JSON round trip for egress and forwardRule', () {
    final empty = FlowRecord().toJson();
    expect(empty.containsKey('egress'), isFalse);
    expect(empty.containsKey('forwardRule'), isFalse);

    final raw = <String, dynamic>{
      'start': '2026-12-21T10:00:00Z',
      'end': '2026-12-21T10:00:05Z',
      'flow': {'protocol': 'tcp', 'dstIp': '93.184.216.34', 'dstPort': 443, 'domain': 'a.example'},
      'decision': {'action': 'allow', 'layer': 'default', 'log': false},
      'bytesOut': 100,
      'bytesIn': 200,
      'where': 'edge',
      'egress': 'connector:abc',
      'forwardRule': 'via-dc',
    };
    final rec = FlowRecord.fromJson(raw);
    expect(rec.egress, 'connector:abc');
    expect(rec.forwardRule, 'via-dc');
    expect(jsonDecode(jsonEncode(rec.toJson())), equals(raw));
  });

  testWidgets('Forwarding tab shows empty state and lists rules in stable priority order', (t) async {
    final emptyCp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/policy', _basePolicy());

    await _pump(t, emptyCp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();
    expect(find.textContaining('Without rules, every flow leaves from the Edge.'), findsOneWidget);

    final orderedCp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        _basePolicy(
          forwarding: [
            {
              'id': 'late',
              'priority': 30,
              'match': {
                'domains': ['c.example'],
              },
              'via': {'kind': 'edge'},
              'fallback': 'block',
            },
            {
              'id': 'tie-1',
              'priority': 10,
              'match': {
                'domains': ['a.example'],
              },
              'via': {'kind': 'edge'},
              'fallback': 'edge',
            },
            {
              'id': 'tie-2',
              'priority': 10,
              'match': {
                'domains': ['b.example'],
              },
              'via': {'kind': 'edge'},
              'fallback': 'block',
            },
            {
              'id': 'mid',
              'priority': 20,
              'match': {
                'domains': ['m.example'],
              },
              'via': {'kind': 'edge'},
              'fallback': 'block',
            },
          ],
        ),
      );

    await _pump(t, orderedCp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    final table = t.widget<DataTable>(find.byKey(const Key('forwarding_table')));
    final ids = [for (final row in table.rows) (row.cells[1].child as Text).data];
    expect(ids, ['tie-1', 'tie-2', 'mid', 'late']);
  });

  testWidgets('adding a connector rule sends expected JSON with fallback block', (t) async {
    final puts = <Map<String, dynamic>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't1', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', [
        {'id': 'c1', 'tenantId': 'acme', 'name': 'dc1-a', 'group': 'dc1', 'revoked': false},
        {'id': 'c2', 'tenantId': 'acme', 'name': 'dc1-b', 'group': 'dc1', 'revoked': false},
        {'id': 'c3', 'tenantId': 'acme', 'name': 'eu-a', 'group': 'eu-west', 'revoked': false},
        {'id': 'c4', 'tenantId': 'acme', 'name': 'old', 'group': 'retired', 'revoked': true},
      ])
      ..json('GET /v1/admin/tenants/acme/policy', _basePolicy(), headers: {'etag': '"v1"'});
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      puts.add(jsonDecode(r.body) as Map<String, dynamic>);
      return http204();
    };

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_add')));
    await t.pumpAndSettle();

    // Site exit is offered alongside Edge and Connector; switch Exit to Connector.
    await t.tap(find.byKey(const Key('forwarding_exit')));
    await t.pumpAndSettle();
    expect(find.text('Site'), findsWidgets);
    await t.tap(find.text('Connector').last);
    await t.pumpAndSettle();

    // ICMP and address conditions are not offered with exit Connector.
    expect(find.byKey(const Key('forwarding_proto_icmp')), findsNothing);
    expect(find.byKey(const Key('forwarding_proto_icmpv6')), findsNothing);
    expect(find.byKey(const Key('forwarding_cidrs')), findsNothing);
    expect(find.byKey(const Key('forwarding_src_cidrs')), findsNothing);
    expect(find.byKey(const Key('forwarding_countries')), findsNothing);
    expect(find.byKey(const Key('forwarding_asns')), findsNothing);
    expect(find.byKey(const Key('forwarding_proto_tcp')), findsOneWidget);
    expect(find.byKey(const Key('forwarding_proto_udp')), findsOneWidget);

    // Revoked connector group is omitted; select eu-west.
    await t.tap(find.byKey(const Key('forwarding_connector_group')));
    await t.pumpAndSettle();
    expect(find.text('retired'), findsNothing);
    await t.tap(find.text('eu-west').last);
    await t.pumpAndSettle();

    // Fallback help text and default are visible.
    expect(find.text('Used when no connector of the group is connected.'), findsOneWidget);
    expect(find.text('Block the traffic'), findsOneWidget);

    await t.enterText(find.byKey(const Key('forwarding_id')), 'saas-via-eu');
    await t.enterText(find.byKey(const Key('forwarding_priority')), '15');
    await t.enterText(find.byKey(const Key('forwarding_description')), 'Partner API');

    final domainsField = find.byKey(const Key('forwarding_domains'));
    await t.ensureVisible(domainsField);
    await t.pumpAndSettle();
    await t.enterText(domainsField, 'api.partner.example\n*.saas.example');

    final portsField = find.byKey(const Key('forwarding_ports'));
    await t.ensureVisible(portsField);
    await t.pumpAndSettle();
    await t.enterText(portsField, '443');

    final tcpChip = find.byKey(const Key('forwarding_proto_tcp'));
    await t.ensureVisible(tcpChip);
    await t.pumpAndSettle();
    await t.tap(tcpChip);
    await t.pumpAndSettle();

    final usersField = find.byKey(const Key('forwarding_users'));
    await t.ensureVisible(usersField);
    await t.pumpAndSettle();
    await t.enterText(usersField, 'alice@acme.test');

    final groupsField = find.byKey(const Key('forwarding_groups'));
    await t.ensureVisible(groupsField);
    await t.pumpAndSettle();
    await t.enterText(groupsField, 'finance');

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('forwarding_id')), findsNothing);

    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(1));
    expect(puts.single['forwarding'], [
      {
        'id': 'saas-via-eu',
        'priority': 15,
        'description': 'Partner API',
        'match': {
          'protocols': ['tcp'],
          'ports': [
            {'from': 443, 'to': 0},
          ],
          'domains': ['api.partner.example', '*.saas.example'],
        },
        'users': ['alice@acme.test'],
        'groups': ['finance'],
        'via': {'kind': 'connector', 'connectorGroup': 'eu-west'},
        'fallback': 'block',
      },
    ]);
  });

  testWidgets('a connector rule without domains is refused', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', [
        {'id': 'c1', 'tenantId': 'acme', 'name': 'dc1-a', 'group': 'dc1', 'revoked': false},
      ])
      ..json('GET /v1/admin/tenants/acme/policy', _basePolicy());

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_add')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_exit')));
    await t.pumpAndSettle();
    await t.tap(find.text('Connector').last);
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(find.byKey(const Key('forwarding_domains')), findsOneWidget);
    expect(find.text('At least one domain is required when exiting through a Connector.'), findsOneWidget);
  });

  testWidgets('a site rule with unknown site ID shows ID, is editable, and survives an edit of another rule', (
    t,
  ) async {
    final puts = <Map<String, dynamic>>[];
    final siteRule = {
      'id': 'to-milan',
      'priority': 5,
      'match': {
        'cidrs': ['203.0.113.0/24'],
      },
      'via': {'kind': 'site', 'site': 'milan'},
      'fallback': 'block',
      'siteExtra': true,
    };
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', [
        {'id': 'c1', 'tenantId': 'acme', 'name': 'dc1-a', 'group': 'dc1', 'revoked': false},
      ])
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        _basePolicy(
          extra: {'unknownPolicyField': 'keep-policy'},
          forwarding: [
            siteRule,
            {
              'id': 'to-dc',
              'priority': 10,
              'description': 'old',
              'match': {
                'domains': ['app.example'],
                'countries': ['IT'],
              },
              'via': {'kind': 'connector', 'connectorGroup': 'removed-dc'},
              'fallback': 'edge',
              'ruleExtra': 'keep-rule',
            },
          ],
        ),
        headers: {'etag': '"v1"'},
      );
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      puts.add(jsonDecode(r.body) as Map<String, dynamic>);
      return http204();
    };

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    expect(find.text('to-milan'), findsOneWidget);
    expect(find.text('Site: milan'), findsOneWidget);
    final siteEdit = t.widget<IconButton>(find.byKey(const Key('forwarding_edit_to-milan')));
    expect(siteEdit.onPressed, isNotNull);

    await t.tap(find.byKey(const Key('forwarding_edit_to-dc')));
    await t.pumpAndSettle();

    // Missing connector group is still shown as the selected value.
    expect(find.text('removed-dc'), findsOneWidget);
    await t.enterText(find.byKey(const Key('forwarding_description')), 'updated');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(1));
    expect(puts.single['unknownPolicyField'], 'keep-policy');
    expect(puts.single['forwarding'], [
      siteRule,
      {
        'id': 'to-dc',
        'priority': 10,
        'description': 'updated',
        'match': {
          'domains': ['app.example'],
          'countries': ['IT'],
        },
        'via': {'kind': 'connector', 'connectorGroup': 'removed-dc'},
        'fallback': 'edge',
        'ruleExtra': 'keep-rule',
      },
    ]);
  });

  testWidgets('adding a site rule offers only egress sites and sends via.kind=site and site ID', (t) async {
    final puts = <Map<String, dynamic>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/sites', [
        {
          'id': 'site-milan',
          'name': 'Milan office',
          'mode': 'routed',
          'subnets': ['10.40.0.0/24'],
          'egress': true,
        },
        {
          'id': 'site-rome',
          'name': 'Rome branch',
          'mode': 'nat',
          'subnets': ['10.41.0.0/24'],
          'egress': false,
        },
        {
          'id': 'site-turin',
          'name': 'Turin hub',
          'mode': 'nat',
          'subnets': ['10.42.0.0/24'],
          'egress': true,
        },
      ])
      ..json('GET /v1/admin/tenants/acme/policy', _basePolicy(), headers: {'etag': '"v1"'});
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      puts.add(jsonDecode(r.body) as Map<String, dynamic>);
      return http204();
    };

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_add')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_exit')));
    await t.pumpAndSettle();
    await t.tap(find.text('Site').last);
    await t.pumpAndSettle();

    // Only sites with egress enabled are offered.
    await t.tap(find.byKey(const Key('fwd_site')));
    await t.pumpAndSettle();
    expect(find.text('Milan office'), findsWidgets);
    expect(find.text('Turin hub'), findsWidgets);
    expect(find.text('Rome branch'), findsNothing);
    await t.tap(find.text('Turin hub').last);
    await t.pumpAndSettle();

    // All match conditions are available and domains are not required.
    expect(find.byKey(const Key('forwarding_proto_icmp')), findsOneWidget);
    await t.enterText(find.byKey(const Key('forwarding_id')), 'via-turin');

    final cidrsField = find.byKey(const Key('forwarding_cidrs'));
    await t.ensureVisible(cidrsField);
    await t.pumpAndSettle();
    await t.enterText(cidrsField, '198.51.100.0/24');

    final srcCidrsField = find.byKey(const Key('forwarding_src_cidrs'));
    await t.ensureVisible(srcCidrsField);
    await t.pumpAndSettle();
    await t.enterText(srcCidrsField, '10.40.0.0/24');

    final countriesField = find.byKey(const Key('forwarding_countries'));
    await t.ensureVisible(countriesField);
    await t.pumpAndSettle();
    await t.enterText(countriesField, 'IT');

    final asnsField = find.byKey(const Key('forwarding_asns'));
    await t.ensureVisible(asnsField);
    await t.pumpAndSettle();
    await t.enterText(asnsField, '64500');

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('forwarding_id')), findsNothing);
    expect(find.text('Site: Turin hub'), findsOneWidget);

    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(1));
    expect(puts.single['forwarding'], [
      {
        'id': 'via-turin',
        'priority': 10,
        'match': {
          'cidrs': ['198.51.100.0/24'],
          'countries': ['IT'],
          'asns': [64500],
          'srcCidrs': ['10.40.0.0/24'],
        },
        'via': {'kind': 'site', 'site': 'site-turin'},
        'fallback': 'block',
      },
    ]);
  });

  testWidgets('site exit shows hint when no site allows egress', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/sites', [
        {
          'id': 'site-rome',
          'name': 'Rome branch',
          'mode': 'nat',
          'subnets': ['10.41.0.0/24'],
          'egress': false,
        },
      ])
      ..json('GET /v1/admin/tenants/acme/policy', _basePolicy());

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_add')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('forwarding_exit')));
    await t.pumpAndSettle();
    await t.tap(find.text('Site').last);
    await t.pumpAndSettle();

    expect(find.byKey(const Key('fwd_site')), findsNothing);
    expect(find.textContaining('Internet exit for forwarding rules'), findsOneWidget);

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('forwarding_id')), findsOneWidget);
  });

  testWidgets('editing a site rule with CIDRs keeps them and shows site name', (t) async {
    final puts = <Map<String, dynamic>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/sites', [
        {
          'id': 'site-milan',
          'name': 'Milan office',
          'mode': 'routed',
          'subnets': ['10.40.0.0/24'],
          'egress': true,
        },
      ])
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        _basePolicy(
          forwarding: [
            {
              'id': 'to-milan',
              'priority': 10,
              'description': 'old',
              'match': {
                'cidrs': ['203.0.113.0/24', '198.51.100.0/24'],
              },
              'via': {'kind': 'site', 'site': 'site-milan'},
              'fallback': 'block',
            },
          ],
        ),
        headers: {'etag': '"v1"'},
      );
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      puts.add(jsonDecode(r.body) as Map<String, dynamic>);
      return http204();
    };

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    expect(find.text('Site: Milan office'), findsOneWidget);
    await t.tap(find.byKey(const Key('forwarding_edit_to-milan')));
    await t.pumpAndSettle();

    expect(
      t.widget<TextFormField>(find.byKey(const Key('forwarding_cidrs'))).controller?.text,
      '203.0.113.0/24, 198.51.100.0/24',
    );
    await t.enterText(find.byKey(const Key('forwarding_description')), 'updated');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(t.widget<TextButton>(find.byKey(const Key('forwarding_test'))).onPressed, isNull, reason: 'unsaved edits');
    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(t.widget<TextButton>(find.byKey(const Key('forwarding_test'))).onPressed, isNotNull);
    expect(puts, hasLength(1));
    expect(puts.single['forwarding'], [
      {
        'id': 'to-milan',
        'priority': 10,
        'description': 'updated',
        'match': {
          'cidrs': ['203.0.113.0/24', '198.51.100.0/24'],
        },
        'via': {'kind': 'site', 'site': 'site-milan'},
        'fallback': 'block',
      },
    ]);
  });

  testWidgets('read-only viewer sees forwarding list without edit actions', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        _basePolicy(
          forwarding: [
            {
              'id': 'r1',
              'priority': 10,
              'match': {
                'domains': ['a.example'],
              },
              'via': {'kind': 'edge'},
              'fallback': 'block',
            },
          ],
        ),
      );

    await _pump(t, cp, const PolicyScreen());
    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    expect(find.text('r1'), findsOneWidget);
    expect(find.byKey(const Key('forwarding_test')), findsOneWidget);
    expect(find.byKey(const Key('forwarding_add')), findsNothing);
    expect(find.byKey(const Key('forwarding_edit_r1')), findsNothing);
    expect(find.byKey(const Key('forwarding_delete_r1')), findsNothing);
  });

  testWidgets('Test a destination button opens the Policy test screen', (t) async {
    desktopView(t);
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/policy', _basePolicy());

    final router = GoRouter(
      initialLocation: '/policy',
      routes: [
        GoRoute(
          path: '/policy',
          builder: (_, _) => const Scaffold(body: PolicyScreen()),
        ),
        GoRoute(
          path: '/policy-test',
          builder: (_, _) => const Scaffold(body: PolicyTestScreen()),
        ),
      ],
    );
    addTearDown(router.dispose);

    await t.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          ...overridesFor(cp),
          sessionProvider.overrideWith(_SignedIn.new),
          clockProvider.overrideWithValue(() => DateTime.utc(2026, 12, 21, 12)),
        ],
        child: MaterialApp.router(
          theme: buildTheme(Brightness.light),
          localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
          supportedLocales: AppLocalizations.supportedLocales,
          locale: const Locale('en'),
          routerConfig: router,
        ),
      ),
    );
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('tab_forwarding')));
    await t.pumpAndSettle();

    final testButton = find.byKey(const Key('forwarding_test'));
    expect(testButton, findsOneWidget);
    expect(find.text('Test a destination'), findsOneWidget);

    await t.tap(testButton);
    await t.pumpAndSettle();

    expect(find.byType(PolicyTestScreen), findsOneWidget);
    expect(find.byKey(const ValueKey('test_button')), findsOneWidget);
  });

  testWidgets('Activity Exit column renders edge, connector:abc, empty and rule tooltip', (t) async {
    Map<String, Object> record({required String domain, String egress = '', String forwardRule = ''}) => {
      'start': '2026-12-21T11:00:00Z',
      'flow': {'protocol': 'tcp', 'dstIp': '93.184.216.34', 'dstPort': 443, 'domain': domain},
      'decision': {'action': 'allow', 'ruleId': '', 'layer': 'default', 'log': false},
      'bytesOut': 10,
      'bytesIn': 20,
      'where': 'edge',
      'deviceId': 'd1',
      if (egress.isNotEmpty) 'egress': egress,
      if (forwardRule.isNotEmpty) 'forwardRule': forwardRule,
    };

    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/flows/search', {
        'records': [
          record(domain: 'one.example', egress: 'edge', forwardRule: 'rule-edge'),
          record(domain: 'two.example', egress: 'connector:abc', forwardRule: 'rule-conn'),
          record(domain: 'three.example'),
        ],
      });

    await _pump(t, cp, const ActivityScreen());

    final table = t.widget<DataTable>(find.byType(DataTable));
    final colLabels = [for (final c in table.columns) (c.label as Text).data];
    final whereIdx = colLabels.indexOf('Where');
    final exitIdx = colLabels.indexOf('Exit');
    expect(whereIdx, greaterThanOrEqualTo(0));
    expect(exitIdx, whereIdx + 1);

    for (final row in table.rows) {
      expect(row.cells, hasLength(table.columns.length));
    }

    final edgeCell = table.rows[0].cells[exitIdx].child;
    expect(edgeCell, isA<Tooltip>());
    expect((edgeCell as Tooltip).message, 'rule-edge');
    expect((edgeCell.child as Text).data, 'Edge');

    final connCell = table.rows[1].cells[exitIdx].child;
    expect(connCell, isA<Tooltip>());
    expect((connCell as Tooltip).message, 'rule-conn');
    expect((connCell.child as Text).data, 'connector:abc');

    final emptyCell = table.rows[2].cells[exitIdx].child;
    expect(emptyCell, isA<Text>());
    expect((emptyCell as Text).data, '');
  });
}
