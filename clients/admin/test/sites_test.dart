import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/api/policy_models.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/data/validation.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';
import 'package:opensase_admin/src/ui/sites_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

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
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 12, 7, 10)),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  testWidgets('sites list renders status chips, Edge, last seen and version', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/sites', [
        {
          'id': 'site-1',
          'name': 'Milan office',
          'mode': 'routed',
          'subnets': ['10.40.0.0/24', '10.41.0.0/24'],
          'connectors': ['dev-1', 'dev-2'],
          'active': 'dev-1',
          'epoch': 2,
          'status': [
            {
              'deviceId': 'dev-1',
              'name': 'branch-primary',
              'online': true,
              'active': true,
              'edgeId': 'edge-eu-1',
              'lastSeen': '2026-12-07T09:59:30Z',
              'version': '1.1.0',
            },
            {
              'deviceId': 'dev-2',
              'name': 'branch-backup',
              'online': false,
              'active': false,
              'edgeId': 'edge-eu-2',
              'version': '1.0.3',
            },
          ],
        },
      ]);

    await _pump(t, cp, const SitesScreen());

    expect(find.text('Milan office'), findsOneWidget);
    expect(find.text('Routed'), findsOneWidget);
    expect(find.text('10.40.0.0/24'), findsOneWidget);
    expect(find.text('10.41.0.0/24'), findsOneWidget);
    expect(find.text('branch-primary'), findsOneWidget);
    expect(find.text('branch-backup'), findsOneWidget);
    expect(find.byKey(const Key('site_conn_online_dev-1')), findsOneWidget);
    expect(find.byKey(const Key('site_conn_role_dev-1')), findsOneWidget);
    expect(find.byKey(const Key('site_conn_online_dev-2')), findsOneWidget);
    expect(find.byKey(const Key('site_conn_role_dev-2')), findsOneWidget);
    expect(find.text('Online'), findsOneWidget);
    expect(find.text('Offline'), findsOneWidget);
    expect(find.text('Active'), findsOneWidget);
    expect(find.text('Standby'), findsOneWidget);
    expect(find.text('edge-eu-1'), findsOneWidget);
    expect(find.text('edge-eu-2'), findsOneWidget);
    expect(find.text('1.1.0'), findsOneWidget);
    expect(find.text('1.0.3'), findsOneWidget);
    expect(find.byKey(const Key('site_add')), findsOneWidget);
  });

  testWidgets('sites screen is read-only for viewer role', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't1', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/sites', [
        {
          'id': 'site-1',
          'name': 'Rome',
          'mode': 'nat',
          'subnets': ['192.168.10.0/24'],
          'connectors': [],
          'status': [],
        },
      ]);

    await _pump(t, cp, const SitesScreen());

    expect(find.text('Rome'), findsOneWidget);
    expect(find.byKey(const Key('site_add')), findsNothing);
    expect(find.byKey(const Key('site_edit_site-1')), findsNothing);
    expect(find.byKey(const Key('site_delete_site-1')), findsNothing);
  });

  testWidgets('sites screen creates a site with picked connectors and deletes with confirmation', (t) async {
    Object? posted;
    var sites = <Map<String, Object?>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/devices', [
        {
          'id': 'dev-1',
          'userId': 'svc-branch',
          'name': 'gw-1',
          'platform': 'linux',
          'revoked': false,
          'createdAt': '2026-12-07T08:00:00Z',
        },
        {
          'id': 'dev-2',
          'userId': 'svc-branch',
          'name': 'gw-2',
          'platform': 'linux',
          'revoked': false,
          'createdAt': '2026-12-07T08:01:00Z',
        },
      ]);
    cp.routes['GET /v1/admin/tenants/acme/sites'] = (_) => _jsonResponse(sites);
    cp.routes['POST /v1/admin/tenants/acme/sites'] = (r) {
      posted = jsonDecode(r.body);
      sites = [
        {
          'id': 'site-new',
          'name': 'Turin',
          'mode': 'routed',
          'subnets': ['10.60.0.0/24'],
          'connectors': ['dev-1'],
          'active': 'dev-1',
          'status': [
            {'deviceId': 'dev-1', 'name': 'gw-1', 'online': true, 'active': true},
          ],
        },
      ];
      return _jsonResponse(sites.single, status: 201);
    };
    cp.routes['DELETE /v1/admin/tenants/acme/sites/site-new'] = (_) {
      sites = [];
      return http204();
    };

    await _pump(t, cp, const SitesScreen());
    await t.tap(find.byKey(const Key('site_add')));
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const Key('site_name')), 'Turin');
    await t.tap(find.byKey(const Key('site_mode')));
    await t.pumpAndSettle();
    await t.tap(find.text('Routed').last);
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('site_subnets')), '10.60.0.0/24');
    await t.tap(find.byKey(const Key('site_device_dev-1')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(posted, {
      'name': 'Turin',
      'subnets': ['10.60.0.0/24'],
      'mode': 'routed',
      'connectors': ['dev-1'],
    });
    expect(find.text('Turin'), findsOneWidget);

    await t.tap(find.byKey(const Key('site_delete_site-new')));
    await t.pumpAndSettle();
    expect(find.text('Delete Turin?'), findsOneWidget);
    await t.tap(find.byKey(const Key('confirm_delete_site')));
    await t.pumpAndSettle();

    expect(
      cp.requests.any((r) => r.method == 'DELETE' && r.url.path == '/v1/admin/tenants/acme/sites/site-new'),
      isTrue,
    );
  });

  testWidgets('sites screen validates and saves routed subnet mappings and renders arrow', (t) async {
    Object? posted;
    var sites = <Map<String, Object?>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/devices', []);
    cp.routes['GET /v1/admin/tenants/acme/sites'] = (_) => _jsonResponse(sites);
    cp.routes['POST /v1/admin/tenants/acme/sites'] = (r) {
      posted = jsonDecode(r.body);
      sites = [
        {
          'id': 'site-rome',
          'name': 'Rome',
          'mode': 'routed',
          'subnets': ['192.168.1.0/24'],
          'mappings': [
            {'subnet': '192.168.1.0/24', 'mappedTo': '10.201.1.0/24'},
          ],
          'connectors': [],
          'status': [],
        },
      ];
      return _jsonResponse(sites.single, status: 201);
    };

    await _pump(t, cp, const SitesScreen());
    await t.tap(find.byKey(const Key('site_add')));
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const Key('site_name')), 'Rome');
    await t.tap(find.byKey(const Key('site_mode')));
    await t.pumpAndSettle();
    await t.tap(find.text('Routed').last);
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('site_subnets')), '192.168.1.0/24');
    await t.pump();

    expect(find.byKey(const Key('site_map_0')), findsOneWidget);
    expect(find.textContaining('the network reaches this subnet on the mapped addresses'), findsOneWidget);

    // Wrong prefix length is rejected before submitting.
    await t.enterText(find.byKey(const Key('site_map_0')), '10.201.1.0/25');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pump();
    expect(find.text('Enter a subnet with the same prefix length'), findsOneWidget);
    expect(posted, isNull);

    // Matching prefix length saves mappings in the payload and renders the arrow in the list.
    await t.enterText(find.byKey(const Key('site_map_0')), '10.201.1.0/24');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(posted, {
      'name': 'Rome',
      'subnets': ['192.168.1.0/24'],
      'mode': 'routed',
      'mappings': [
        {'subnet': '192.168.1.0/24', 'mappedTo': '10.201.1.0/24'},
      ],
    });
    expect(find.text('192.168.1.0/24 → 10.201.1.0/24'), findsOneWidget);
  });

  testWidgets('rule editor suggests tenant site subnets and saves srcCidrs', (t) async {
    Object? put;
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/sites', [
        {
          'id': 'site-1',
          'name': 'Milan',
          'mode': 'routed',
          'subnets': ['10.40.0.0/24'],
          'connectors': ['dev-1'],
        },
      ]);
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      put = jsonDecode(r.body);
      return http204();
    };

    final initial = TenantPolicy(defaultAction: 'allow', decideDefault: 'allow')..etag = '"v1"';
    await _pump(t, cp, PolicyEditorView(tenant: 'acme', initial: initial));

    await t.ensureVisible(find.byKey(const Key('rule_add')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('rule_add')));
    await t.pumpAndSettle();

    await t.ensureVisible(find.byKey(const Key('rule_src_cidrs')));
    expect(find.textContaining('Applied at the Edge only'), findsOneWidget);
    final chip = find.byKey(const Key('src_cidr_chip_10.40.0.0/24'));
    await t.ensureVisible(chip);
    expect(chip, findsOneWidget);

    // Tap the site subnet suggestion chip, verify it fills the field, then append a per-host CIDR.
    await t.tap(chip);
    await t.pumpAndSettle();
    expect(t.widget<TextFormField>(find.byKey(const Key('rule_src_cidrs'))).controller?.text, '10.40.0.0/24');
    await t.enterText(find.byKey(const Key('rule_src_cidrs')), '10.40.0.0/24, 10.40.0.10/32');
    await t.pump();

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(put, isNotNull);
    final rules = (put! as Map)['rules'] as List;
    expect(rules, hasLength(1));
    final match = (rules.single as Map)['match'] as Map;
    expect(match['srcCidrs'], ['10.40.0.0/24', '10.40.0.10/32']);
  });

  testWidgets('sites screen toggles egress switch, keeps it on edit and shows chip', (t) async {
    Object? posted;
    final puts = <Map<String, dynamic>>[];
    var sites = <Map<String, Object?>>[];
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/devices', const <Object>[]);
    cp.routes['GET /v1/admin/tenants/acme/sites'] = (_) => _jsonResponse(sites);
    cp.routes['POST /v1/admin/tenants/acme/sites'] = (r) {
      final body = jsonDecode(r.body) as Map<String, dynamic>;
      posted = body;
      sites = [
        {
          'id': 'site-naples',
          'name': body['name'],
          'mode': body['mode'],
          'subnets': body['subnets'],
          if (body['egress'] == true) 'egress': true,
          'connectors': const <Object>[],
          'status': const <Object>[],
        },
      ];
      return _jsonResponse(sites.single, status: 201);
    };
    cp.routes['PUT /v1/admin/tenants/acme/sites/site-naples'] = (r) {
      final body = jsonDecode(r.body) as Map<String, dynamic>;
      puts.add(body);
      sites = [
        {
          'id': 'site-naples',
          'name': body['name'],
          'mode': body['mode'],
          'subnets': body['subnets'],
          if (body['egress'] == true) 'egress': true,
          'connectors': const <Object>[],
          'status': const <Object>[],
        },
      ];
      return _jsonResponse(sites.single);
    };

    await _pump(t, cp, const SitesScreen());
    await t.tap(find.byKey(const Key('site_add')));
    await t.pumpAndSettle();

    expect(t.widget<SwitchListTile>(find.byKey(const Key('site_egress'))).value, isFalse);
    expect(find.text('Internet exit for forwarding rules'), findsOneWidget);
    expect(find.textContaining('1.1.0'), findsOneWidget);

    await t.enterText(find.byKey(const Key('site_name')), 'Naples');
    await t.enterText(find.byKey(const Key('site_subnets')), '10.70.0.0/24');
    await t.tap(find.byKey(const Key('site_egress')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(posted, {
      'name': 'Naples',
      'subnets': ['10.70.0.0/24'],
      'mode': 'nat',
      'egress': true,
    });
    expect(find.byKey(const Key('site_egress_site-naples')), findsOneWidget);
    expect(find.text('Internet exit'), findsOneWidget);

    // Editing keeps the egress setting.
    await t.tap(find.byKey(const Key('site_edit_site-naples')));
    await t.pumpAndSettle();
    expect(t.widget<SwitchListTile>(find.byKey(const Key('site_egress'))).value, isTrue);
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(puts, hasLength(1));
    expect(puts.last['egress'], isTrue);

    // Turning egress off omits it from the payload and hides the chip.
    await t.tap(find.byKey(const Key('site_edit_site-naples')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('site_egress')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(puts, hasLength(2));
    expect(puts.last.containsKey('egress'), isFalse);
    expect(find.byKey(const Key('site_egress_site-naples')), findsNothing);
  });

  test('Site model and Match.srcCidrs JSON + validation', () {
    final site = Site.fromJson({
      'id': 's1',
      'name': 'Milan',
      'mode': 'routed',
      'subnets': ['10.40.0.0/24'],
      'connectors': ['d1'],
      'active': 'd1',
      'epoch': 4,
      'status': [
        {
          'deviceId': 'd1',
          'name': 'gw-1',
          'online': true,
          'active': true,
          'edgeId': 'edge-1',
          'lastSeen': '2026-12-07T09:59:00Z',
          'version': '1.1.0',
        },
      ],
    });
    expect(site.name, 'Milan');
    expect(site.mappings, isEmpty);
    expect(site.egress, isFalse);
    expect(site.status.single.online, isTrue);
    expect(site.toJson(), {
      'id': 's1',
      'name': 'Milan',
      'subnets': ['10.40.0.0/24'],
      'mode': 'routed',
      'connectors': ['d1'],
    });
    expect(site.toJson().containsKey('egress'), isFalse);

    final egressSite = Site.fromJson({
      'id': 's3',
      'name': 'Naples',
      'mode': 'nat',
      'subnets': ['10.70.0.0/24'],
      'egress': true,
    });
    expect(egressSite.egress, isTrue);
    expect(egressSite.toJson(), {
      'id': 's3',
      'name': 'Naples',
      'subnets': ['10.70.0.0/24'],
      'mode': 'nat',
      'egress': true,
    });

    final mappedSite = Site.fromJson({
      'id': 's2',
      'name': 'Rome',
      'mode': 'routed',
      'subnets': ['192.168.1.0/24'],
      'mappings': [
        {'subnet': '192.168.1.0/24', 'mappedTo': '10.201.1.0/24'},
      ],
    });
    expect(mappedSite.mappings, hasLength(1));
    expect(mappedSite.mappings.single.subnet, '192.168.1.0/24');
    expect(mappedSite.mappings.single.mappedTo, '10.201.1.0/24');
    expect(mappedSite.toJson(), {
      'id': 's2',
      'name': 'Rome',
      'subnets': ['192.168.1.0/24'],
      'mode': 'routed',
      'mappings': [
        {'subnet': '192.168.1.0/24', 'mappedTo': '10.201.1.0/24'},
      ],
    });

    final m = Match.fromJson({
      'srcCidrs': ['10.40.0.10/32'],
    });
    expect(m.isEmpty, isFalse);
    expect(m.toJson(), {
      'srcCidrs': ['10.40.0.10/32'],
    });

    final issues = validateTenantPolicy(
      TenantPolicy(
        rules: [
          Rule(
            id: 'r1',
            action: Verdicts.block,
            match: Match(srcCidrs: ['not-a-cidr']),
          ),
        ],
      ),
    );
    expect(issues.any((i) => i.field == 'rules[0].match.srcCidrs[0]'), isTrue);
  });
}

http.Response _jsonResponse(Object body, {int status = 200}) =>
    http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});
