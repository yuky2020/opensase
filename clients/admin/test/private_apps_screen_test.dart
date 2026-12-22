import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/api/policy_models.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/private_apps_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pump(WidgetTester t, FakeControlPlane cp) async {
  desktopView(t);
  cp.json('GET /v1/admin/tenants', [
    {'id': 'acme', 'name': 'Acme'},
  ]);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(const PrivateAppsScreen()),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  test('TenantPrivateApp round-trips udpPorts and omits when empty', () {
    final withUdp = TenantPrivateApp(
      id: 'dns',
      name: 'Internal DNS',
      domains: ['dns.acme.internal'],
      ports: [PortRange(from: 53)],
      udpPorts: [PortRange(from: 53), PortRange(from: 5060, to: 5061)],
      connectorGroup: 'default',
    );
    final j = withUdp.toJson();
    expect(j['udpPorts'], [
      {'from': 53, 'to': 0},
      {'from': 5060, 'to': 5061},
    ]);
    final back = TenantPrivateApp.fromJson(j);
    expect(back.udpPorts, [PortRange(from: 53), PortRange(from: 5060, to: 5061)]);

    final tcpOnly = TenantPrivateApp(
      id: 'web',
      domains: ['web.acme.internal'],
      ports: [PortRange(from: 443)],
      connectorGroup: 'default',
    );
    expect(tcpOnly.toJson().containsKey('udpPorts'), isFalse);
  });

  testWidgets('PrivateAppsScreen renders udpPorts column and saves udpPorts in PUT policy', (t) async {
    Map<String, dynamic>? savedPolicy;
    final cp = FakeControlPlane()
      ..json(
        'GET /v1/admin/tenants/acme/policy',
        {
          'defaultAction': 'allow',
          'decideDefault': 'allow',
          'privateApps': [
            {
              'id': 'intranet',
              'name': 'Intranet',
              'domains': ['intranet.acme.internal'],
              'ports': [
                {'from': 80, 'to': 0},
              ],
              'udpPorts': [
                {'from': 53, 'to': 0},
                {'from': 5060, 'to': 5061},
              ],
              'connectorGroup': 'default',
            },
            {
              'id': 'tcp-only',
              'name': 'Web',
              'domains': ['web.acme.internal'],
              'ports': [
                {'from': 443, 'to': 0},
              ],
              'connectorGroup': 'default',
            },
          ],
        },
        headers: {'etag': '"v1"'},
      );
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      savedPolicy = jsonDecode(r.body) as Map<String, dynamic>;
      return http204();
    };

    await _pump(t, cp);

    // UDP ports column header and cell values are rendered.
    expect(find.text('UDP ports'), findsOneWidget);
    expect(find.text('53, 5060-5061'), findsOneWidget);
    expect(find.text('—'), findsOneWidget);

    // Add a new private app with UDP ports and save.
    await t.tap(find.byKey(const Key('papp_add')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('papp_id')), 'voip');
    await t.enterText(find.byKey(const Key('papp_name')), 'VoIP');
    await t.enterText(find.byKey(const Key('papp_domains')), 'pbx.acme.internal');
    await t.enterText(find.byKey(const Key('papp_ports')), '443');
    await t.enterText(find.byKey(const Key('papp_udp_ports')), '53, 5060-5061');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('papp_save')));
    await t.pumpAndSettle();

    expect(savedPolicy, isNotNull);
    final apps = (savedPolicy!['privateApps'] as List).cast<Map<String, dynamic>>();
    final voip = apps.singleWhere((a) => a['id'] == 'voip');
    expect(voip['ports'], [
      {'from': 443, 'to': 0},
    ]);
    expect(voip['udpPorts'], [
      {'from': 53, 'to': 0},
      {'from': 5060, 'to': 5061},
    ]);
  });
}
