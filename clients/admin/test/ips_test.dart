import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/activity_screen.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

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
        activityRefreshProvider.overrideWithValue(null),
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 12, 7, 16)),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  testWidgets('Intrusion prevention card saves the selected mode for admins', (t) async {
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
      return http204(headers: {'etag': '"v2"'});
    };

    await _pump(t, cp, const PolicyScreen());

    expect(find.byKey(const Key('policy_ips_card')), findsOneWidget);
    expect(find.text('Intrusion prevention'), findsOneWidget);
    expect(find.text('Off: tunnel traffic is not sent to Suricata.'), findsOneWidget);
    expect(
      find.text(
        'Detect: inspects forwarded packets with Suricata and logs alerts without blocking. This is the default.',
      ),
      findsOneWidget,
    );
    expect(
      find.text('Prevent: inspects forwarded packets inline and drops traffic matching drop rules.'),
      findsOneWidget,
    );

    await t.tap(find.text('Prevent'));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(1));
    expect(puts.last['ips'], {'mode': 'prevent'});

    await t.ensureVisible(find.text('Detect'));
    await t.pumpAndSettle();
    await t.tap(find.text('Detect'));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(2));
    expect(puts.last['ips'], {'mode': 'detect'});
  });

  testWidgets('Intrusion prevention defaults to Detect when unset and saves explicit off', (t) async {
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

    await _pump(t, cp, const PolicyScreen());

    final seg = t.widget<SegmentedButton<String>>(find.byKey(const Key('ips_mode')));
    expect(seg.selected, {'detect'});

    await t.tap(find.text('Off'));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('policy_save')));
    await t.pumpAndSettle();

    expect(puts, hasLength(1));
    expect(puts.last['ips'], {'mode': 'off'});
  });

  testWidgets('Intrusion prevention card is read-only for non-admin roles', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/sites', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/policy', {
        'defaultAction': 'allow',
        'rules': const <Object>[],
        'apps': const <String, Object>{},
        'dns': {'blockResponse': 'nxdomain', 'blocklists': const <Object>[]},
        'ips': {'mode': 'detect'},
        'decideDefault': 'allow',
      });

    await _pump(t, cp, const PolicyScreen());

    final seg = t.widget<SegmentedButton<String>>(find.byKey(const Key('ips_mode')));
    expect(seg.selected, {'detect'});
    expect(seg.onSelectionChanged, isNull);
    expect(find.text('Only tenant admins can change the intrusion prevention mode.'), findsOneWidget);
  });

  testWidgets('Flows screen renders IPS alert shield, signature, severity and filters with IPS alerts chip', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
      ..json('GET /v1/admin/tenants/acme/flows/search', {
        'records': [
          {
            'start': '2026-12-07T15:55:00Z',
            'flow': {
              'protocol': 'tcp',
              'srcIp': '100.64.0.2',
              'dstIp': '198.51.100.10',
              'dstPort': 443,
              'domain': 'c2.bad.example',
            },
            'decision': {'action': 'block', 'ruleId': 'ips:2024897', 'layer': 'ips', 'log': true},
            'bytesOut': 0,
            'bytesIn': 0,
            'where': 'edge',
            'deviceId': 'd1',
            'alert': {
              'sid': 2024897,
              'signature': 'ET MALWARE Example C2 Beacon',
              'category': 'A Network Trojan was detected',
              'severity': 1,
            },
          },
          {
            'start': '2026-12-07T15:54:00Z',
            'flow': {'protocol': 'tcp', 'dstIp': '93.184.216.34', 'dstPort': 443, 'domain': 'normal.example'},
            'decision': {'action': 'allow', 'ruleId': '', 'layer': 'default', 'log': false},
            'bytesOut': 512,
            'bytesIn': 2048,
            'where': 'edge',
            'deviceId': 'd1',
          },
        ],
      });

    await _pump(t, cp, const ActivityScreen());

    expect(find.byIcon(Icons.shield), findsOneWidget);
    expect(find.text('ET MALWARE Example C2 Beacon'), findsOneWidget);
    expect(find.text('High'), findsOneWidget);
    expect(find.textContaining('normal.example'), findsOneWidget);

    await t.tap(find.byKey(const Key('filter_ips_alerts')));
    await t.pumpAndSettle();

    expect(find.text('ET MALWARE Example C2 Beacon'), findsOneWidget);
    expect(find.textContaining('normal.example'), findsNothing);

    await t.tap(find.byKey(const Key('filter_ips_alerts')));
    await t.pumpAndSettle();

    expect(find.textContaining('normal.example'), findsOneWidget);
  });
}
