import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/settings_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pumpSettings(WidgetTester t, FakeControlPlane cp) async {
  desktopView(t);
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants',
    () =>
        (_) => http.Response(
          jsonEncode([
            {'id': 'acme', 'name': 'Acme'},
          ]),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/retention',
    () =>
        (_) => http.Response(
          jsonEncode({'flowDays': 14, 'experienceDays': 0, 'defaultFlowDays': 7, 'auditDays': 365}),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/exports',
    () =>
        (_) => http.Response(jsonEncode(<Object>[]), 200, headers: {'content-type': 'application/json'}),
  );
  cp.routes.putIfAbsent(
    'GET /v1/admin/tenants/acme/client-updates',
    () =>
        (_) => http.Response(
          jsonEncode({'recommendedVersion': '', 'autoUpdate': 'off', 'effectiveVersion': '1.2.0'}),
          200,
          headers: {'content-type': 'application/json'},
        ),
  );
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(const SettingsScreen()),
    ),
  );
  await t.pumpAndSettle();

  final verticalScrollable = find.byWidgetPredicate((w) => w is Scrollable && w.axisDirection == AxisDirection.down);
  await t.scrollUntilVisible(find.byKey(const Key('egress_section')), 300, scrollable: verticalScrollable);
  await t.pumpAndSettle();
}

void main() {
  testWidgets('renders dedicated addresses and shared address', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/egress', {
        'edges': [
          {
            'edgeId': 'edge-eu',
            'region': 'eu-west',
            'addresses': ['198.51.100.10', '2001:db8::10'],
          },
          {'edgeId': 'edge-us', 'region': 'us-east', 'addresses': <String>[]},
        ],
      });

    await _pumpSettings(t, cp);

    expect(find.text('Egress addresses'), findsOneWidget);
    expect(find.textContaining('allowlists'), findsOneWidget);
    expect(find.text('edge-eu'), findsOneWidget);
    expect(find.text('eu-west'), findsOneWidget);
    expect(find.text('198.51.100.10'), findsOneWidget);
    expect(find.text('2001:db8::10'), findsOneWidget);
    expect(find.byKey(const Key('egress_copy_198.51.100.10')), findsOneWidget);
    expect(find.byKey(const Key('egress_copy_2001:db8::10')), findsOneWidget);
    expect(find.text('edge-us'), findsOneWidget);
    expect(find.text('us-east'), findsOneWidget);
    expect(find.text('Shared address'), findsOneWidget);
  });

  testWidgets('viewer can read egress addresses and copy one', (t) async {
    String? copied;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = (call.arguments as Map)['text'] as String?;
        }
        return null;
      },
    );
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        null,
      ),
    );

    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/egress', {
        'edges': [
          {
            'edgeId': 'edge-eu',
            'region': 'eu-west',
            'addresses': ['198.51.100.10'],
          },
        ],
      });

    await _pumpSettings(t, cp);

    await t.ensureVisible(find.byKey(const Key('egress_copy_198.51.100.10')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('egress_copy_198.51.100.10')));
    await t.pumpAndSettle();

    expect(copied, '198.51.100.10');
    expect(find.text('Copied to the clipboard'), findsOneWidget);
  });
}
