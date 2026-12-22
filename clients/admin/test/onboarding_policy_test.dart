import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/onboarding_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Map<String, dynamic> _loadedPolicy() => {
  'defaultAction': 'allow',
  'safeSearch': false,
  'categories': <String>[],
  'rules': <Map<String, dynamic>>[],
  'dns': {'redirectQueries': false, 'zone': 'corp.internal'},
  'privateApps': [
    {
      'id': 'app-finance',
      'name': 'Finance App',
      'domains': ['finance.internal'],
      'ports': [
        {'from': 443, 'to': 443},
      ],
      'connectorGroup': 'default',
    },
  ],
  'customLists': <Map<String, dynamic>>[],
  'builtinLists': <String>[],
};

FakeControlPlane _baseCp() => FakeControlPlane()
  ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme'})
  ..json('GET /v1/admin/tenants', [
    {'id': 'acme', 'name': 'Acme Corp'},
  ])
  ..json('GET /v1/admin/tenants/acme/oidc', {'error': 'not configured'}, status: 404)
  ..json('GET /v1/admin/blocklists', const <Object>[])
  ..json('GET /v1/admin/tenants/acme/connectors', const <Object>[])
  ..json('GET /v1/admin/tenants/acme/devices', const <Object>[])
  ..json('GET /v1/admin/tenants/acme/users', const <Object>[])
  ..json('GET /v1/admin/info', {
    'controlUrl': 'https://cp.test:9443#sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  });

void main() {
  testWidgets('failed policy load blocks Apply and Save until Retry succeeds', (t) async {
    desktopView(t);
    var failPolicy = true;
    final cp = _baseCp();

    cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) {
      if (failPolicy) {
        return http.Response(
          jsonEncode({'error': 'backend unavailable'}),
          500,
          headers: {'content-type': 'application/json'},
        );
      }
      return http.Response(
        jsonEncode(_loadedPolicy()),
        200,
        headers: {'content-type': 'application/json', 'etag': '"etag-loaded"'},
      );
    };
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (_) => http204(headers: {'etag': '"etag-saved"'});

    await t.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          ...overridesFor(cp),
          sessionProvider.overrideWith(_SignedIn.new),
          clockProvider.overrideWithValue(() => DateTime.utc(2026, 11, 20, 10)),
        ],
        child: testApp(const OnboardingScreen()),
      ),
    );
    await t.pumpAndSettle();

    await t.ensureVisible(find.text('First policy').last);
    await t.tap(find.text('First policy').last);
    await t.pumpAndSettle();

    final applyFinder = find.byKey(const ValueKey('policy_apply_button'));
    expect(applyFinder.evaluate().isEmpty || t.widget<FilledButton>(applyFinder).onPressed == null, isTrue);
    expect(find.textContaining('backend unavailable'), findsWidgets);
    expect(find.byKey(const ValueKey('onboarding_policy_retry')), findsOneWidget);
    expect(cp.requests.where((r) => r.method == 'PUT'), isEmpty);

    await t.ensureVisible(find.text('DNS').last);
    await t.tap(find.text('DNS').last);
    await t.pumpAndSettle();

    final saveFinder = find.byKey(const ValueKey('dns_save_button'));
    expect(saveFinder.evaluate().isEmpty || t.widget<FilledButton>(saveFinder).onPressed == null, isTrue);
    expect(find.byKey(const ValueKey('onboarding_policy_retry')), findsOneWidget);
    expect(cp.requests.where((r) => r.method == 'PUT'), isEmpty);

    await t.ensureVisible(find.text('First policy').last);
    await t.tap(find.text('First policy').last);
    await t.pumpAndSettle();

    failPolicy = false;
    await t.tap(find.byKey(const ValueKey('onboarding_policy_retry')));
    await t.pumpAndSettle();

    expect(applyFinder, findsOneWidget);
    expect(t.widget<FilledButton>(applyFinder).onPressed, isNotNull);

    await t.tap(applyFinder);
    await t.pumpAndSettle();

    final putReq = cp.requests.singleWhere((r) => r.method == 'PUT' && r.url.path == '/v1/admin/tenants/acme/policy');
    expect(putReq.headers['If-Match'], '"etag-loaded"');
    final putBody = jsonDecode(putReq.body) as Map<String, dynamic>;
    expect(putBody['defaultAction'], 'allow');
    expect(putBody['safeSearch'], isTrue);
    expect(putBody['categories'], containsAll(['malware', 'phishing']));
    final apps = (putBody['privateApps'] as List).cast<Map<String, dynamic>>();
    expect(apps, hasLength(1));
    expect(apps.single['id'], 'app-finance');
  });

  testWidgets('loading policy shows progress indicator and does not allow Apply or Save', (t) async {
    desktopView(t);
    final policyCompleter = Completer<http.Response>();
    final cp = _baseCp();

    final client = MockClient((r) async {
      cp.requests.add(r);
      if (r.method == 'GET' && r.url.path == '/v1/admin/tenants/acme/policy') {
        return policyCompleter.future;
      }
      final h = cp.routes['${r.method} ${r.url.path}'];
      return h == null ? http.Response(jsonEncode({'error': 'not found'}), 404) : h(r);
    });

    await t.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          httpClientProvider.overrideWithValue(client),
          apiBaseProvider.overrideWithValue(Uri.parse('https://cp.test:9443/admin/')),
          tabStorageProvider.overrideWithValue(MemoryStore()),
          persistentStorageProvider.overrideWithValue(MemoryStore()),
          sessionProvider.overrideWith(_SignedIn.new),
          clockProvider.overrideWithValue(() => DateTime.utc(2026, 11, 20, 10)),
        ],
        child: testApp(const OnboardingScreen()),
      ),
    );
    await t.pump();
    await t.pump();
    await t.pump(const Duration(milliseconds: 50));

    await t.ensureVisible(find.text('First policy').last);
    await t.tap(find.text('First policy').last);
    await t.pump();
    await t.pump(const Duration(milliseconds: 300));

    expect(find.byType(CircularProgressIndicator), findsWidgets);
    expect(find.byKey(const ValueKey('policy_apply_button')), findsNothing);
    expect(find.byKey(const ValueKey('dns_save_button')), findsNothing);
    expect(cp.requests.where((r) => r.method == 'PUT'), isEmpty);

    policyCompleter.complete(
      http.Response(
        jsonEncode(_loadedPolicy()),
        200,
        headers: {'content-type': 'application/json', 'etag': '"etag-loaded"'},
      ),
    );
    await t.pumpAndSettle();

    expect(find.byKey(const ValueKey('policy_apply_button')), findsOneWidget);
  });
}
