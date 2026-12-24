import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_api.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/onboarding_screen.dart';
import 'package:opensase_admin/src/ui/sso_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

AdminApi _api(FakeControlPlane cp) =>
    AdminApi(token: cp.token, client: cp.client, base: Uri.parse('https://cp.test:9443/admin/'));

Map<String, dynamic> _oidcJson({String issuer = 'https://idp.example.com', String clientId = 'client-1'}) => {
  'issuer': issuer,
  'clientId': clientId,
  'hasSecret': true,
  'groupRoles': {'admins': 'admin'},
  'redirectUrl': 'https://cp.test:9443/v1/auth/oidc/callback',
};

Map<String, dynamic> _samlJson({
  String metadataUrl = 'https://idp.example.com/metadata.xml',
  String groupAttribute = 'groups',
}) => {
  'idpMetadataUrl': metadataUrl,
  'groupAttribute': groupAttribute,
  'groupRoles': {'admins': 'admin'},
  'idpEntityId': 'https://idp.example.com/entity',
  'entityId': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
  'acsUrl': 'https://cp.test:9443/v1/auth/saml/acme/acs',
  'metadataUrl': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
};

Future<void> _pumpSso(WidgetTester t, FakeControlPlane cp, {bool samlTab = false}) async {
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
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(const SsoScreen()),
    ),
  );
  await t.pumpAndSettle();
  if (samlTab) {
    await t.tap(find.byKey(const Key('sso_tab_saml')));
    await t.pumpAndSettle();
  }
}

Future<void> _pumpOnboarding(WidgetTester t, FakeControlPlane cp) async {
  desktopView(t);
  cp
    ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme'})
    ..json('GET /v1/admin/tenants', [
      {'id': 'acme', 'name': 'Acme Corp'},
    ])
    ..json('GET /v1/admin/tenants/acme/policy', {
      'defaultAction': 'allow',
      'rules': <Object>[],
      'dns': <String, Object>{},
    })
    ..json('GET /v1/admin/blocklists', <Object>[])
    ..json('GET /v1/admin/tenants/acme/connectors', <Object>[])
    ..json('GET /v1/admin/tenants/acme/devices', <Object>[])
    ..json('GET /v1/admin/tenants/acme/users', <Object>[])
    ..json('GET /v1/admin/info', {'controlUrl': 'https://cp.test:9443'});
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
}

void main() {
  group('AdminApi OIDC and SAML ETag headers', () {
    test('OIDC GET reads ETag, PUT sends If-Match or If-None-Match, DELETE sends If-Match', () async {
      var puts = 0;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/oidc', _oidcJson(), headers: {'etag': '"o1"'});
      cp.routes['PUT /v1/admin/tenants/acme/oidc'] = (_) {
        puts++;
        return http.Response(
          jsonEncode(_oidcJson()),
          200,
          headers: {'content-type': 'application/json', 'etag': '"o${puts + 1}"'},
        );
      };
      cp.routes['DELETE /v1/admin/tenants/acme/oidc'] = (_) => http204();

      final api = _api(cp);
      final loaded = await api.getTenantOidc('acme');
      expect(loaded, isNotNull);
      expect(loaded!.etag, '"o1"');
      expect(loaded.toJson().containsKey('etag'), isFalse);

      final updated = await api.putTenantOidc('acme', loaded);
      expect(updated.etag, '"o2"');
      final putLoaded = cp.requests.where((r) => r.method == 'PUT').first;
      expect(putLoaded.headers['If-Match'], '"o1"');
      expect(putLoaded.headers.containsKey('If-None-Match'), isFalse);

      final created = await api.putTenantOidc(
        'acme',
        TenantOidc(issuer: 'https://new.example.com', clientId: 'c2', groupRoles: {'admins': 'admin'}),
      );
      expect(created.etag, '"o3"');
      final putNew = cp.requests.where((r) => r.method == 'PUT').last;
      expect(putNew.headers['If-None-Match'], '*');
      expect(putNew.headers.containsKey('If-Match'), isFalse);

      await api.deleteTenantOidc('acme', etag: updated.etag);
      final delWithEtag = cp.requests.where((r) => r.method == 'DELETE').first;
      expect(delWithEtag.headers['If-Match'], '"o2"');

      await api.deleteTenantOidc('acme');
      final delWithoutEtag = cp.requests.where((r) => r.method == 'DELETE').last;
      expect(delWithoutEtag.headers.containsKey('If-Match'), isFalse);
    });

    test('SAML GET reads ETag, PUT sends If-Match or If-None-Match, DELETE sends If-Match', () async {
      var puts = 0;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/saml', _samlJson(), headers: {'etag': '"s1"'});
      cp.routes['PUT /v1/admin/tenants/acme/saml'] = (_) {
        puts++;
        return http.Response(
          jsonEncode(_samlJson()),
          200,
          headers: {'content-type': 'application/json', 'etag': '"s${puts + 1}"'},
        );
      };
      cp.routes['DELETE /v1/admin/tenants/acme/saml'] = (_) => http204();

      final api = _api(cp);
      final loaded = await api.getTenantSaml('acme');
      expect(loaded, isNotNull);
      expect(loaded!.etag, '"s1"');
      expect(loaded.toJson().containsKey('etag'), isFalse);

      final updated = await api.putTenantSaml('acme', loaded);
      expect(updated.etag, '"s2"');
      final putLoaded = cp.requests.where((r) => r.method == 'PUT').first;
      expect(putLoaded.headers['If-Match'], '"s1"');
      expect(putLoaded.headers.containsKey('If-None-Match'), isFalse);

      final created = await api.putTenantSaml(
        'acme',
        TenantSaml(
          idpMetadataUrl: 'https://new.example.com/metadata.xml',
          groupAttribute: 'groups',
          groupRoles: {'admins': 'admin'},
        ),
      );
      expect(created.etag, '"s3"');
      final putNew = cp.requests.where((r) => r.method == 'PUT').last;
      expect(putNew.headers['If-None-Match'], '*');
      expect(putNew.headers.containsKey('If-Match'), isFalse);

      await api.deleteTenantSaml('acme', etag: updated.etag);
      final delWithEtag = cp.requests.where((r) => r.method == 'DELETE').first;
      expect(delWithEtag.headers['If-Match'], '"s2"');

      await api.deleteTenantSaml('acme');
      final delWithoutEtag = cp.requests.where((r) => r.method == 'DELETE').last;
      expect(delWithoutEtag.headers.containsKey('If-Match'), isFalse);
    });
  });

  group('SsoScreen ETag handling', () {
    testWidgets('OIDC configure sends If-None-Match: *', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/oidc', {'error': 'not configured'}, status: 404)
        ..json('PUT /v1/admin/tenants/acme/oidc', _oidcJson(), headers: {'etag': '"o1"'});

      await _pumpSso(t, cp);

      await t.tap(find.byKey(const Key('sso_configure')));
      await t.pumpAndSettle();
      await t.enterText(find.byKey(const Key('sso_field_issuer')), 'https://idp.example.com');
      await t.enterText(find.byKey(const Key('sso_field_client_id')), 'client-1');
      await t.enterText(find.byKey(const Key('sso_group_0')), 'admins');
      await t.tap(find.byKey(const Key('sso_save')));
      await t.pumpAndSettle();

      final putReq = cp.requests.singleWhere((r) => r.method == 'PUT' && r.url.path == '/v1/admin/tenants/acme/oidc');
      expect(putReq.headers['If-None-Match'], '*');
      expect(putReq.headers.containsKey('If-Match'), isFalse);
    });

    testWidgets('OIDC edit keeps form ETag across reload and shows 412 without retrying', (t) async {
      var gets = 0;
      final cp = FakeControlPlane();
      cp.routes['GET /v1/admin/tenants/acme/oidc'] = (_) {
        gets++;
        return http.Response(
          jsonEncode(_oidcJson()),
          200,
          headers: {'content-type': 'application/json', 'etag': gets == 1 ? '"o1"' : '"o2"'},
        );
      };
      cp.json('PUT /v1/admin/tenants/acme/oidc', {'error': 'OIDC changed by another admin'}, status: 412);

      await _pumpSso(t, cp);

      await t.tap(find.byKey(const Key('sso_edit')));
      await t.pumpAndSettle();
      await t.enterText(find.byKey(const Key('sso_field_issuer')), 'https://edited.example.com');

      // Reload the provider while the dialog is open; the dialog must still send the original ETag.
      final container = ProviderScope.containerOf(t.element(find.byType(SsoScreen)));
      container.invalidate(tenantOidcProvider('acme'));
      await t.pumpAndSettle();
      expect(gets, greaterThanOrEqualTo(2));

      await t.tap(find.byKey(const Key('sso_save')));
      await t.pumpAndSettle();

      final puts = cp.requests.where((r) => r.method == 'PUT' && r.url.path == '/v1/admin/tenants/acme/oidc').toList();
      expect(puts, hasLength(1));
      expect(puts.single.headers['If-Match'], '"o1"');
      expect(puts.single.headers.containsKey('If-None-Match'), isFalse);
      expect(find.textContaining('OIDC changed by another admin'), findsOneWidget);
      expect(
        t.widget<TextFormField>(find.byKey(const Key('sso_field_issuer'))).controller!.text,
        'https://edited.example.com',
      );
    });

    testWidgets('OIDC delete sends loaded ETag in If-Match', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/oidc', _oidcJson(), headers: {'etag': '"o-del"'});
      cp.routes['DELETE /v1/admin/tenants/acme/oidc'] = (_) => http204();

      await _pumpSso(t, cp);

      await t.tap(find.byKey(const Key('sso_delete')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('confirm_delete')));
      await t.pumpAndSettle();

      final delReq = cp.requests.singleWhere(
        (r) => r.method == 'DELETE' && r.url.path == '/v1/admin/tenants/acme/oidc',
      );
      expect(delReq.headers['If-Match'], '"o-del"');
    });

    testWidgets('SAML create sends If-None-Match: *', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/saml', {'error': 'not configured'}, status: 404)
        ..json('PUT /v1/admin/tenants/acme/saml', _samlJson(), headers: {'etag': '"s1"'});

      await _pumpSso(t, cp, samlTab: true);

      await t.enterText(find.byKey(const Key('saml_field_metadata_url')), 'https://idp.example.com/metadata.xml');
      await t.enterText(find.byKey(const Key('saml_group_0')), 'admins');
      await t.ensureVisible(find.byKey(const Key('saml_save')));
      await t.tap(find.byKey(const Key('saml_save')));
      await t.pumpAndSettle();

      final putReq = cp.requests.singleWhere((r) => r.method == 'PUT' && r.url.path == '/v1/admin/tenants/acme/saml');
      expect(putReq.headers['If-None-Match'], '*');
      expect(putReq.headers.containsKey('If-Match'), isFalse);
    });

    testWidgets('SAML edit shows a 412 without retrying; Refresh loads the new version', (t) async {
      var gets = 0;
      final cp = FakeControlPlane();
      cp.routes['GET /v1/admin/tenants/acme/saml'] = (_) {
        gets++;
        return http.Response(
          jsonEncode(_samlJson()),
          200,
          headers: {'content-type': 'application/json', 'etag': '"s$gets"'},
        );
      };
      cp.json('PUT /v1/admin/tenants/acme/saml', {'error': 'SAML changed by another admin'}, status: 412);
      String url() => t.widget<TextFormField>(find.byKey(const Key('saml_field_metadata_url'))).controller!.text;
      Future<void> save() async {
        await t.ensureVisible(find.byKey(const Key('saml_save')));
        await t.tap(find.byKey(const Key('saml_save')));
        await t.pumpAndSettle();
      }

      await _pumpSso(t, cp, samlTab: true);
      await t.enterText(find.byKey(const Key('saml_field_metadata_url')), 'https://edited.example.com/metadata.xml');
      await save();
      expect(find.byKey(const Key('saml_error_banner')), findsOneWidget);
      expect(find.textContaining('SAML changed by another admin'), findsWidgets);
      expect(url(), 'https://edited.example.com/metadata.xml');

      // The new version has the same visible fields; the form must still take its ETag.
      ProviderScope.containerOf(t.element(find.byType(SsoScreen))).invalidate(tenantSamlProvider('acme'));
      await t.pumpAndSettle();
      expect(url(), 'https://idp.example.com/metadata.xml');
      await save();

      final puts = cp.requests.where((r) => r.method == 'PUT').toList();
      expect(puts.map((r) => r.headers['If-Match']), ['"s1"', '"s2"']);
    });

    testWidgets('SAML delete sends loaded ETag in If-Match', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/saml', _samlJson(), headers: {'etag': '"s-del"'});
      cp.routes['DELETE /v1/admin/tenants/acme/saml'] = (_) => http204();

      await _pumpSso(t, cp, samlTab: true);

      await t.ensureVisible(find.byKey(const Key('saml_delete')));
      await t.tap(find.byKey(const Key('saml_delete')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('confirm_delete_saml')));
      await t.pumpAndSettle();

      final delReq = cp.requests.singleWhere(
        (r) => r.method == 'DELETE' && r.url.path == '/v1/admin/tenants/acme/saml',
      );
      expect(delReq.headers['If-Match'], '"s-del"');
    });
  });

  group('OnboardingScreen OIDC ETag handling', () {
    testWidgets('saving new OIDC sends If-None-Match: *', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/oidc', {'error': 'not configured'}, status: 404)
        ..json('PUT /v1/admin/tenants/acme/oidc', _oidcJson(), headers: {'etag': '"ob-1"'});

      await _pumpOnboarding(t, cp);

      await t.tap(find.text('Sign-in').first);
      await t.pumpAndSettle();
      await t.enterText(find.byKey(const ValueKey('onboarding_oidc_issuer')), 'https://idp.example.com');
      await t.enterText(find.byKey(const ValueKey('onboarding_oidc_client_id')), 'client-1');
      await t.ensureVisible(find.byKey(const ValueKey('onboarding_sso_save_button')));
      await t.tap(find.byKey(const ValueKey('onboarding_sso_save_button')));
      await t.pumpAndSettle();

      final putReq = cp.requests.singleWhere((r) => r.method == 'PUT' && r.url.path == '/v1/admin/tenants/acme/oidc');
      expect(putReq.headers['If-None-Match'], '*');
      expect(putReq.headers.containsKey('If-Match'), isFalse);
    });

    testWidgets('saving loaded OIDC sends its ETag in If-Match', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/oidc', _oidcJson(), headers: {'etag': '"ob-v1"'})
        ..json('PUT /v1/admin/tenants/acme/oidc', _oidcJson(), headers: {'etag': '"ob-v2"'});

      await _pumpOnboarding(t, cp);

      await t.tap(find.text('Sign-in').first);
      await t.pumpAndSettle();
      await t.ensureVisible(find.byKey(const ValueKey('onboarding_sso_save_button')));
      await t.tap(find.byKey(const ValueKey('onboarding_sso_save_button')));
      await t.pumpAndSettle();

      final putReq = cp.requests.singleWhere((r) => r.method == 'PUT' && r.url.path == '/v1/admin/tenants/acme/oidc');
      expect(putReq.headers['If-Match'], '"ob-v1"');
      expect(putReq.headers.containsKey('If-None-Match'), isFalse);
    });
  });
}
