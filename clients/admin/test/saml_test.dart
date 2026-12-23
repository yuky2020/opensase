import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/browser_nav.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/sso_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pumpSsoOnSamlTab(WidgetTester t, FakeControlPlane cp, {void Function(String url)? onOpenTab}) async {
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
      overrides: [
        ...overridesFor(cp),
        sessionProvider.overrideWith(_SignedIn.new),
        if (onOpenTab != null) browserTabNavProvider.overrideWithValue(onOpenTab),
      ],
      child: testApp(const SsoScreen()),
    ),
  );
  await t.pumpAndSettle();
  await t.tap(find.byKey(const Key('sso_tab_saml')));
  await t.pumpAndSettle();
}

void main() {
  testWidgets('SAML tab renders SP values, opens metadata URL, and saves form', (t) async {
    String? openedUrl;
    Map<String, dynamic>? savedBody;
    var configured = false;

    final cp = FakeControlPlane();
    cp.routes['GET /v1/admin/tenants/acme/saml'] = (_) {
      if (!configured) {
        return http.Response(jsonEncode({'error': 'not configured'}), 404);
      }
      return http.Response(
        jsonEncode({
          'idpMetadataUrl': 'https://idp.example.com/metadata.xml',
          'groupAttribute': 'memberOf',
          'groupRoles': {'sec-admins': 'admin'},
          'idpEntityId': 'https://idp.example.com/entity',
          'entityId': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
          'acsUrl': 'https://cp.test:9443/v1/auth/saml/acme/acs',
          'metadataUrl': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
          'spCertificate': '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n',
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
    };
    cp.routes['PUT /v1/admin/tenants/acme/saml'] = (req) {
      savedBody = jsonDecode(req.body) as Map<String, dynamic>;
      configured = true;
      return http.Response(
        jsonEncode({
          'idpMetadataUrl': savedBody!['idpMetadataUrl'],
          'groupAttribute': savedBody!['groupAttribute'],
          'groupRoles': savedBody!['groupRoles'],
          'idpEntityId': 'https://idp.example.com/entity',
          'entityId': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
          'acsUrl': 'https://cp.test:9443/v1/auth/saml/acme/acs',
          'metadataUrl': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
          'spCertificate': '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n',
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
    };

    await _pumpSsoOnSamlTab(t, cp, onOpenTab: (u) => openedUrl = u);

    // SP values render with copy buttons and metadata download button.
    expect(find.byKey(const Key('saml_view_entity_id')), findsOneWidget);
    expect(find.byKey(const Key('saml_view_acs_url')), findsOneWidget);
    expect(find.byKey(const Key('saml_view_metadata_url')), findsOneWidget);
    expect(find.text('https://cp.test:9443/v1/auth/saml/acme/acs'), findsOneWidget);
    expect(find.text('https://cp.test:9443/v1/auth/saml/acme/metadata'), findsNWidgets(2));

    await t.tap(find.byKey(const Key('saml_download_metadata')));
    await t.pumpAndSettle();
    expect(openedUrl, 'https://cp.test:9443/v1/auth/saml/acme/metadata');

    // Fill metadata URL, group attribute, and group-role mapping, then save.
    await t.enterText(find.byKey(const Key('saml_field_metadata_url')), 'https://idp.example.com/metadata.xml');
    await t.enterText(find.byKey(const Key('saml_field_group_attribute')), 'memberOf');
    await t.enterText(find.byKey(const Key('saml_group_0')), 'sec-admins');
    await t.ensureVisible(find.byKey(const Key('saml_save')));
    await t.tap(find.byKey(const Key('saml_save')));
    await t.pumpAndSettle();

    expect(savedBody, isNotNull);
    expect(savedBody!['idpMetadataUrl'], 'https://idp.example.com/metadata.xml');
    expect(savedBody!['groupAttribute'], 'memberOf');
    expect(savedBody!['groupRoles'], {'sec-admins': 'admin'});
    expect(find.text('https://idp.example.com/entity'), findsOneWidget);
  });

  testWidgets('SAML tab handles 409 conflict and delete confirmation', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/tenants/acme/saml', {
        'idpMetadataXml': '<EntityDescriptor entityID="https://idp.example.com"/>',
        'groupAttribute': 'groups',
        'groupRoles': {'admins': 'admin'},
        'idpEntityId': 'https://idp.example.com',
        'entityId': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
        'acsUrl': 'https://cp.test:9443/v1/auth/saml/acme/acs',
        'metadataUrl': 'https://cp.test:9443/v1/auth/saml/acme/metadata',
      })
      ..json('PUT /v1/admin/tenants/acme/saml', {'error': 'OIDC already configured'}, status: 409);
    cp.routes['DELETE /v1/admin/tenants/acme/saml'] = (_) => http204();

    await _pumpSsoOnSamlTab(t, cp);

    // Pasted XML mode is preselected when idpMetadataXml is set.
    expect(find.byKey(const Key('saml_field_metadata_xml')), findsOneWidget);

    // 409 conflict displays the friendly OIDC-removal message.
    await t.ensureVisible(find.byKey(const Key('saml_save')));
    await t.tap(find.byKey(const Key('saml_save')));
    await t.pumpAndSettle();
    expect(find.text('Remove the OIDC configuration first'), findsWidgets);

    // Delete button asks for confirmation and calls DELETE.
    await t.ensureVisible(find.byKey(const Key('saml_delete')));
    await t.tap(find.byKey(const Key('saml_delete')));
    await t.pumpAndSettle();
    expect(find.text('Remove SAML configuration?'), findsOneWidget);
    await t.tap(find.byKey(const Key('confirm_delete_saml')));
    await t.pumpAndSettle();
    expect(cp.requests.any((r) => r.method == 'DELETE' && r.url.path == '/v1/admin/tenants/acme/saml'), isTrue);
  });

  testWidgets('Test shows what the metadata says and saves nothing', (t) async {
    final cp = FakeControlPlane();
    cp.routes['GET /v1/admin/tenants/acme/saml'] = (_) => http.Response(jsonEncode({'error': 'not found'}), 404);
    cp.routes['POST /v1/admin/tenants/acme/saml/test'] = (_) => http.Response(
      jsonEncode({
        'entityId': 'https://idp.example.com',
        'ssoUrl': 'https://idp.example.com/sso',
        'certificates': [
          {'subject': 'CN=old', 'notAfter': '2026-01-02T00:00:00Z', 'expired': true},
        ],
      }),
      200,
    );
    await _pumpSsoOnSamlTab(t, cp);
    await t.enterText(find.byKey(const Key('saml_field_metadata_url')), 'https://idp.example.com/metadata.xml');
    await t.ensureVisible(find.byKey(const Key('saml_test')));
    await t.tap(find.byKey(const Key('saml_test')));
    await t.pumpAndSettle();
    expect(find.text('The metadata is valid'), findsOneWidget);
    expect(find.text('Certificate CN=old expired on 2026-01-02'), findsOneWidget);
    expect(cp.requests.where((r) => r.method == 'PUT'), isEmpty);
  });
}
