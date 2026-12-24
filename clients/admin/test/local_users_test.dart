import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/app.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'helpers.dart';

class _SpyStore extends MemoryStore {
  final writes = <String, String?>{};

  @override
  void write(String key, String? value) {
    writes[key] = value;
    super.write(key, value);
  }
}

/// Fake Control Plane supporting both public (`/v1/auth/local/...`) and authenticated routes.
class _FakeLocalCp {
  _FakeLocalCp({this.token = 'good-token'});

  final String token;
  final requests = <http.Request>[];
  final routes = <String, http.Response Function(http.Request)>{};
  final publicRoutes = <String, http.Response Function(http.Request)>{};

  void json(String route, Object body, {int status = 200}) =>
      routes[route] = (_) => http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

  void publicJson(String route, Object body, {int status = 200}) =>
      publicRoutes[route] = (_) =>
          http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

  late final client = MockClient((r) async {
    requests.add(r);
    final key = '${r.method} ${r.url.path}';
    final pub = publicRoutes[key];
    if (pub != null) return pub(r);
    if (r.headers['Authorization'] != 'Bearer $token') {
      return http.Response(jsonEncode({'error': 'unauthorized'}), 401);
    }
    final h = routes[key];
    return h == null ? http.Response(jsonEncode({'error': 'not found'}), 404) : h(r);
  });
}

List<Override> _overrides(_FakeLocalCp cp, {KeyValueStore? tab, KeyValueStore? persistent}) => [
  httpClientProvider.overrideWithValue(cp.client),
  apiBaseProvider.overrideWithValue(Uri.parse('https://cp.test:9443/admin/')),
  tabStorageProvider.overrideWithValue(tab ?? MemoryStore()),
  persistentStorageProvider.overrideWithValue(persistent ?? MemoryStore()),
];

Future<void> _pumpApp(WidgetTester t, _FakeLocalCp cp, {KeyValueStore? tab, KeyValueStore? persistent}) async {
  desktopView(t);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: _overrides(cp, tab: tab, persistent: persistent),
      child: const AdminApp(),
    ),
  );
  await t.pumpAndSettle();
}

void main() {
  testWidgets('login local success stores token and navigates to overview', (t) async {
    final tab = _SpyStore();
    final persistent = _SpyStore();
    Map<String, dynamic>? loginBody;
    String? loginAuthHeader;

    final cp = _FakeLocalCp(token: 'osa_local_tok')
      ..publicRoutes['POST /v1/auth/local/acme/login'] = (r) {
        loginAuthHeader = r.headers['Authorization'];
        loginBody = jsonDecode(r.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({'token': 'osa_local_tok', 'expiresAt': '2026-12-22T00:00:00Z', 'role': 'admin'}),
          200,
          headers: {'content-type': 'application/json'},
        );
      }
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/edges', [])
      ..json('GET /v1/admin/tenants/acme/devices', [])
      ..json('GET /v1/admin/tenants/acme/connectors', [])
      ..json('GET /v1/admin/tenants/acme/flows', {'records': []})
      ..json('GET /v1/admin/tenants/acme/flows/counts', {'blocked': 0, 'kinds': {}});

    await _pumpApp(t, cp, tab: tab, persistent: persistent);

    await t.enterText(find.byKey(const Key('login_local_tenant')), 'acme');
    await t.enterText(find.byKey(const Key('login_local_email')), 'alice@example.com');
    await t.enterText(find.byKey(const Key('login_local_password')), 'correct-horse-battery');
    await t.enterText(find.byKey(const Key('login_local_code')), '123456');
    await t.tap(find.byKey(const Key('login_local_remember')));
    await t.tap(find.byKey(const Key('login_local_submit')));
    await t.pumpAndSettle();

    expect(loginAuthHeader, isNull);
    expect(loginBody, {'email': 'alice@example.com', 'password': 'correct-horse-battery', 'code': '123456'});
    expect(find.byKey(const Key('login_local_submit')), findsNothing);
    expect(find.byKey(const Key('stat_devices')), findsOneWidget);
    expect(tab.read(tokenKey), 'osa_local_tok');
    expect(persistent.writes.values, isNot(contains('osa_local_tok')));
  });

  testWidgets('login local failure shows generic message and clears password and code', (t) async {
    final tab = _SpyStore();
    final cp = _FakeLocalCp()..publicJson('POST /v1/auth/local/acme/login', {'error': 'sign-in failed'}, status: 401);

    await _pumpApp(t, cp, tab: tab);

    await t.enterText(find.byKey(const Key('login_local_tenant')), 'acme');
    await t.enterText(find.byKey(const Key('login_local_email')), 'alice@example.com');
    await t.enterText(find.byKey(const Key('login_local_password')), 'wrong-password');
    await t.enterText(find.byKey(const Key('login_local_code')), '654321');
    await t.tap(find.byKey(const Key('login_local_submit')));
    await t.pumpAndSettle();

    expect(find.text('Sign-in failed. Check your email, password and code.'), findsOneWidget);
    expect(t.widget<TextField>(find.byKey(const Key('login_local_password'))).controller!.text, isEmpty);
    expect(t.widget<TextField>(find.byKey(const Key('login_local_code'))).controller!.text, isEmpty);
    expect(tab.read(tokenKey), isNull);
  });

  testWidgets('setup screen shows secret and QrImageView, refuses short and mismatched passwords', (t) async {
    final tab = _SpyStore();
    final persistent = _SpyStore();
    String? queriedToken;
    Map<String, dynamic>? completedBody;

    final cp = _FakeLocalCp()
      ..publicRoutes['POST /v1/auth/local/setup/info'] = (r) {
        queriedToken = (jsonDecode(r.body) as Map<String, dynamic>)['token'] as String?;
        return http.Response(
          jsonEncode({
            'tenant': 'acme',
            'email': 'alice@example.com',
            'issuer': 'OpenSASE (acme)',
            'secret': 'JBSWY3DPEHPK3PXP',
            'uri':
                'otpauth://totp/OpenSASE%20(acme):alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenSASE%20(acme)',
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      }
      ..publicRoutes['POST /v1/auth/local/setup'] = (r) {
        completedBody = jsonDecode(r.body) as Map<String, dynamic>;
        return http204();
      };

    await _pumpApp(t, cp, tab: tab, persistent: persistent);

    final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));
    container.read(routerProvider).go('/local-setup?token=setup-tok-1');
    await t.pumpAndSettle();

    expect(queriedToken, 'setup-tok-1');
    expect(find.text('alice@example.com'), findsOneWidget);
    expect(find.text('JBSWY3DPEHPK3PXP'), findsOneWidget);
    expect(find.byType(QrImageView), findsOneWidget);

    // Short password is refused locally.
    await t.enterText(find.byKey(const Key('local_setup_password')), 'too-short');
    await t.enterText(find.byKey(const Key('local_setup_repeat')), 'too-short');
    await t.enterText(find.byKey(const Key('local_setup_code')), '123456');
    await t.ensureVisible(find.byKey(const Key('local_setup_submit')));
    await t.tap(find.byKey(const Key('local_setup_submit')));
    await t.pumpAndSettle();
    expect(find.text('Password must be 12 to 128 characters'), findsOneWidget);
    expect(completedBody, isNull);

    // Mismatched passwords are refused locally.
    await t.enterText(find.byKey(const Key('local_setup_password')), 'valid-long-password');
    await t.enterText(find.byKey(const Key('local_setup_repeat')), 'different-long-password');
    await t.ensureVisible(find.byKey(const Key('local_setup_submit')));
    await t.tap(find.byKey(const Key('local_setup_submit')));
    await t.pumpAndSettle();
    expect(find.text('Passwords do not match'), findsOneWidget);
    expect(completedBody, isNull);

    // Matching valid password completes setup and keeps nothing in storage.
    await t.enterText(find.byKey(const Key('local_setup_repeat')), 'valid-long-password');
    await t.ensureVisible(find.byKey(const Key('local_setup_submit')));
    await t.tap(find.byKey(const Key('local_setup_submit')));
    await t.pumpAndSettle();

    expect(completedBody, {'token': 'setup-tok-1', 'password': 'valid-long-password', 'code': '123456'});
    expect(
      find.text('Your account is ready. Sign in on the portal, or enrol your device from the OpenSASE app.'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('local_setup_go_login')), findsOneWidget);
    expect(tab.writes, isEmpty);
    expect(persistent.writes, isEmpty);
  });

  testWidgets('setup screen shows invalid link message on error', (t) async {
    final cp = _FakeLocalCp()..publicJson('POST /v1/auth/local/setup/info', {'error': 'not found'}, status: 404);

    await _pumpApp(t, cp);

    final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));
    container.read(routerProvider).go('/local-setup?token=expired');
    await t.pumpAndSettle();

    expect(find.text('This setup link is not valid any more. Ask your administrator for a new one.'), findsOneWidget);
  });

  testWidgets('users screen hides local accounts section for a viewer', (t) async {
    final tab = MemoryStore()..write(tokenKey, 'good-token');
    final cp = _FakeLocalCp()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/edges', [])
      ..json('GET /v1/admin/tenants/acme/devices', [])
      ..json('GET /v1/admin/tenants/acme/connectors', [])
      ..json('GET /v1/admin/tenants/acme/flows', {'records': []})
      ..json('GET /v1/admin/tenants/acme/flows/counts', {'blocked': 0, 'kinds': {}})
      ..json('GET /v1/admin/tenants/acme/users', [
        {'id': 'u1', 'email': 'bob@example.com', 'name': 'Bob'},
      ]);

    await _pumpApp(t, cp, tab: tab);

    final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));
    container.read(routerProvider).go('/users');
    await t.pumpAndSettle();

    expect(find.text('bob@example.com'), findsOneWidget);
    expect(find.byKey(const Key('local_accounts_section')), findsNothing);
    expect(find.text('Local accounts'), findsNothing);
    expect(cp.requests.where((r) => r.url.path.contains('/local-users')), isEmpty);
  });

  testWidgets('users screen shows local accounts for admin, Add defaults devices off, and shows setup link', (t) async {
    final tab = MemoryStore()..write(tokenKey, 'good-token');
    Map<String, dynamic>? createdBody;

    final cp = _FakeLocalCp()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/edges', [])
      ..json('GET /v1/admin/tenants/acme/devices', [])
      ..json('GET /v1/admin/tenants/acme/connectors', [])
      ..json('GET /v1/admin/tenants/acme/flows', {'records': []})
      ..json('GET /v1/admin/tenants/acme/flows/counts', {'blocked': 0, 'kinds': {}})
      ..json('GET /v1/admin/tenants/acme/users', [])
      ..json('GET /v1/admin/tenants/acme/local-users', [
        {
          'id': 'lu1',
          'email': 'admin@example.com',
          'name': 'Alice Admin',
          'portalRole': 'admin',
          'devices': true,
          'allowedCidrs': ['10.0.0.0/8'],
          'allowedCountries': ['IT'],
          'disabled': false,
          'state': 'active',
          'createdAt': '2026-12-21T10:00:00Z',
        },
      ])
      ..routes['POST /v1/admin/tenants/acme/local-users'] = (r) {
        createdBody = jsonDecode(r.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'user': {
              'id': 'lu2',
              'email': 'carol@example.com',
              'name': 'Carol',
              'portalRole': '',
              'devices': false,
              'allowedCidrs': <String>[],
              'allowedCountries': ['IT', 'DE'],
              'disabled': false,
              'state': 'setup-pending',
              'createdAt': '2026-12-21T12:00:00Z',
            },
            'setupUrl': '/admin/#/local-setup?token=one-time-tok',
            'expiresAt': '2026-12-24T12:00:00Z',
          }),
          201,
          headers: {'content-type': 'application/json'},
        );
      };

    await _pumpApp(t, cp, tab: tab);

    final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));
    container.read(routerProvider).go('/users');
    await t.pumpAndSettle();

    expect(find.byKey(const Key('local_accounts_section')), findsOneWidget);
    expect(find.text('Local accounts'), findsOneWidget);
    expect(find.text('admin@example.com'), findsOneWidget);
    expect(find.byKey(const Key('local_user_devices_lu1')), findsOneWidget);
    expect(find.byKey(const Key('local_user_state_lu1')), findsOneWidget);

    await t.ensureVisible(find.byKey(const Key('local_user_add')));
    await t.tap(find.byKey(const Key('local_user_add')));
    await t.pumpAndSettle();

    final devicesSwitch = t.widget<SwitchListTile>(find.byKey(const Key('local_user_devices')));
    expect(devicesSwitch.value, isFalse);

    await t.enterText(find.byKey(const Key('local_user_email')), 'carol@example.com');
    await t.enterText(find.byKey(const Key('local_user_name')), 'Carol');
    await t.enterText(find.byKey(const Key('local_user_countries')), 'it, de');
    await t.pumpAndSettle();

    expect(
      find.text(
        'Country limits need geolocation data on the Control Plane; without it this user cannot sign in to the portal.',
      ),
      findsOneWidget,
    );

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(createdBody, {
      'email': 'carol@example.com',
      'name': 'Carol',
      'portalRole': '',
      'devices': false,
      'allowedCidrs': <String>[],
      'allowedCountries': ['IT', 'DE'],
      'disabled': false,
    });

    expect(find.byKey(const Key('local_setup_link_dialog')), findsOneWidget);
    expect(find.text('Send this link to the user. It works once and expires in 72 hours.'), findsOneWidget);
    expect(find.textContaining('/admin/#/local-setup?token=one-time-tok'), findsOneWidget);
    expect(find.byIcon(Icons.copy), findsOneWidget);
  });

  testWidgets('disabling a local user asks first and Cancel sends nothing', (t) async {
    final tab = MemoryStore()..write(tokenKey, 'good-token');
    final cp = _FakeLocalCp()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/edges', [])
      ..json('GET /v1/admin/tenants/acme/devices', [])
      ..json('GET /v1/admin/tenants/acme/connectors', [])
      ..json('GET /v1/admin/tenants/acme/flows', {'records': []})
      ..json('GET /v1/admin/tenants/acme/flows/counts', {'blocked': 0, 'kinds': {}})
      ..json('GET /v1/admin/tenants/acme/users', [])
      ..json('GET /v1/admin/tenants/acme/local-users', [
        {
          'id': 'lu1',
          'email': 'admin@example.com',
          'name': 'Alice Admin',
          'portalRole': 'admin',
          'devices': true,
          'allowedCidrs': <String>[],
          'allowedCountries': <String>[],
          'disabled': false,
          'state': 'active',
          'createdAt': '2026-12-21T10:00:00Z',
        },
      ])
      ..json('PUT /v1/admin/tenants/acme/local-users/lu1', {
        'id': 'lu1',
        'email': 'admin@example.com',
        'name': 'Alice Admin',
        'portalRole': 'admin',
        'devices': true,
        'allowedCidrs': <String>[],
        'allowedCountries': <String>[],
        'disabled': true,
        'state': 'disabled',
        'createdAt': '2026-12-21T10:00:00Z',
      });

    await _pumpApp(t, cp, tab: tab);

    final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));
    container.read(routerProvider).go('/users');
    await t.pumpAndSettle();

    await t.ensureVisible(find.byKey(const Key('local_user_toggle_lu1')));
    await t.tap(find.byKey(const Key('local_user_toggle_lu1')));
    await t.pumpAndSettle();

    expect(find.text('Disable admin@example.com?'), findsOneWidget);
    expect(find.byKey(const Key('confirm_disable_local_user')), findsOneWidget);

    await t.tap(find.text('Cancel'));
    await t.pumpAndSettle();

    expect(find.byKey(const Key('confirm_disable_local_user')), findsNothing);
    expect(cp.requests.where((r) => r.method == 'PUT'), isEmpty);

    await t.tap(find.byKey(const Key('local_user_toggle_lu1')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('confirm_disable_local_user')));
    await t.pumpAndSettle();

    final put = cp.requests.singleWhere((r) => r.method == 'PUT');
    expect((jsonDecode(put.body) as Map<String, dynamic>)['disabled'], isTrue);
  });

  testWidgets('signing a local user out everywhere asks first', (t) async {
    final tab = MemoryStore()..write(tokenKey, 'good-token');
    final cp = _FakeLocalCp()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/edges', [])
      ..json('GET /v1/admin/tenants/acme/devices', [])
      ..json('GET /v1/admin/tenants/acme/connectors', [])
      ..json('GET /v1/admin/tenants/acme/flows', {'records': []})
      ..json('GET /v1/admin/tenants/acme/flows/counts', {'blocked': 0, 'kinds': {}})
      ..json('GET /v1/admin/tenants/acme/users', [])
      ..json('GET /v1/admin/tenants/acme/local-users', [
        {
          'id': 'lu1',
          'email': 'admin@example.com',
          'name': 'Alice Admin',
          'portalRole': 'admin',
          'devices': true,
          'allowedCidrs': <String>[],
          'allowedCountries': <String>[],
          'disabled': false,
          'state': 'active',
          'createdAt': '2026-12-21T10:00:00Z',
        },
      ])
      ..routes['POST /v1/admin/tenants/acme/local-users/lu1/sign-out'] = (_) => http.Response('', 204);

    await _pumpApp(t, cp, tab: tab);

    final container = ProviderScope.containerOf(t.element(find.byType(AdminApp)));
    container.read(routerProvider).go('/users');
    await t.pumpAndSettle();

    await t.ensureVisible(find.byKey(const Key('local_user_sign_out_lu1')));
    await t.tap(find.byKey(const Key('local_user_sign_out_lu1')));
    await t.pumpAndSettle();
    expect(cp.requests.where((r) => r.method == 'POST'), isEmpty);
    await t.tap(find.byKey(const Key('confirm_sign_out_local_user')));
    await t.pumpAndSettle();
    expect(cp.requests.where((r) => r.method == 'POST'), hasLength(1));
    expect(find.text('admin@example.com is signed out of the portal.'), findsOneWidget);
  });
}
