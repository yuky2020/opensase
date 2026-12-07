import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/providers.dart';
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
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        ...overridesFor(cp),
        sessionProvider.overrideWith(_SignedIn.new),
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 11, 20, 10)),
      ],
      child: testApp(const SettingsScreen()),
    ),
  );
  await t.pumpAndSettle();
}

Map<String, Object> _syslogDest(String id, String name) => {
  'id': id,
  'name': name,
  'kind': 'syslog',
  'streams': ['flows'],
  'enabled': true,
  'address': 'siem.example.com:6514',
  'status': {'lastSuccess': '0001-01-01T00:00:00Z', 'sent': 0, 'dropped': 0, 'lag': 0},
};

void main() {
  testWidgets('list renders name, kind, status and error', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/exports', [
        {
          'id': 'exp_1',
          'name': 'SIEM Syslog',
          'kind': 'syslog',
          'streams': ['flows', 'audit'],
          'enabled': true,
          'address': 'siem.example.com:6514',
          'status': {
            'lastSuccess': '2026-11-20T09:55:00Z',
            'lastError': 'TLS handshake failed',
            'lastErrorAt': '2026-11-20T09:59:00Z',
            'sent': 120,
            'dropped': 3,
            'lag': 12,
          },
        },
        {
          'id': 'exp_2',
          'name': 'Splunk HEC',
          'kind': 'webhook',
          'streams': ['flows'],
          'enabled': false,
          'url': 'https://hec.example.com/events',
          'hasAuthorization': true,
          'status': {'lastSuccess': '0001-01-01T00:00:00Z', 'sent': 0, 'dropped': 0, 'lag': 0},
        },
      ]);

    await _pumpSettings(t, cp);

    expect(find.text('SIEM Syslog'), findsOneWidget);
    expect(find.text('Syslog (TLS) · Flow records, Admin audit'), findsOneWidget);
    expect(find.text('Last delivery 5 minutes ago · Lag: 12 · Dropped: 3'), findsOneWidget);
    expect(find.text('TLS handshake failed'), findsOneWidget);

    expect(find.text('Splunk HEC'), findsOneWidget);
    expect(find.text('Webhook (HTTPS) · Flow records'), findsOneWidget);
    expect(find.text('Never delivered'), findsOneWidget);
  });

  testWidgets('admin sees Add destination, viewer does not', (t) async {
    final adminCp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't1', 'tenantRole': 'admin'})
      ..json('GET /v1/admin/tenants/acme/exports', [_syslogDest('exp_1', 'SIEM')]);

    await _pumpSettings(t, adminCp);
    expect(find.byKey(const Key('log_export_add')), findsOneWidget);
    expect(find.text('Add destination'), findsOneWidget);
    expect(find.byKey(const Key('log_export_enabled_exp_1')), findsOneWidget);
    expect(find.byKey(const Key('log_export_menu_exp_1')), findsOneWidget);

    final viewerCp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/exports', [_syslogDest('exp_1', 'SIEM')]);

    await _pumpSettings(t, viewerCp);
    expect(find.byKey(const Key('log_export_add')), findsNothing);
    expect(find.text('Add destination'), findsNothing);
    expect(find.byKey(const Key('log_export_enabled_exp_1')), findsNothing);
    expect(find.byKey(const Key('log_export_menu_exp_1')), findsNothing);
  });

  testWidgets('creating a webhook destination sends expected JSON without id', (t) async {
    Map<String, dynamic>? sent;
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/exports', <Object>[]);
    cp.routes['POST /v1/admin/tenants/acme/exports'] = (r) {
      sent = jsonDecode(r.body) as Map<String, dynamic>;
      return http.Response(
        jsonEncode({
          'id': 'exp_new',
          'name': sent!['name'],
          'kind': sent!['kind'],
          'streams': sent!['streams'],
          'enabled': sent!['enabled'],
          'url': sent!['url'],
          'hasAuthorization': true,
          'hasSigningSecret': true,
          'status': {'sent': 0, 'dropped': 0, 'lag': 0},
        }),
        201,
        headers: {'content-type': 'application/json'},
      );
    };

    await _pumpSettings(t, cp);

    await t.ensureVisible(find.byKey(const Key('log_export_add')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_add')));
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const Key('log_export_field_name')), 'Splunk HEC');
    await t.tap(find.byKey(const Key('log_export_kind_webhook')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_stream_audit')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('log_export_field_url')), 'https://hec.example.com/services/collector');
    await t.enterText(find.byKey(const Key('log_export_field_authorization')), 'Splunk secret-hec-token');
    await t.enterText(find.byKey(const Key('log_export_field_signing_secret')), '0123456789abcdef0123456789abcdef');
    await t.ensureVisible(find.byKey(const Key('log_export_dialog_submit')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_dialog_submit')));
    await t.pumpAndSettle();

    expect(sent, isNotNull);
    expect(sent!.containsKey('id'), isFalse);
    expect(sent, {
      'name': 'Splunk HEC',
      'kind': 'webhook',
      'streams': ['flows', 'audit'],
      'enabled': true,
      'url': 'https://hec.example.com/services/collector',
      'authorization': 'Splunk secret-hec-token',
      'signingSecret': '0123456789abcdef0123456789abcdef',
    });
    expect(find.text('Splunk HEC'), findsOneWidget);
  });

  testWidgets('editing with an empty authorization field does not send authorization', (t) async {
    Map<String, dynamic>? sent;
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/exports', [
        {
          'id': 'exp_w1',
          'name': 'Splunk HEC',
          'kind': 'webhook',
          'streams': ['flows'],
          'enabled': true,
          'url': 'https://hec.example.com/events',
          'hasAuthorization': true,
          'hasSigningSecret': true,
          'status': {'sent': 10, 'dropped': 0, 'lag': 0},
        },
      ]);
    cp.routes['PUT /v1/admin/tenants/acme/exports/exp_w1'] = (r) {
      sent = jsonDecode(r.body) as Map<String, dynamic>;
      return http.Response(
        jsonEncode({
          'id': 'exp_w1',
          'name': sent!['name'],
          'kind': 'webhook',
          'streams': sent!['streams'],
          'enabled': sent!['enabled'],
          'url': sent!['url'],
          'hasAuthorization': true,
          'hasSigningSecret': true,
          'status': {'sent': 10, 'dropped': 0, 'lag': 0},
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
    };

    await _pumpSettings(t, cp);

    await t.ensureVisible(find.byKey(const Key('log_export_menu_exp_w1')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_menu_exp_w1')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_edit_exp_w1')));
    await t.pumpAndSettle();

    expect(find.byKey(const Key('log_export_kind_webhook')), findsNothing);
    await t.enterText(find.byKey(const Key('log_export_field_name')), 'Splunk HEC Renamed');
    await t.ensureVisible(find.byKey(const Key('log_export_dialog_submit')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_dialog_submit')));
    await t.pumpAndSettle();

    expect(sent, isNotNull);
    expect(sent!.containsKey('authorization'), isFalse);
    expect(sent!.containsKey('signingSecret'), isFalse);
    expect(sent!.containsKey('clearAuthorization'), isFalse);
    expect(sent!.containsKey('clearSigningSecret'), isFalse);
    expect(sent!['name'], 'Splunk HEC Renamed');
    expect(sent!['kind'], 'webhook');
    expect(sent!['url'], 'https://hec.example.com/events');
  });

  testWidgets('add button is hidden at 4 destinations', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/exports', [
        _syslogDest('exp_1', 'Dest 1'),
        _syslogDest('exp_2', 'Dest 2'),
        _syslogDest('exp_3', 'Dest 3'),
        _syslogDest('exp_4', 'Dest 4'),
      ]);

    await _pumpSettings(t, cp);

    expect(find.text('Dest 1'), findsOneWidget);
    expect(find.byKey(const Key('log_export_add')), findsNothing);
    expect(find.text('Add destination'), findsNothing);
  });

  testWidgets('test action shows the success snack', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/exports', [_syslogDest('exp_1', 'SIEM')])
      ..json('POST /v1/admin/tenants/acme/exports/exp_1/test', {'ok': true});

    await _pumpSettings(t, cp);

    await t.ensureVisible(find.byKey(const Key('log_export_menu_exp_1')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_menu_exp_1')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('log_export_test_exp_1')));
    await t.pumpAndSettle();

    expect(
      cp.requests.any((r) => r.method == 'POST' && r.url.path == '/v1/admin/tenants/acme/exports/exp_1/test'),
      isTrue,
    );
    expect(find.text('Test event delivered'), findsOneWidget);
  });
}
