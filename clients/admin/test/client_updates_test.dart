import 'dart:convert';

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
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(const SettingsScreen()),
    ),
  );
  await t.pumpAndSettle();

  final verticalScrollable = find.byWidgetPredicate((w) => w is Scrollable && w.axisDirection == AxisDirection.down);
  await t.scrollUntilVisible(find.byKey(const Key('client_updates_save')), 300, scrollable: verticalScrollable);
  await t.pumpAndSettle();
}

void main() {
  testWidgets('renders effective version', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/client-updates', {
        'recommendedVersion': '',
        'autoUpdate': 'off',
        'effectiveVersion': '1.2.0',
        'releaseUrl': 'https://github.com/yuky2020/opensase/releases/download/v1.2.0/',
      });

    await _pumpSettings(t, cp);

    expect(find.text('Client updates'), findsOneWidget);
    expect(find.text('Devices are told to run OpenSASE 1.2.0'), findsOneWidget);
    final offChip = t.widget<ChoiceChip>(find.byKey(const Key('client_updates_auto_off')));
    expect(offChip.selected, isTrue);
    expect(find.byKey(const Key('client_updates_window_start')), findsNothing);
  });

  testWidgets('viewer is read-only', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 't2', 'tenantRole': 'viewer'})
      ..json('GET /v1/admin/tenants/acme/client-updates', {
        'recommendedVersion': '1.2.0',
        'autoUpdate': '02:00-04:00',
        'effectiveVersion': '1.2.0',
      });

    await _pumpSettings(t, cp);

    expect(find.text('Devices are told to run OpenSASE 1.2.0'), findsOneWidget);
    expect(find.text('Only tenant admins can change client update settings.'), findsOneWidget);

    final versionField = t.widget<TextField>(find.byKey(const Key('client_updates_recommended_version')));
    expect(versionField.enabled, isFalse);

    final startField = t.widget<TextField>(find.byKey(const Key('client_updates_window_start')));
    final endField = t.widget<TextField>(find.byKey(const Key('client_updates_window_end')));
    expect(startField.enabled, isFalse);
    expect(endField.enabled, isFalse);

    final offChip = t.widget<ChoiceChip>(find.byKey(const Key('client_updates_auto_off')));
    final windowChip = t.widget<ChoiceChip>(find.byKey(const Key('client_updates_auto_window')));
    expect(offChip.onSelected, isNull);
    expect(windowChip.onSelected, isNull);
    expect(windowChip.selected, isTrue);

    final saveBtn = t.widget<FilledButton>(find.byKey(const Key('client_updates_save')));
    expect(saveBtn.onPressed, isNull);
  });

  testWidgets('save sends the expected JSON and shows a snack bar', (t) async {
    Map<String, dynamic>? sent;
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/client-updates', {
        'recommendedVersion': '',
        'autoUpdate': 'off',
        'effectiveVersion': '1.2.0',
      });
    cp.routes['PUT /v1/admin/tenants/acme/client-updates'] = (r) {
      sent = jsonDecode(r.body) as Map<String, dynamic>;
      return http.Response(
        jsonEncode({
          'recommendedVersion': sent!['recommendedVersion'],
          'autoUpdate': sent!['autoUpdate'],
          'effectiveVersion': sent!['recommendedVersion'],
          'releaseUrl': 'https://github.com/yuky2020/opensase/releases/download/v1.3.0/',
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
    };

    await _pumpSettings(t, cp);

    await t.enterText(find.byKey(const Key('client_updates_recommended_version')), '1.3.0');
    await t.tap(find.byKey(const Key('client_updates_auto_window')));
    await t.pumpAndSettle();

    await t.ensureVisible(find.byKey(const Key('client_updates_save')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('client_updates_window_start')), '01:30');
    await t.enterText(find.byKey(const Key('client_updates_window_end')), '04:00');
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('client_updates_save')));
    await t.pumpAndSettle();

    expect(sent, {'recommendedVersion': '1.3.0', 'autoUpdate': '01:30-04:00'});
    expect(find.text('Client update settings saved'), findsOneWidget);
    expect(find.text('Devices are told to run OpenSASE 1.3.0'), findsOneWidget);
  });

  testWidgets('invalid version shows an error and disables save', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/client-updates', {
        'recommendedVersion': '',
        'autoUpdate': 'off',
        'effectiveVersion': '1.2.0',
      });

    await _pumpSettings(t, cp);

    await t.enterText(find.byKey(const Key('client_updates_recommended_version')), 'not-a-version');
    await t.pumpAndSettle();

    expect(find.text('Enter a valid version (e.g. 1.2.0) or leave empty'), findsOneWidget);
    expect(t.widget<FilledButton>(find.byKey(const Key('client_updates_save'))).onPressed, isNull);

    await t.enterText(find.byKey(const Key('client_updates_recommended_version')), 'v1.2.0');
    await t.pumpAndSettle();

    expect(find.text('Enter a valid version (e.g. 1.2.0) or leave empty'), findsOneWidget);
    expect(t.widget<FilledButton>(find.byKey(const Key('client_updates_save'))).onPressed, isNull);

    await t.enterText(find.byKey(const Key('client_updates_recommended_version')), '');
    await t.pumpAndSettle();

    expect(find.text('Enter a valid version (e.g. 1.2.0) or leave empty'), findsNothing);
    expect(t.widget<FilledButton>(find.byKey(const Key('client_updates_save'))).onPressed, isNotNull);
  });

  testWidgets('invalid maintenance window shows an error and disables save', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants/acme/client-updates', {
        'recommendedVersion': '',
        'autoUpdate': 'off',
        'effectiveVersion': '1.2.0',
      });

    await _pumpSettings(t, cp);

    await t.tap(find.byKey(const Key('client_updates_auto_window')));
    await t.pumpAndSettle();
    await t.ensureVisible(find.byKey(const Key('client_updates_save')));
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const Key('client_updates_window_start')), '25:00');
    await t.pumpAndSettle();

    expect(find.text('Use 24-hour HH:MM format (00:00–23:59)'), findsOneWidget);
    expect(t.widget<FilledButton>(find.byKey(const Key('client_updates_save'))).onPressed, isNull);

    await t.enterText(find.byKey(const Key('client_updates_window_start')), '03:00');
    await t.enterText(find.byKey(const Key('client_updates_window_end')), '03:00');
    await t.pumpAndSettle();

    expect(find.text('Start and end time must differ'), findsOneWidget);
    expect(t.widget<FilledButton>(find.byKey(const Key('client_updates_save'))).onPressed, isNull);
  });
}
