import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/providers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/common.dart';
import 'package:opensase_admin/src/ui/infra_screens.dart';
import 'package:opensase_admin/src/ui/theme.dart';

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
        clockProvider.overrideWithValue(() => DateTime.utc(2026, 11, 20, 10)),
      ],
      child: testApp(screen),
    ),
  );
  await t.pumpAndSettle();
}

String? _tooltipMessage(WidgetTester t, String deviceId) {
  final finder = find.ancestor(of: find.byKey(ValueKey('device_key_$deviceId')), matching: find.byType(Tooltip));
  expect(finder, findsOneWidget);
  return t.widget<Tooltip>(finder).message;
}

void main() {
  testWidgets('device list: key chip shows hardware, strongbox, software and omits missing fields', (t) async {
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/tenants/acme/devices', [
        {
          'id': 'dev-tee',
          'name': 'TEE Device',
          'platform': 'android',
          'keyProtection': 'tee',
          'verifiedBoot': 'verified',
          'keyResult': 'ok',
        },
        {
          'id': 'dev-strongbox',
          'name': 'StrongBox Device',
          'platform': 'android',
          'keyProtection': 'strongbox',
          'verifiedBoot': 'unverified',
          'keyMoved': true,
        },
        {
          'id': 'dev-software',
          'name': 'Software Device',
          'platform': 'linux',
          'keyProtection': 'software',
          'keyResult': 'revoked',
        },
        {'id': 'dev-legacy', 'name': 'Legacy Device', 'platform': 'linux'},
      ]);

    await _pump(t, cp, const DevicesScreen());

    expect(find.text('Key'), findsOneWidget);

    final teeFinder = find.byKey(const ValueKey('device_key_dev-tee'));
    expect(teeFinder, findsOneWidget);
    final teeChip = t.widget<StatusChip>(teeFinder);
    expect(teeChip.label, 'Hardware');
    expect(teeChip.color, VerdictColors.light.allow);
    expect(find.descendant(of: teeFinder, matching: find.text('Hardware')), findsOneWidget);
    expect(
      _tooltipMessage(t, 'dev-tee'),
      "Verified: the device's key is in its security hardware and cannot be copied.\nBoot state: verified",
    );

    final strongBoxFinder = find.byKey(const ValueKey('device_key_dev-strongbox'));
    expect(strongBoxFinder, findsOneWidget);
    final strongBoxChip = t.widget<StatusChip>(strongBoxFinder);
    expect(strongBoxChip.label, 'StrongBox');
    expect(strongBoxChip.color, VerdictColors.light.ask);
    expect(find.descendant(of: strongBoxFinder, matching: find.text('StrongBox')), findsOneWidget);
    expect(
      _tooltipMessage(t, 'dev-strongbox'),
      "Verified: the device's key is in its security hardware and cannot be copied.\n"
      'The device had a software key before.\n'
      'Boot state: unverified',
    );

    final softwareFinder = find.byKey(const ValueKey('device_key_dev-software'));
    expect(softwareFinder, findsOneWidget);
    final softwareChip = t.widget<StatusChip>(softwareFinder);
    expect(softwareChip.label, 'Software');
    expect(softwareChip.color, lightScheme.outline);
    expect(find.descendant(of: softwareFinder, matching: find.text('Software')), findsOneWidget);
    expect(
      _tooltipMessage(t, 'dev-software'),
      "The device's key is a file, or was not verified to be in security hardware.\nLast check: revoked",
    );

    expect(find.text('Legacy Device'), findsOneWidget);
    expect(find.byKey(const ValueKey('device_key_dev-legacy')), findsNothing);
  });

  test('AdminDevice fromJson/toJson round trip with all fields', () {
    final input = <String, dynamic>{
      'id': 'dev-1',
      'userId': 'user-1',
      'name': 'Pixel 9',
      'platform': 'android',
      'revoked': false,
      'createdAt': '2026-11-20T10:00:00Z',
      'keyProtection': 'strongbox',
      'verifiedBoot': 'verified',
      'keyMoved': true,
      'keyResult': 'ok',
      'keyCheckedAt': '2026-11-20T12:30:45Z',
    };

    final d = AdminDevice.fromJson(input);
    expect(d.id, 'dev-1');
    expect(d.userId, 'user-1');
    expect(d.name, 'Pixel 9');
    expect(d.platform, 'android');
    expect(d.revoked, isFalse);
    expect(d.createdAt, DateTime.utc(2026, 11, 20, 10));
    expect(d.keyProtection, 'strongbox');
    expect(d.verifiedBoot, 'verified');
    expect(d.keyMoved, isTrue);
    expect(d.keyResult, 'ok');
    expect(d.keyCheckedAt, DateTime.utc(2026, 11, 20, 12, 30, 45));

    expect(d.toJson(), input);
    expect(AdminDevice.fromJson(d.toJson()).toJson(), input);
  });

  test('AdminDevice omits empty key fields in toJson', () {
    final d = AdminDevice.fromJson({
      'id': 'dev-legacy',
      'userId': 'user-1',
      'name': 'Legacy Device',
      'platform': 'linux',
      'revoked': false,
      'createdAt': '2026-11-20T10:00:00Z',
    });

    expect(d.keyProtection, '');
    expect(d.verifiedBoot, '');
    expect(d.keyMoved, isFalse);
    expect(d.keyResult, '');
    expect(d.keyCheckedAt, isNull);

    final json = d.toJson();
    expect(json.containsKey('keyProtection'), isFalse);
    expect(json.containsKey('verifiedBoot'), isFalse);
    expect(json.containsKey('keyMoved'), isFalse);
    expect(json.containsKey('keyResult'), isFalse);
    expect(json.containsKey('keyCheckedAt'), isFalse);
  });
}
