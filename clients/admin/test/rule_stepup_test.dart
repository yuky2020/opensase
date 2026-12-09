import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/api/policy_models.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/data/validation.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';
import 'models_test.dart' show tenantPolicyJson;

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pumpEditor(WidgetTester t, TenantPolicy initial) async {
  desktopView(t);
  final cp = FakeControlPlane()..json('GET /v1/admin/tenants/acme/policy', initial.toJson());
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(PolicyEditorView(tenant: 'acme', initial: initial)),
    ),
  );
  await t.pumpAndSettle();
}

String _jsonText(WidgetTester t) => t.widget<TextField>(find.byKey(const Key('policy_json'))).controller!.text;

void main() {
  group('step-up authMaxAge model and validation', () {
    test('Match round-trips authMaxAge and omits it when zero', () {
      final m = Match.fromJson({
        'domains': ['hr.example.com'],
        'authMaxAge': 1800,
      });
      expect(m.isEmpty, isFalse);
      expect(m.authMaxAge, 1800);
      expect(m.toJson(), {
        'domains': ['hr.example.com'],
        'authMaxAge': 1800,
      });

      final empty = Match();
      expect(empty.isEmpty, isTrue);
      expect(empty.toJson(), isEmpty);
    });

    test('validateTenantPolicy enforces bounds and allow-only', () {
      final ok = TenantPolicy(
        rules: [
          Rule(
            id: 'hr',
            action: Verdicts.allow,
            match: Match(domains: ['hr.example.com'], authMaxAge: 900),
          ),
        ],
      );
      expect(validateTenantPolicy(ok), isEmpty);

      final tooShort = TenantPolicy(
        rules: [Rule(id: 'hr', action: Verdicts.allow, match: Match(authMaxAge: 60))],
      );
      expect(validateTenantPolicy(tooShort).map((e) => e.field), contains('rules[0].match.authMaxAge'));

      final onBlock = TenantPolicy(
        rules: [Rule(id: 'blk', action: Verdicts.block, match: Match(authMaxAge: 600))],
      );
      expect(validateTenantPolicy(onBlock).map((e) => e.field), contains('rules[0].match.authMaxAge'));
    });
  });

  testWidgets('allow rule editor saves authMaxAge in seconds and shows chip in rule list', (t) async {
    final initial = TenantPolicy.fromJson(jsonDecode(tenantPolicyJson) as Map<String, dynamic>);
    initial.rules = [
      Rule(
        id: 'allow-hr',
        priority: 10,
        action: Verdicts.allow,
        match: Match(domains: ['hr.example.com']),
      ),
      Rule(
        id: 'block-smtp',
        priority: 20,
        action: Verdicts.block,
        match: Match(ports: [PortRange(from: 25)]),
      ),
    ];
    await _pumpEditor(t, initial);

    // Block rule does not show the field.
    final editBtns = find.byIcon(Icons.edit);
    await t.ensureVisible(editBtns.at(1));
    await t.pumpAndSettle();
    await t.tap(editBtns.at(1));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('rule_auth_max_age')), findsNothing);
    await t.tap(find.text('Cancel'));
    await t.pumpAndSettle();

    // Allow rule shows the field, rejects < 5 minutes, and saves hours as seconds.
    await t.ensureVisible(editBtns.first);
    await t.pumpAndSettle();
    await t.tap(editBtns.first);
    await t.pumpAndSettle();

    final ageField = find.byKey(const Key('rule_auth_max_age'));
    expect(ageField, findsOneWidget);

    await t.enterText(ageField, '2');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(find.text('Enter between 5 minutes and 30 days'), findsOneWidget);

    await t.enterText(ageField, '15');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(ageField, findsNothing);

    // Chip shown in rule list.
    expect(find.byKey(const Key('rule_stepup_chip_allow-hr')), findsOneWidget);
    expect(find.text('Sign-in ≤ 15m'), findsOneWidget);

    // JSON stores seconds (900).
    await t.tap(find.byKey(const Key('tab_json')));
    await t.pumpAndSettle();
    final j = jsonDecode(_jsonText(t)) as Map<String, dynamic>;
    final match = ((j['rules'] as List).first as Map)['match'] as Map;
    expect(match['authMaxAge'], 900);

    // Re-editing in hours saves 7200 and renders "Sign-in ≤ 2h".
    await t.tap(find.byKey(const Key('tab_form')));
    await t.pumpAndSettle();
    await t.ensureVisible(editBtns.first);
    await t.pumpAndSettle();
    await t.tap(editBtns.first);
    await t.pumpAndSettle();

    expect(t.widget<TextFormField>(ageField).controller!.text, '15');
    await t.tap(find.byKey(const Key('rule_auth_max_age_unit')));
    await t.pumpAndSettle();
    await t.tap(find.text('Hours').last);
    await t.pumpAndSettle();
    await t.enterText(ageField, '2');
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(find.text('Sign-in ≤ 2h'), findsOneWidget);
    await t.tap(find.byKey(const Key('tab_json')));
    await t.pumpAndSettle();
    final j2 = jsonDecode(_jsonText(t)) as Map<String, dynamic>;
    final match2 = ((j2['rules'] as List).first as Map)['match'] as Map;
    expect(match2['authMaxAge'], 7200);
  });
}
