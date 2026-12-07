import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/api/policy_models.dart';
import 'package:opensase_admin/src/data/parsers.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/data/validation.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';
import 'models_test.dart' show tenantPolicyJson;

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pumpEditor(WidgetTester t) async {
  desktopView(t);
  final cp = FakeControlPlane()..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object);
  final initial = TenantPolicy.fromJson(jsonDecode(tenantPolicyJson) as Map<String, dynamic>);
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
  group('geo parsers and model', () {
    test('Match round-trips countries and asns and omits them when empty', () {
      final m = Match.fromJson({
        'countries': ['RU', 'KP'],
        'asns': [4134, 64500],
      });
      expect(m.isEmpty, isFalse);
      expect(m.toJson(), {
        'countries': ['RU', 'KP'],
        'asns': [4134, 64500],
      });
      expect(Match().isEmpty, isTrue);
      expect(Match().toJson(), isEmpty);
    });

    test('parseCountries and countryError', () {
      expect(parseCountries('ru, kp  de, ru'), ['RU', 'KP', 'DE']);
      expect(countryError('IT'), isNull);
      expect(countryError('it'), isNotNull);
      expect(countryError('ITA'), isNotNull);
      expect(countryError('12'), isNotNull);
      expect(countryError(''), isNotNull);
    });

    test('parseAsns and asnError', () {
      expect(parseAsns('4134, 64500, 4134'), [4134, 64500]);
      expect(parseAsns('4294967295'), [4294967295]);
      expect(() => parseAsns('0'), throwsFormatException);
      expect(() => parseAsns('4294967296'), throwsFormatException);
      expect(() => parseAsns('AS4134'), throwsFormatException);
      expect(asnError(1), isNull);
      expect(asnError(0), isNotNull);
      expect(asnError(maxAsn + 1), isNotNull);
    });

    test('validateTenantPolicy checks countries and asns', () {
      final ok = TenantPolicy(
        rules: [
          Rule(
            id: 'r1',
            match: Match(countries: ['RU', 'KP'], asns: [4134]),
          ),
        ],
      );
      expect(validateTenantPolicy(ok), isEmpty);

      final bad = TenantPolicy(
        rules: [
          Rule(
            id: 'r1',
            match: Match(countries: ['bad'], asns: [0]),
          ),
        ],
      );
      final fields = validateTenantPolicy(bad).map((e) => e.field).toList();
      expect(fields, contains('rules[0].match.countries[0]'));
      expect(fields, contains('rules[0].match.asns[0]'));
    });
  });

  testWidgets('editing a rule round-trips countries and ASNs', (t) async {
    await _pumpEditor(t);

    final editBtn = find.byIcon(Icons.edit).first;
    await t.ensureVisible(editBtn);
    await t.pumpAndSettle();
    await t.tap(editBtn);
    await t.pumpAndSettle();

    final attribution = find.byKey(const Key('rule_geo_attribution'));
    await t.ensureVisible(attribution);
    await t.pumpAndSettle();
    expect(t.widget<Text>(attribution).data, contains('IP geolocation by DB-IP'));
    expect(t.widget<Text>(attribution).data, contains('Edge'));

    final countriesField = find.byKey(const Key('rule_countries'));
    await t.ensureVisible(countriesField);
    await t.pumpAndSettle();
    await t.enterText(countriesField, 'ru kp, de');
    await t.pump();
    expect(t.widget<TextFormField>(countriesField).controller!.text, 'RU KP, DE');

    final asnsField = find.byKey(const Key('rule_asns'));
    await t.ensureVisible(asnsField);
    await t.pumpAndSettle();
    await t.enterText(asnsField, '4134, 64500');
    await t.pump();

    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();
    expect(countriesField, findsNothing);

    expect(find.textContaining('RU, KP, DE'), findsOneWidget);
    expect(find.textContaining('AS4134, AS64500'), findsOneWidget);

    await t.tap(find.byKey(const Key('tab_json')));
    await t.pumpAndSettle();
    final j = jsonDecode(_jsonText(t)) as Map<String, dynamic>;
    final match = ((j['rules'] as List).single as Map)['match'] as Map;
    expect(match['countries'], ['RU', 'KP', 'DE']);
    expect(match['asns'], [4134, 64500]);

    await t.tap(find.byKey(const Key('tab_form')));
    await t.pumpAndSettle();
    await t.ensureVisible(editBtn);
    await t.pumpAndSettle();
    await t.tap(editBtn);
    await t.pumpAndSettle();

    expect(t.widget<TextFormField>(countriesField).controller!.text, 'RU, KP, DE');
    expect(t.widget<TextFormField>(asnsField).controller!.text, '4134, 64500');
  });

  testWidgets('invalid country code and ASN show validation errors', (t) async {
    await _pumpEditor(t);

    final editBtn = find.byIcon(Icons.edit).first;
    await t.ensureVisible(editBtn);
    await t.pumpAndSettle();
    await t.tap(editBtn);
    await t.pumpAndSettle();

    final countriesField = find.byKey(const Key('rule_countries'));
    await t.ensureVisible(countriesField);
    await t.pumpAndSettle();
    await t.enterText(countriesField, 'ITA');
    await t.pump();
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(countriesField, findsOneWidget);
    expect(find.textContaining('Invalid country code "ITA"'), findsOneWidget);

    await t.enterText(countriesField, 'IT');
    await t.pump();

    final asnsField = find.byKey(const Key('rule_asns'));
    await t.ensureVisible(asnsField);
    await t.pumpAndSettle();
    await t.enterText(asnsField, '0');
    await t.pump();
    await t.tap(find.byKey(const Key('dialog_save')));
    await t.pumpAndSettle();

    expect(asnsField, findsOneWidget);
    expect(find.textContaining('1 to 4294967295'), findsOneWidget);
  });
}
