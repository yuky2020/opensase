import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/policy_editor.dart';
import 'package:opensase_admin/src/data/validation.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';

Future<PolicyEditor> _pumpForm(WidgetTester t, TenantPolicy initial) async {
  desktopView(t);
  final editor = PolicyEditor(initial);
  addTearDown(editor.dispose);
  await t.pumpWidget(
    testApp(
      ListenableBuilder(
        listenable: editor,
        builder: (context, _) => PolicyForm(editor: editor),
      ),
    ),
  );
  await t.pumpAndSettle();
  return editor;
}

void main() {
  test('TenantPolicy JSON round trip for localDomains and localMdns (ADR-0058)', () {
    final empty = TenantPolicy().toJson();
    expect(empty.containsKey('localDomains'), isFalse);
    expect(empty.containsKey('localMdns'), isFalse);

    final p = TenantPolicy(localDomains: ['lan', 'fritz.box'], localMdns: true);
    final decoded = TenantPolicy.fromJson(p.toJson());
    expect(decoded.localDomains, ['lan', 'fritz.box']);
    expect(decoded.localMdns, isTrue);
    final copy = decoded.copy()..localDomains.add('home');
    expect(decoded.localDomains, ['lan', 'fritz.box']);
    expect(copy.localMdns, isTrue);
  });

  test('validateTenantPolicy checks localDomains syntax', () {
    final cases = <List<String>, String?>{
      <String>[]: null,
      ['-']: null,
      ['lan', 'fritz.box', 'home.arpa']: null,
      ['LAN']: 'localDomains[0]',
      ['lan.']: 'localDomains[0]',
      ['.lan']: 'localDomains[0]',
      ['*.lan']: 'localDomains[0]',
      ['-lan']: 'localDomains[0]',
      ['-', 'lan']: 'localDomains[0]',
      ['lan', 'lan']: 'localDomains[1]',
      List<String>.generate(17, (i) => 's$i.lan'): 'localDomains',
    };
    cases.forEach((list, field) {
      final issues = validateTenantPolicy(TenantPolicy(localDomains: list));
      if (field == null) {
        expect(issues, isEmpty, reason: '$list should be accepted');
      } else {
        expect(issues.map((i) => i.field), contains(field), reason: '$list');
      }
    });
  });

  testWidgets('Local names editor: defaults, add, turn off, restore', (t) async {
    final editor = await _pumpForm(t, TenantPolicy(defaultAction: 'allow'));

    expect(find.text('Local names'), findsOneWidget);
    for (final d in defaultLocalDomains) {
      expect(find.widgetWithText(Chip, d), findsOneWidget);
    }

    await t.enterText(find.byKey(const Key('local_domain_input')), ' Fritz.Box ');
    await t.tap(find.byKey(const Key('local_domain_add')));
    await t.pumpAndSettle();
    expect(editor.policy.localDomains, ['fritz.box']);
    expect(find.byKey(const ValueKey('local_domain_chip_fritz.box')), findsOneWidget);

    await t.tap(find.byKey(const Key('local_domains_off')));
    await t.pumpAndSettle();
    expect(editor.policy.localDomains, [noLocalDomains]);
    expect(find.byKey(const Key('local_domains_none')), findsOneWidget);

    await t.enterText(find.byKey(const Key('local_domain_input')), 'lan');
    await t.tap(find.byKey(const Key('local_domain_add')));
    await t.pumpAndSettle();
    expect(editor.policy.localDomains, ['lan']);

    await t.tap(find.byKey(const Key('local_domain_defaults')));
    await t.pumpAndSettle();
    expect(editor.policy.localDomains, isEmpty);

    await t.tap(find.byKey(const Key('local_mdns')));
    await t.pumpAndSettle();
    expect(editor.policy.localMdns, isTrue);
  });

  testWidgets('Local names are hidden when full tunnel is enforced', (t) async {
    await _pumpForm(t, TenantPolicy(defaultAction: 'allow', enforceFullTunnel: true));
    expect(find.text('Local names'), findsNothing);
    expect(find.byKey(const Key('local_mdns')), findsNothing);
  });
}
