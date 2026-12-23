import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/contracts/policy.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/policy_logic.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/ui/apps_screen.dart';
import 'package:opensase/src/ui/dns_screen.dart';
import 'package:opensase/src/ui/rules_screen.dart';
import 'package:opensase/src/ui/theme.dart';

Widget _host(FakeEngine e, Widget child, {Locale locale = const Locale('en')}) => ProviderScope(
  overrides: [
    engineProvider.overrideWithValue(e),
    userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
    pollIntervalProvider.overrideWithValue(null),
  ],
  child: MaterialApp(
    theme: buildTheme(Brightness.light),
    locale: locale,
    localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
    supportedLocales: AppLocalizations.supportedLocales,
    home: Scaffold(body: child),
  ),
);

void main() {
  testWidgets('Rules screen hides add button, shows desktop banner, and refuses saving when unsupported', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(800, 1600);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    final e = FakeEngine(liveTraffic: false, enrolled: true, supportsUserRules: false);
    await tester.pumpWidget(_host(e, const RulesScreen()));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('rules_add')), findsNothing);
    expect(find.text('Personal rules are not available on Windows and Linux yet.'), findsOneWidget);
    expect(find.text('Your organization does not allow personal rules.'), findsNothing);

    final container = ProviderScope.containerOf(tester.element(find.byType(RulesScreen)));
    final result = await container
        .read(coreProvider.notifier)
        .updateUserLayer((u) => PolicyLogic.addDomainRule(u, 'example.com', Verdict.block));
    expect(result, isA<SaveForbidden>());
    expect(e.calls, isNot(contains('setUserRules')));
  });

  testWidgets('DNS screen shows desktop banner and disables controls when unsupported', (tester) async {
    tester.view.physicalSize = const Size(800, 1600);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    final e = FakeEngine(liveTraffic: false, enrolled: true, supportsUserRules: false);
    await tester.pumpWidget(_host(e, const DnsScreen()));
    await tester.pumpAndSettle();

    expect(find.text('Personal rules are not available on Windows and Linux yet.'), findsOneWidget);
    expect(find.text('Your organization does not allow personal rules.'), findsNothing);
    expect(tester.widget<TextField>(find.byKey(const Key('dns_domain'))).enabled, isFalse);
  });

  testWidgets('Apps screen shows desktop banner in Italian and disables toggles when unsupported', (tester) async {
    final e = FakeEngine(liveTraffic: false, enrolled: true, supportsUserRules: false);
    await tester.pumpWidget(_host(e, AppsScreen(onOpen: (_) {}), locale: const Locale('it')));
    await tester.pumpAndSettle();

    expect(find.text('Le regole personali non sono ancora disponibili su Windows e Linux.'), findsOneWidget);
    final toggle = tester.widget<IconButton>(find.byKey(const Key('toggle_com.android.chrome_wifi')));
    expect(toggle.onPressed, isNull);
  });
}
