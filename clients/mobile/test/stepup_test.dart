
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/platform_info.dart';
import 'package:opensase/src/ui/home_screen.dart';
import 'package:opensase/src/ui/theme.dart';

Widget _wrap(FakeEngine engine) => ProviderScope(
  overrides: [
    engineProvider.overrideWithValue(engine),
    userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
    pollIntervalProvider.overrideWithValue(null),
  ],
  child: MaterialApp(
    theme: buildTheme(Brightness.light),
    localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
    supportedLocales: AppLocalizations.supportedLocales,
    home: Scaffold(body: HomeScreen(onOpenApp: (_) {})),
  ),
);

void main() {
  testWidgets('stepup event shows banner, dedupes per rule, calls startReauth, handles ok/denied', (t) async {
    t.view.physicalSize = const Size(1080, 2400);
    t.view.devicePixelRatio = 2.625;
    isDesktopOverride = false;
    addTearDown(() {
      isDesktopOverride = null;
      t.view.reset();
    });

    final e = FakeEngine(liveTraffic: false, enrolled: true);
    addTearDown(e.dispose);

    await t.pumpWidget(_wrap(e));
    await t.pumpAndSettle();

    // Deliver step-up event for a domain.
    e.deliverStepUp(ruleId: 'stepup:hr', domain: 'hr.example.com');
    await t.pumpAndSettle();

    expect(find.text('Sign in again to open hr.example.com'), findsOneWidget);
    expect(find.byKey(const Key('stepup_sign_in_stepup:hr')), findsOneWidget);

    // Duplicate event for the same rule is deduplicated while shown.
    e.deliverStepUp(ruleId: 'stepup:hr', domain: 'hr.example.com');
    await t.pumpAndSettle();
    expect(find.text('Sign in again to open hr.example.com'), findsOneWidget);

    // Different rule using an app package shows its label.
    e.deliverStepUp(ruleId: 'stepup:teams', app: 'com.microsoft.teams');
    await t.pumpAndSettle();
    expect(find.text('Sign in again to open Microsoft Teams'), findsOneWidget);

    // Tapping Sign in calls startReauth('opensase://reauth') and opens the browser.
    await t.tap(find.byKey(const Key('stepup_sign_in_stepup:hr')));
    await t.pumpAndSettle();
    expect(e.calls, contains('startReauth'));
    expect(e.lastReauthReturnTo, 'opensase://reauth');
    expect(e.lastOpenedUrl, e.reauthUrl);

    // Denied callback shows feedback and keeps the banners.
    e.deliverReauthLink('opensase://reauth?result=denied');
    await t.pumpAndSettle();
    expect(find.text("Sign-in did not match this device's user"), findsOneWidget);
    expect(find.text('Sign in again to open hr.example.com'), findsOneWidget);

    // Ok callback clears banners and shows Signed in.
    e.deliverReauthLink('opensase://reauth?result=ok');
    await t.pumpAndSettle();
    expect(find.text('Signed in'), findsOneWidget);
    expect(find.text('Sign in again to open hr.example.com'), findsNothing);
    expect(find.text('Sign in again to open Microsoft Teams'), findsNothing);
  });

}
