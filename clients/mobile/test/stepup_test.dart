import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/contracts/engine_types.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/engine.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/platform_info.dart';
import 'package:opensase/src/ui/home_screen.dart';
import 'package:opensase/src/ui/theme.dart';

class _ReauthTestEngine extends FakeEngine {
  _ReauthTestEngine() : super(liveTraffic: false, enrolled: true);

  Completer<void>? completeReauthGate;
  bool needsSignIn = false;
  String statusError = '';
  VpnStatus? forcedVpn;

  @override
  Future<String> status() async {
    if (!needsSignIn && statusError.isEmpty) return super.status();
    return jsonEncode(
      EngineStatus(
        state: statusError.isNotEmpty ? EngineStatus.errorState : EngineStatus.stopped,
        error: statusError,
        enrolled: true,
        needsSignIn: needsSignIn,
      ).toJson(),
    );
  }

  @override
  Future<VpnStatus> vpnStatus() async => forcedVpn ?? await super.vpnStatus();

  @override
  Future<void> completeReauth(String code) async {
    await super.completeReauth(code);
    if (completeReauthGate != null) {
      await completeReauthGate!.future;
    }
    needsSignIn = false;
    statusError = '';
    forcedVpn = null;
  }
}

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
    expect(e.calls, isNot(contains('completeReauth')));
  });

  testWidgets('reauth link with code calls completeReauth before prompts disappear', (t) async {
    t.view.physicalSize = const Size(1080, 2400);
    t.view.devicePixelRatio = 2.625;
    isDesktopOverride = false;
    addTearDown(() {
      isDesktopOverride = null;
      t.view.reset();
    });

    final gate = Completer<void>();
    final e = _ReauthTestEngine()..completeReauthGate = gate;
    addTearDown(e.dispose);

    await t.pumpWidget(_wrap(e));
    await t.pumpAndSettle();

    e.deliverStepUp(ruleId: 'stepup:hr', domain: 'hr.example.com');
    await t.pumpAndSettle();
    expect(find.text('Sign in again to open hr.example.com'), findsOneWidget);

    e.deliverReauthLink('opensase://reauth?result=ok&code=xyz');
    await t.pump();

    expect(e.calls, contains('completeReauth'));
    expect(e.lastReauthCode, 'xyz');
    expect(find.text('Sign in again to open hr.example.com'), findsOneWidget);

    gate.complete();
    await t.pumpAndSettle();

    expect(find.text('Sign in again to open hr.example.com'), findsNothing);
    expect(find.text('Signed in'), findsOneWidget);
  });

  testWidgets('completeReauthError keeps prompts and shows reauthFailed text', (t) async {
    t.view.physicalSize = const Size(1080, 2400);
    t.view.devicePixelRatio = 2.625;
    isDesktopOverride = false;
    addTearDown(() {
      isDesktopOverride = null;
      t.view.reset();
    });

    final e = FakeEngine(liveTraffic: false, enrolled: true)
      ..completeReauthError = const EngineException('http 403: code expired');
    addTearDown(e.dispose);

    await t.pumpWidget(_wrap(e));
    await t.pumpAndSettle();

    e.deliverStepUp(ruleId: 'stepup:hr', domain: 'hr.example.com');
    await t.pumpAndSettle();

    e.deliverReauthLink('opensase://reauth?result=ok&code=bad');
    await t.pumpAndSettle();

    expect(e.lastReauthCode, 'bad');
    expect(find.text('The sign-in could not be completed. Try again.'), findsOneWidget);
    expect(find.text('Sign in again to open hr.example.com'), findsOneWidget);
  });

  testWidgets('needsSignIn shows card without red banner and reconnects after reauth', (t) async {
    t.view.physicalSize = const Size(1080, 2400);
    t.view.devicePixelRatio = 2.625;
    isDesktopOverride = false;
    addTearDown(() {
      isDesktopOverride = null;
      t.view.reset();
    });

    final e = _ReauthTestEngine()
      ..needsSignIn = true
      ..statusError = 'certificate expired'
      ..forcedVpn = const VpnStatus(phase: VpnPhase.failed, message: 'certificate expired');
    addTearDown(e.dispose);

    await t.pumpWidget(_wrap(e));
    await t.pumpAndSettle();

    expect(find.text('This device was off for a long time. Sign in to use it again.'), findsOneWidget);
    expect(find.byKey(const Key('return_sign_in')), findsOneWidget);
    expect(find.textContaining('Could not connect'), findsNothing);

    e.deliverReauthLink('opensase://reauth?result=ok&code=abc');
    await t.pumpAndSettle();

    expect(e.lastReauthCode, 'abc');
    expect(e.calls, ['completeReauth', 'connect']);
    expect(find.byKey(const Key('return_sign_in')), findsNothing);
  });
}
