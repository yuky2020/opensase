import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/theme_mode_store.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/engine.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/engine/method_channel_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/platform_info.dart';
import 'package:opensase/src/ui/settings_screen.dart';
import 'package:opensase/src/ui/theme.dart';

Widget _host(Engine engine) => ProviderScope(
  overrides: [
    engineProvider.overrideWithValue(engine),
    userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
    themeModeStoreProvider.overrideWithValue(InMemoryThemeModeStore()),
    pollIntervalProvider.overrideWithValue(null),
  ],
  child: MaterialApp(
    theme: buildTheme(Brightness.light),
    locale: const Locale('en'),
    localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
    supportedLocales: AppLocalizations.supportedLocales,
    home: const Scaffold(body: SettingsScreen(appVersion: '1.0.0')),
  ),
);

class _FailingBootEngine extends FakeEngine {
  _FailingBootEngine() : super(liveTraffic: false, enrolled: true);

  @override
  Future<bool> connectOnBoot() async => throw const EngineException('prefs unavailable');
}

void main() {
  testWidgets('Reconnect after restart switch shows OFF when engine returns false and calls setConnectOnBoot', (
    tester,
  ) async {
    isDesktopOverride = false;
    addTearDown(() => isDesktopOverride = null);

    final engine = FakeEngine(liveTraffic: false, enrolled: true)..connectOnBootValue = false;
    await tester.pumpWidget(_host(engine));
    await tester.pumpAndSettle();

    final tile = find.byKey(const Key('settings_connect_on_boot'));
    await tester.scrollUntilVisible(tile, 200);
    expect(tester.widget<SwitchListTile>(tile).value, isFalse);

    await tester.tap(tile);
    await tester.pumpAndSettle();
    expect(engine.calls, contains('setConnectOnBoot:true'));
    expect(engine.connectOnBootValue, isTrue);
    expect(tester.widget<SwitchListTile>(tile).value, isTrue);

    await tester.tap(tile);
    await tester.pumpAndSettle();
    expect(engine.calls, contains('setConnectOnBoot:false'));
    expect(engine.connectOnBootValue, isFalse);
    expect(tester.widget<SwitchListTile>(tile).value, isFalse);
  });

  testWidgets('Reconnect after restart switch keeps default ON on EngineException', (tester) async {
    isDesktopOverride = false;
    addTearDown(() => isDesktopOverride = null);

    await tester.pumpWidget(_host(_FailingBootEngine()));
    await tester.pumpAndSettle();

    final tile = find.byKey(const Key('settings_connect_on_boot'));
    await tester.scrollUntilVisible(tile, 200);
    expect(tester.widget<SwitchListTile>(tile).value, isTrue);
  });

  test('MethodChannelEngine.connectOnBoot reads channel and treats null as true', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel('eu.opensase/test_engine');
    Object? reply = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'connectOnBoot');
      return reply;
    });
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);
    });

    final engine = MethodChannelEngine(methods: channel);
    expect(engine.supportsUserRules, isTrue);
    expect(await engine.connectOnBoot(), isFalse);

    reply = null;
    expect(await engine.connectOnBoot(), isTrue);

    reply = true;
    expect(await engine.connectOnBoot(), isTrue);
  });
}
