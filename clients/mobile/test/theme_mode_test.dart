import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/app.dart';
import 'package:opensase/src/data/autostart.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/theme_mode_store.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';

class _DelayedThemeModeStore implements ThemeModeStore {
  _DelayedThemeModeStore(this.completer);
  final Completer<ThemeMode> completer;
  ThemeMode? saved;

  @override
  Future<ThemeMode> load() => completer.future;

  @override
  Future<void> save(ThemeMode m) async => saved = m;
}

Future<void> _pumpApp(WidgetTester tester, ThemeModeStore store) async {
  tester.view.physicalSize = const Size(400, 800);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);

  const trayChannel = MethodChannel('tray_manager');
  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
    trayChannel,
    (_) async => true,
  );
  addTearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(trayChannel, null);
  });

  final engine = FakeEngine(liveTraffic: false, enrolled: true);
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        engineProvider.overrideWithValue(engine),
        userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
        themeModeStoreProvider.overrideWithValue(store),
        autostartProvider.overrideWithValue(Autostart(isLinux: false, isWindows: false)),
        pollIntervalProvider.overrideWithValue(null),
      ],
      child: const OpenSaseApp(),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('defaults to ThemeMode.system', (tester) async {
    await _pumpApp(tester, InMemoryThemeModeStore());

    final app = tester.widget<MaterialApp>(find.byType(MaterialApp));
    expect(app.themeMode, ThemeMode.system);
  });

  testWidgets('loads saved dark mode from store', (tester) async {
    await _pumpApp(tester, InMemoryThemeModeStore(ThemeMode.dark));

    final app = tester.widget<MaterialApp>(find.byType(MaterialApp));
    expect(app.themeMode, ThemeMode.dark);
  });

  testWidgets('tapping Dark in Settings updates MaterialApp.themeMode and persists it', (tester) async {
    final store = InMemoryThemeModeStore();
    await _pumpApp(tester, store);

    await tester.tap(find.byIcon(Icons.settings));
    await tester.pumpAndSettle();

    final toggle = find.byKey(const Key('themeMode'));
    expect(toggle, findsOneWidget);

    await tester.tap(find.descendant(of: toggle, matching: find.text('Dark')));
    await tester.pumpAndSettle();

    final app = tester.widget<MaterialApp>(find.byType(MaterialApp));
    expect(app.themeMode, ThemeMode.dark);
    expect(await store.load(), ThemeMode.dark);
  });

  test('set before load completes keeps the user choice', () async {
    final completer = Completer<ThemeMode>();
    final store = _DelayedThemeModeStore(completer);
    final c = ProviderContainer(overrides: [themeModeStoreProvider.overrideWithValue(store)]);
    addTearDown(c.dispose);

    expect(c.read(themeModeProvider), ThemeMode.system);
    await c.read(themeModeProvider.notifier).set(ThemeMode.light);
    completer.complete(ThemeMode.dark);
    await Future<void>.delayed(Duration.zero);

    expect(c.read(themeModeProvider), ThemeMode.light);
    expect(store.saved, ThemeMode.light);
  });
}
