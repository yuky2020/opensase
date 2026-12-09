import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/app.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/theme_mode_store.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';

Future<void> _pumpApp(WidgetTester tester, Size size) async {
  tester.view.physicalSize = size;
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
        themeModeStoreProvider.overrideWithValue(InMemoryThemeModeStore()),
        pollIntervalProvider.overrideWithValue(null),
      ],
      child: const OpenSaseApp(),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('wide window uses NavigationRail instead of NavigationBar', (tester) async {
    await _pumpApp(tester, const Size(1400, 900));

    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
  });

  testWidgets('narrow window uses NavigationBar instead of NavigationRail', (tester) async {
    await _pumpApp(tester, const Size(400, 800));

    expect(find.byType(NavigationBar), findsOneWidget);
    expect(find.byType(NavigationRail), findsNothing);
  });

  testWidgets('Ctrl+2 switches NavigationRail selection to index 1', (tester) async {
    await _pumpApp(tester, const Size(1400, 900));

    expect(tester.widget<NavigationRail>(find.byType(NavigationRail)).selectedIndex, 0);

    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.digit2);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();

    expect(tester.widget<NavigationRail>(find.byType(NavigationRail)).selectedIndex, 1);
  });
}
