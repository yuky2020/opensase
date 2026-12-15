import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/app.dart';
import 'package:opensase/src/contracts/engine_types.dart';
import 'package:opensase/src/data/autostart.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/theme_mode_store.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';

Future<FakeEngine> _pumpApp(WidgetTester tester, {String transport = 'auto'}) async {
  tester.view.physicalSize = const Size(400, 1600);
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
  final engine = FakeEngine(liveTraffic: false, enrolled: true)..transportPref = transport;
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        engineProvider.overrideWithValue(engine),
        userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
        themeModeStoreProvider.overrideWithValue(InMemoryThemeModeStore()),
        autostartProvider.overrideWithValue(Autostart(isLinux: false, isWindows: false)),
        pollIntervalProvider.overrideWithValue(null),
      ],
      child: const OpenSaseApp(),
    ),
  );
  await tester.pumpAndSettle();
  return engine;
}

void main() {
  testWidgets('the TCP 443 switch shows the saved choice and saves a change', (tester) async {
    final engine = await _pumpApp(tester, transport: 'tcp');
    await tester.tap(find.byIcon(Icons.settings));
    await tester.pumpAndSettle();

    final tile = find.byKey(const Key('settings_transport_tcp'));
    await tester.scrollUntilVisible(tile, 200);
    expect(tester.widget<SwitchListTile>(tile).value, isTrue);

    await tester.tap(tile);
    await tester.pumpAndSettle();
    expect(engine.calls, contains('setTransportMode:auto'));
    expect(tester.widget<SwitchListTile>(tile).value, isFalse);
  });

  testWidgets('home shows the transport while connected', (tester) async {
    await _pumpApp(tester, transport: 'tcp');
    expect(find.text('TCP 443'), findsNothing);
    await tester.tap(find.byKey(const Key('connect_toggle')));
    await tester.pumpAndSettle();
    expect(find.text('Transport'), findsOneWidget);
    expect(find.text('TCP 443'), findsOneWidget);
  });

  test('EngineStatus parses transport', () {
    expect(EngineStatus.fromJson({'transport': 'tcp'}).transport, EngineStatus.transportTcp);
    expect(EngineStatus.fromJson({}).transport, '');
  });
}
