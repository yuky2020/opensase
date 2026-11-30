import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/contracts/engine_types.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/engine.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/l10n/app_localizations_en.dart';
import 'package:opensase/src/l10n/app_localizations_it.dart';
import 'package:opensase/src/platform_info.dart';
import 'package:opensase/src/ui/tray.dart';

void main() {
  group('buildTrayViewModel (en)', () {
    final l10n = AppLocalizationsEn();

    test('disconnected enables Connect and disables Disconnect', () {
      const state = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.idle),
        status: EngineStatus(state: EngineStatus.stopped),
      );
      final vm = buildTrayViewModel(state, l10n);

      expect(vm.tooltip, 'OpenSASE: Disconnected');
      expect(vm.connectEnabled, isTrue);
      expect(vm.disconnectEnabled, isFalse);

      final open = vm.menu.getMenuItem(TrayMenuKeys.open);
      final connect = vm.menu.getMenuItem(TrayMenuKeys.connect);
      final disconnect = vm.menu.getMenuItem(TrayMenuKeys.disconnect);
      final quit = vm.menu.getMenuItem(TrayMenuKeys.quit);

      expect(open?.label, 'Open OpenSASE');
      expect(open?.disabled, isFalse);
      expect(connect?.label, 'Connect');
      expect(connect?.disabled, isFalse);
      expect(disconnect?.label, 'Disconnect');
      expect(disconnect?.disabled, isTrue);
      expect(quit?.label, 'Quit');
      expect(quit?.disabled, isFalse);
    });

    test('connected disables Connect and enables Disconnect', () {
      const state = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.running),
        status: EngineStatus(state: EngineStatus.connected),
      );
      final vm = buildTrayViewModel(state, l10n);

      expect(vm.tooltip, 'OpenSASE: Connected');
      expect(vm.connectEnabled, isFalse);
      expect(vm.disconnectEnabled, isTrue);
      expect(vm.menu.getMenuItem(TrayMenuKeys.connect)?.disabled, isTrue);
      expect(vm.menu.getMenuItem(TrayMenuKeys.disconnect)?.disabled, isFalse);
    });

    test('connecting disables Connect and enables Disconnect', () {
      const connecting = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.connecting),
        status: EngineStatus(state: EngineStatus.connecting),
      );
      final vm1 = buildTrayViewModel(connecting, l10n);
      expect(vm1.tooltip, 'OpenSASE: Connecting…');
      expect(vm1.connectEnabled, isFalse);
      expect(vm1.disconnectEnabled, isTrue);

      const runningBeforeTunnelUp = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.running),
        status: EngineStatus(state: EngineStatus.connecting),
      );
      final vm2 = buildTrayViewModel(runningBeforeTunnelUp, l10n);
      expect(vm2.tooltip, 'OpenSASE: Connecting…');
      expect(vm2.connectEnabled, isFalse);
      expect(vm2.disconnectEnabled, isTrue);
    });

    test('error state allows retry via Connect and disables Disconnect', () {
      const vpnFailed = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.failed, message: 'handshake timeout'),
        status: EngineStatus(state: EngineStatus.errorState),
      );
      final vm1 = buildTrayViewModel(vpnFailed, l10n);
      expect(vm1.tooltip, 'OpenSASE: Error');
      expect(vm1.connectEnabled, isTrue);
      expect(vm1.disconnectEnabled, isFalse);

      const engineError = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.idle),
        status: EngineStatus(state: EngineStatus.errorState, error: 'auth failed'),
      );
      final vm2 = buildTrayViewModel(engineError, l10n);
      expect(vm2.tooltip, 'OpenSASE: Error');
      expect(vm2.connectEnabled, isTrue);
      expect(vm2.disconnectEnabled, isFalse);
    });

    test('daemon unreachable disables both Connect and Disconnect', () {
      const state = CoreState(
        enrolled: true,
        daemonConnected: false,
        vpn: VpnStatus(phase: VpnPhase.running),
        status: EngineStatus(state: EngineStatus.connected),
      );
      final vm = buildTrayViewModel(state, l10n);

      expect(vm.tooltip, 'OpenSASE: Service not running');
      expect(vm.connectEnabled, isFalse);
      expect(vm.disconnectEnabled, isFalse);
      expect(vm.menu.getMenuItem(TrayMenuKeys.open)?.disabled, isFalse);
      expect(vm.menu.getMenuItem(TrayMenuKeys.connect)?.disabled, isTrue);
      expect(vm.menu.getMenuItem(TrayMenuKeys.disconnect)?.disabled, isTrue);
      expect(vm.menu.getMenuItem(TrayMenuKeys.quit)?.disabled, isFalse);
    });

    test('not enrolled disables both Connect and Disconnect', () {
      const state = CoreState(enrolled: false);
      final vm = buildTrayViewModel(state, l10n);

      expect(vm.tooltip, 'OpenSASE: Not enrolled');
      expect(vm.connectEnabled, isFalse);
      expect(vm.disconnectEnabled, isFalse);
      expect(vm.menu.getMenuItem(TrayMenuKeys.connect)?.disabled, isTrue);
      expect(vm.menu.getMenuItem(TrayMenuKeys.disconnect)?.disabled, isTrue);
    });

    test('unknown enrollment disables Connect and Disconnect while loading', () {
      const state = CoreState();
      final vm = buildTrayViewModel(state, l10n);

      expect(vm.tooltip, 'OpenSASE: Disconnected');
      expect(vm.connectEnabled, isFalse);
      expect(vm.disconnectEnabled, isFalse);
    });
  });

  group('buildTrayViewModel (it)', () {
    final l10n = AppLocalizationsIt();

    test('maps tooltips and menu labels in Italian', () {
      const connected = CoreState(
        enrolled: true,
        vpn: VpnStatus(phase: VpnPhase.running),
        status: EngineStatus(state: EngineStatus.connected),
      );
      final vm = buildTrayViewModel(connected, l10n);

      expect(vm.tooltip, 'OpenSASE: Connesso');
      expect(vm.menu.getMenuItem(TrayMenuKeys.open)?.label, 'Apri OpenSASE');
      expect(vm.menu.getMenuItem(TrayMenuKeys.connect)?.label, 'Connetti');
      expect(vm.menu.getMenuItem(TrayMenuKeys.disconnect)?.label, 'Disconnetti');
      expect(vm.menu.getMenuItem(TrayMenuKeys.quit)?.label, 'Esci');

      expect(
        buildTrayViewModel(const CoreState(enrolled: true), l10n).tooltip,
        'OpenSASE: Disconnesso',
      );
      expect(
        buildTrayViewModel(
          const CoreState(enrolled: true, vpn: VpnStatus(phase: VpnPhase.connecting)),
          l10n,
        ).tooltip,
        'OpenSASE: Connessione in corso…',
      );
      expect(
        buildTrayViewModel(
          const CoreState(enrolled: true, vpn: VpnStatus(phase: VpnPhase.failed)),
          l10n,
        ).tooltip,
        'OpenSASE: Errore',
      );
      expect(
        buildTrayViewModel(const CoreState(enrolled: true, daemonConnected: false), l10n).tooltip,
        'OpenSASE: Servizio non in esecuzione',
      );
      expect(
        buildTrayViewModel(const CoreState(enrolled: false), l10n).tooltip,
        'OpenSASE: Non registrato',
      );
    });
  });

  group('DesktopTrayHost', () {
    const channel = MethodChannel('tray_manager');
    const windowChannel = MethodChannel('eu.opensase/window');

    testWidgets('is a no-op on non-desktop platforms', (t) async {
      isDesktopOverride = false;
      final calls = <MethodCall>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return true;
      });
      addTearDown(() {
        isDesktopOverride = null;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);
      });

      final engine = FakeEngine(liveTraffic: false, enrolled: true);
      await t.pumpWidget(
        ProviderScope(
          overrides: [
            engineProvider.overrideWithValue(engine),
            userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
            pollIntervalProvider.overrideWithValue(null),
          ],
          child: const MaterialApp(
            localizationsDelegates: [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
            supportedLocales: AppLocalizations.supportedLocales,
            home: DesktopTrayHost(child: SizedBox.shrink()),
          ),
        ),
      );
      await t.pumpAndSettle();

      expect(calls, isEmpty);
    });

    testWidgets('sets icon, tooltip, and context menu on desktop and reacts to state changes', (t) async {
      isDesktopOverride = true;
      final calls = <MethodCall>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return true;
      });
      addTearDown(() {
        isDesktopOverride = null;
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(channel, null);
      });

      final engine = FakeEngine(liveTraffic: false, enrolled: true);
      await t.pumpWidget(
        ProviderScope(
          overrides: [
            engineProvider.overrideWithValue(engine),
            userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
            pollIntervalProvider.overrideWithValue(null),
          ],
          child: const MaterialApp(
            localizationsDelegates: [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
            supportedLocales: AppLocalizations.supportedLocales,
            home: DesktopTrayHost(child: SizedBox.shrink()),
          ),
        ),
      );
      await t.pumpAndSettle();

      final iconCalls = calls.where((c) => c.method == 'setIcon').toList();
      expect(iconCalls, hasLength(1));
      expect((iconCalls.single.arguments as Map)['iconPath'] as String, endsWith(trayIconAsset));

      final tooltips = calls.where((c) => c.method == 'setToolTip').map((c) => (c.arguments as Map)['toolTip']);
      expect(tooltips.last, 'OpenSASE: Disconnected');

      final container = ProviderScope.containerOf(t.element(find.byType(DesktopTrayHost)));
      await container.read(coreProvider.notifier).connect();
      await t.pumpAndSettle();

      final tooltipsAfterConnect = calls
          .where((c) => c.method == 'setToolTip')
          .map((c) => (c.arguments as Map)['toolTip']);
      expect(tooltipsAfterConnect.last, 'OpenSASE: Connected');
      expect(calls.where((c) => c.method == 'setIcon'), hasLength(1));
    });

    testWidgets('Open sends show and Quit sends quit on the window channel', (t) async {
      isDesktopOverride = true;
      final trayCalls = <MethodCall>[];
      final windowCalls = <MethodCall>[];
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        trayCalls.add(call);
        return true;
      });
      messenger.setMockMethodCallHandler(windowChannel, (call) async {
        windowCalls.add(call);
        return null;
      });
      addTearDown(() {
        isDesktopOverride = null;
        messenger.setMockMethodCallHandler(channel, null);
        messenger.setMockMethodCallHandler(windowChannel, null);
      });

      final engine = FakeEngine(liveTraffic: false, enrolled: true);
      await t.pumpWidget(
        ProviderScope(
          overrides: [
            engineProvider.overrideWithValue(engine),
            userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
            pollIntervalProvider.overrideWithValue(null),
          ],
          child: const MaterialApp(
            localizationsDelegates: [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
            supportedLocales: AppLocalizations.supportedLocales,
            home: DesktopTrayHost(child: SizedBox.shrink()),
          ),
        ),
      );
      await t.pumpAndSettle();

      final menuCall = trayCalls.lastWhere((c) => c.method == 'setContextMenu');
      final items = ((menuCall.arguments as Map)['menu'] as Map)['items'] as List;
      int idFor(String key) => items.cast<Map>().firstWhere((m) => m['key'] == key)['id'] as int;

      void clickItem(int id) {
        final data = const StandardMethodCodec().encodeMethodCall(
          MethodCall('onTrayMenuItemClick', {'id': id}),
        );
        messenger.handlePlatformMessage(channel.name, data, null);
      }

      clickItem(idFor(TrayMenuKeys.open));
      await t.pumpAndSettle();

      expect(windowCalls.map((c) => c.method), ['show']);

      clickItem(idFor(TrayMenuKeys.quit));
      await t.pumpAndSettle();

      expect(windowCalls.map((c) => c.method), ['show', 'quit']);
      expect(trayCalls.where((c) => c.method == 'destroy'), hasLength(1));
    });

    testWidgets('show and quit fail quietly when window channel is missing', (t) async {
      // Real (unmocked) platform channels need the real event loop, not the fake async zone.
      await t.runAsync(() async {
        await showAndFocusDesktopWindow();
        await quitDesktopWindow();
      });
    });
  });
}
