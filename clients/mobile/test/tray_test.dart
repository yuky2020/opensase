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

      final open = vm.item(TrayMenuKeys.open);
      final connect = vm.item(TrayMenuKeys.connect);
      final disconnect = vm.item(TrayMenuKeys.disconnect);
      final quit = vm.item(TrayMenuKeys.quit);

      expect(open?.label, 'Open OpenSASE');
      expect(open?.enabled, isTrue);
      expect(connect?.label, 'Connect');
      expect(connect?.enabled, isTrue);
      expect(disconnect?.label, 'Disconnect');
      expect(disconnect?.enabled, isFalse);
      expect(quit?.label, 'Quit');
      expect(quit?.enabled, isTrue);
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
      expect(vm.item(TrayMenuKeys.connect)?.enabled, isFalse);
      expect(vm.item(TrayMenuKeys.disconnect)?.enabled, isTrue);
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
      expect(vm.item(TrayMenuKeys.open)?.enabled, isTrue);
      expect(vm.item(TrayMenuKeys.connect)?.enabled, isFalse);
      expect(vm.item(TrayMenuKeys.disconnect)?.enabled, isFalse);
      expect(vm.item(TrayMenuKeys.quit)?.enabled, isTrue);
    });

    test('not enrolled disables both Connect and Disconnect', () {
      const state = CoreState(enrolled: false);
      final vm = buildTrayViewModel(state, l10n);

      expect(vm.tooltip, 'OpenSASE: Not enrolled');
      expect(vm.connectEnabled, isFalse);
      expect(vm.disconnectEnabled, isFalse);
      expect(vm.item(TrayMenuKeys.connect)?.enabled, isFalse);
      expect(vm.item(TrayMenuKeys.disconnect)?.enabled, isFalse);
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
      expect(vm.item(TrayMenuKeys.open)?.label, 'Apri OpenSASE');
      expect(vm.item(TrayMenuKeys.connect)?.label, 'Connetti');
      expect(vm.item(TrayMenuKeys.disconnect)?.label, 'Disconnetti');
      expect(vm.item(TrayMenuKeys.quit)?.label, 'Esci');

      expect(buildTrayViewModel(const CoreState(enrolled: true), l10n).tooltip, 'OpenSASE: Disconnesso');
      expect(
        buildTrayViewModel(const CoreState(enrolled: true, vpn: VpnStatus(phase: VpnPhase.connecting)), l10n).tooltip,
        'OpenSASE: Connessione in corso…',
      );
      expect(
        buildTrayViewModel(const CoreState(enrolled: true, vpn: VpnStatus(phase: VpnPhase.failed)), l10n).tooltip,
        'OpenSASE: Errore',
      );
      expect(
        buildTrayViewModel(const CoreState(enrolled: true, daemonConnected: false), l10n).tooltip,
        'OpenSASE: Servizio non in esecuzione',
      );
      expect(buildTrayViewModel(const CoreState(enrolled: false), l10n).tooltip, 'OpenSASE: Non registrato');
    });
  });

  group('DesktopTrayHost', () {
    const windowChannel = MethodChannel('eu.opensase/window');

    Widget host(FakeTrayBackend tray, FakeEngine engine) => ProviderScope(
      overrides: [
        engineProvider.overrideWithValue(engine),
        userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
        pollIntervalProvider.overrideWithValue(null),
        trayBackendProvider.overrideWithValue(tray),
      ],
      child: const MaterialApp(
        localizationsDelegates: [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
        supportedLocales: AppLocalizations.supportedLocales,
        home: DesktopTrayHost(child: SizedBox.shrink()),
      ),
    );

    testWidgets('is a no-op on non-desktop platforms', (t) async {
      isDesktopOverride = false;
      addTearDown(() => isDesktopOverride = null);
      final tray = FakeTrayBackend();
      await t.pumpWidget(host(tray, FakeEngine(liveTraffic: false, enrolled: true)));
      await t.pumpAndSettle();

      expect(tray.calls, isEmpty);
    });

    testWidgets('sets icon, tooltip, and context menu on desktop and reacts to state changes', (t) async {
      isDesktopOverride = true;
      addTearDown(() => isDesktopOverride = null);
      final tray = FakeTrayBackend();
      await t.pumpWidget(host(tray, FakeEngine(liveTraffic: false, enrolled: true)));
      await t.pumpAndSettle();

      expect(tray.calls.where((c) => c == 'show:$trayIconAsset'), hasLength(1));
      expect(tray.tooltips.last, 'OpenSASE: Disconnected');
      expect(tray.menu.firstWhere((e) => e.key == TrayMenuKeys.connect).enabled, isTrue);

      final container = ProviderScope.containerOf(t.element(find.byType(DesktopTrayHost)));
      await container.read(coreProvider.notifier).connect();
      await t.pumpAndSettle();

      expect(tray.tooltips.last, 'OpenSASE: Connected');
      expect(tray.menu.firstWhere((e) => e.key == TrayMenuKeys.connect).enabled, isFalse);
      expect(tray.calls.where((c) => c.startsWith('show:')), hasLength(1));
    });

    testWidgets('does nothing more when the tray is not available', (t) async {
      isDesktopOverride = true;
      addTearDown(() => isDesktopOverride = null);
      final tray = FakeTrayBackend(available: false);
      await t.pumpWidget(host(tray, FakeEngine(liveTraffic: false, enrolled: true)));
      await t.pumpAndSettle();

      expect(tray.tooltips, isEmpty);
      expect(tray.menu, isEmpty);
    });

    testWidgets('Open sends show and Quit sends quit on the window channel', (t) async {
      isDesktopOverride = true;
      final windowCalls = <MethodCall>[];
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(windowChannel, (call) async {
        windowCalls.add(call);
        return null;
      });
      addTearDown(() {
        isDesktopOverride = null;
        messenger.setMockMethodCallHandler(windowChannel, null);
      });
      final tray = FakeTrayBackend();
      await t.pumpWidget(host(tray, FakeEngine(liveTraffic: false, enrolled: true)));
      await t.pumpAndSettle();

      tray.select(TrayMenuKeys.open);
      await t.pumpAndSettle();
      expect(windowCalls.map((c) => c.method), ['show']);

      tray.clickIcon();
      await t.pumpAndSettle();
      expect(windowCalls.map((c) => c.method), ['show', 'show']);

      tray.select(TrayMenuKeys.quit);
      await t.pumpAndSettle();
      expect(windowCalls.map((c) => c.method), ['show', 'show', 'quit']);
      expect(tray.calls.where((c) => c == 'dispose'), hasLength(1));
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

/// A [TrayBackend] that records what the host asks for.
class FakeTrayBackend implements TrayBackend {
  FakeTrayBackend({this.available = true});

  final bool available;
  final calls = <String>[];
  final tooltips = <String>[];
  List<TrayMenuEntry> menu = const [];
  void Function(String key)? _onSelected;
  void Function()? _onClick;

  void select(String key) => _onSelected?.call(key);
  void clickIcon() => _onClick?.call();

  @override
  bool show(String asset) {
    calls.add('show:$asset');
    return available;
  }

  @override
  void setTooltip(String text) {
    calls.add('tooltip');
    tooltips.add(text);
  }

  @override
  void setMenu(List<TrayMenuEntry> entries, void Function(String key) onSelected) {
    calls.add('menu');
    menu = entries;
    _onSelected = onSelected;
  }

  @override
  void onIconClick(void Function() onClick) => _onClick = onClick;

  @override
  void dispose() => calls.add('dispose');
}
