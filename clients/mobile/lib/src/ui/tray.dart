import 'dart:async';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:tray_manager/tray_manager.dart';
import 'package:win32/win32.dart' as win32;

import '../contracts/engine_types.dart';
import '../data/core_state.dart';
import '../engine/engine.dart';
import '../l10n/app_localizations.dart';
import '../platform_info.dart';

/// Tray icon asset declared in pubspec.yaml; state is shown in the tooltip text.
const trayIconAsset = 'assets/tray/tray_icon.ico';

/// Keys for the system tray context menu items.
abstract final class TrayMenuKeys {
  static const open = 'open';
  static const connect = 'connect';
  static const disconnect = 'disconnect';
  static const quit = 'quit';
}

/// Tray tooltip and context menu derived from [CoreState] and [AppLocalizations].
class TrayViewModel {
  const TrayViewModel({
    required this.tooltip,
    required this.menu,
    required this.connectEnabled,
    required this.disconnectEnabled,
  });

  final String tooltip;
  final Menu menu;
  final bool connectEnabled;
  final bool disconnectEnabled;
}

/// Maps [state] and [l10n] to the tray tooltip and context menu without side effects.
TrayViewModel buildTrayViewModel(CoreState state, AppLocalizations l10n) {
  final String statusLabel;
  if (!state.daemonConnected) {
    statusLabel = l10n.trayServiceUnavailable;
  } else if (state.enrolled == false) {
    statusLabel = l10n.trayNotEnrolled;
  } else {
    statusLabel = switch (state.vpn.phase) {
      VpnPhase.running => state.status.isConnected ? l10n.stateConnected : l10n.stateConnecting,
      VpnPhase.connecting => l10n.stateConnecting,
      VpnPhase.failed => l10n.stateError,
      VpnPhase.idle => state.status.state == EngineStatus.errorState ? l10n.stateError : l10n.stateDisconnected,
    };
  }

  final canToggle = state.daemonConnected && (state.enrolled ?? false);
  final connectEnabled = canToggle && !state.vpn.isOn;
  final disconnectEnabled = canToggle && state.vpn.isOn;

  final menu = Menu(
    items: [
      MenuItem(key: TrayMenuKeys.open, label: l10n.trayOpen),
      MenuItem.separator(),
      MenuItem(key: TrayMenuKeys.connect, label: l10n.trayConnect, disabled: !connectEnabled),
      MenuItem(key: TrayMenuKeys.disconnect, label: l10n.trayDisconnect, disabled: !disconnectEnabled),
      MenuItem.separator(),
      MenuItem(key: TrayMenuKeys.quit, label: l10n.trayQuit),
    ],
  );

  return TrayViewModel(
    tooltip: l10n.trayTooltip(statusLabel),
    menu: menu,
    connectEnabled: connectEnabled,
    disconnectEnabled: disconnectEnabled,
  );
}

/// Shows and focuses the main desktop window when activated from the tray.
void showAndFocusDesktopWindow() {
  if (Platform.isWindows) {
    final className = 'FLUTTER_RUNNER_WIN32_WINDOW'.toNativeUtf16();
    final windowTitle = 'OpenSASE'.toNativeUtf16();
    try {
      final hwnd = win32.FindWindow(className, windowTitle);
      if (hwnd != 0) {
        win32.ShowWindow(hwnd, win32.IsIconic(hwnd) != 0 ? win32.SW_RESTORE : win32.SW_SHOW);
        win32.SetForegroundWindow(hwnd);
      }
    } finally {
      calloc.free(className);
      calloc.free(windowTitle);
    }
  }
  // TODO(#93): Raise and focus the GTK window on Linux once a desktop window plugin or runner channel is added.
}

/// Manages the desktop system tray icon and keeps it synced with [coreProvider].
///
/// No-op on non-desktop platforms (such as Android).
// TODO(#93): Closing the main window currently quits the UI; intercepting window close to hide to
// the tray requires a desktop window plugin or runner-level close handling.
class DesktopTrayHost extends ConsumerStatefulWidget {
  const DesktopTrayHost({
    super.key,
    required this.child,
    this.onShowWindow = showAndFocusDesktopWindow,
    this.onQuit,
  });

  final Widget child;
  final VoidCallback onShowWindow;
  final Future<void> Function()? onQuit;

  @override
  ConsumerState<DesktopTrayHost> createState() => _DesktopTrayHostState();
}

class _DesktopTrayHostState extends ConsumerState<DesktopTrayHost> with TrayListener {
  bool _active = false;
  bool _disposed = false;
  bool _iconInitialized = false;
  Future<void> _pending = Future<void>.value();
  ({String tooltip, bool connectEnabled, bool disconnectEnabled, String locale})? _lastApplied;

  @override
  void initState() {
    super.initState();
    _active = isDesktop;
    if (_active) {
      trayManager.addListener(this);
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_active) {
      _syncFromContext();
    }
  }

  @override
  void dispose() {
    _disposed = true;
    if (_active) {
      trayManager.removeListener(this);
      unawaited(_safeCall(trayManager.destroy));
    }
    super.dispose();
  }

  void _syncFromContext() {
    final l10n = Localizations.of<AppLocalizations>(context, AppLocalizations);
    if (l10n == null) return;
    _sync(ref.read(coreProvider), l10n);
  }

  void _sync(CoreState coreState, AppLocalizations l10n) {
    if (!_active || _disposed) return;
    final vm = buildTrayViewModel(coreState, l10n);
    final sig = (
      tooltip: vm.tooltip,
      connectEnabled: vm.connectEnabled,
      disconnectEnabled: vm.disconnectEnabled,
      locale: l10n.localeName,
    );
    if (_lastApplied == sig) return;
    _lastApplied = sig;

    _pending = _pending.then((_) async {
      if (_disposed) return;
      if (!_iconInitialized) {
        final ok = await _safeCall(() => trayManager.setIcon(trayIconAsset));
        if (!ok || _disposed) return;
        _iconInitialized = true;
      }
      await _safeCall(() => trayManager.setToolTip(vm.tooltip));
      if (_disposed) return;
      await _safeCall(() => trayManager.setContextMenu(vm.menu));
    });
  }

  Future<bool> _safeCall(Future<void> Function() action) async {
    try {
      await action();
      return true;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<void> _connect() async {
    try {
      await ref.read(coreProvider.notifier).connect();
    } catch (_) {}
  }

  Future<void> _disconnect() async {
    try {
      await ref.read(coreProvider.notifier).disconnect();
    } catch (_) {}
  }

  Future<void> _quit() async {
    // Quit closes the desktop UI only; the background opensased service keeps running.
    if (widget.onQuit != null) {
      await widget.onQuit!();
      return;
    }
    await _safeCall(trayManager.destroy);
    exit(0);
  }

  @override
  void onTrayIconMouseDown() {
    widget.onShowWindow();
  }

  @override
  void onTrayIconRightMouseDown() {
    unawaited(_safeCall(() => trayManager.popUpContextMenu()));
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    switch (menuItem.key) {
      case TrayMenuKeys.open:
        widget.onShowWindow();
      case TrayMenuKeys.connect:
        unawaited(_connect());
      case TrayMenuKeys.disconnect:
        unawaited(_disconnect());
      case TrayMenuKeys.quit:
        unawaited(_quit());
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_active) {
      ref.listen(
        coreProvider.select(
          (s) => (
            enrolled: s.enrolled,
            daemonConnected: s.daemonConnected,
            vpnPhase: s.vpn.phase,
            engineState: s.status.state,
          ),
        ),
        (_, _) {
          if (mounted) _syncFromContext();
        },
      );
    }
    return widget.child;
  }
}
