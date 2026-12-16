import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:tray_manager/tray_manager.dart';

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

/// One entry of the tray context menu: an item with a key, or a separator.
class TrayMenuEntry {
  const TrayMenuEntry.item(String this.key, this.label, {this.enabled = true});
  const TrayMenuEntry.separator() : key = null, label = '', enabled = false;

  /// The item's key ([TrayMenuKeys]); null for a separator.
  final String? key;
  final String label;
  final bool enabled;

  bool get isSeparator => key == null;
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
  final List<TrayMenuEntry> menu;
  final bool connectEnabled;
  final bool disconnectEnabled;

  /// The menu item with [key], or null.
  TrayMenuEntry? item(String key) {
    for (final e in menu) {
      if (e.key == key) return e;
    }
    return null;
  }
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

  return TrayViewModel(
    tooltip: l10n.trayTooltip(statusLabel),
    menu: [
      TrayMenuEntry.item(TrayMenuKeys.open, l10n.trayOpen),
      const TrayMenuEntry.separator(),
      TrayMenuEntry.item(TrayMenuKeys.connect, l10n.trayConnect, enabled: connectEnabled),
      TrayMenuEntry.item(TrayMenuKeys.disconnect, l10n.trayDisconnect, enabled: disconnectEnabled),
      const TrayMenuEntry.separator(),
      TrayMenuEntry.item(TrayMenuKeys.quit, l10n.trayQuit),
    ],
    connectEnabled: connectEnabled,
    disconnectEnabled: disconnectEnabled,
  );
}

/// The system tray as the app uses it: one icon with a tooltip and a context menu.
abstract interface class TrayBackend {
  /// Shows the icon from the asset [asset]; returns false when the tray is not available.
  bool show(String asset);

  void setTooltip(String text);

  /// Replaces the context menu; [onSelected] gets the key of the item clicked.
  void setMenu(List<TrayMenuEntry> entries, void Function(String key) onSelected);

  /// Calls [onClick] when the icon itself is clicked (not on Linux, where the panel opens
  /// the menu).
  void onIconClick(void Function() onClick);

  /// Removes the icon.
  void dispose();
}

/// [TrayBackend] on tray_manager's native API. Every call fails quietly when the native
/// library is not available (tests, unsupported desktops).
class NativeTrayBackend implements TrayBackend {
  TrayIcon? _icon;
  // The native menu and items are kept so they stay alive while shown.
  // ignore: unused_field
  Menu? _menu;
  final _items = <MenuItem>[];
  void Function()? _onClick;

  T? _guard<T>(T Function() action) {
    try {
      return action();
    } on Object {
      // Loading the native library or creating the tray icon failed: no tray.
      return null;
    }
  }

  @override
  bool show(String asset) {
    return _guard(() {
          final icon = _icon ?? TrayIcon.create();
          if (icon == null) return false;
          _icon = icon;
          final image = ImageAsset.fromAsset(asset);
          if (image == null) return false;
          icon.icon = image;
          icon.addListener((event) {
            if (event is TrayIconClickedEvent) _onClick?.call();
          });
          return icon.setVisible(true);
        }) ??
        false;
  }

  @override
  void setTooltip(String text) => _guard(() => _icon?.setTooltip(text));

  @override
  void setMenu(List<TrayMenuEntry> entries, void Function(String key) onSelected) {
    _guard(() {
      final icon = _icon;
      if (icon == null) return;
      final menu = Menu.create();
      if (menu == null) return;
      final items = <MenuItem>[];
      for (final e in entries) {
        if (e.isSeparator) {
          menu.addSeparator();
          continue;
        }
        final item = MenuItem.createWithLabelAndType(e.label, MenuItemType.normal);
        if (item == null) continue;
        item.isEnabled = e.enabled;
        final key = e.key!;
        item.addListener((event) {
          if (event is MenuItemClickedEvent) onSelected(key);
        });
        menu.addItem(item);
        items.add(item);
      }
      icon.setContextMenu(menu);
      icon.setContextMenuTrigger(ContextMenuTrigger.rightClicked);
      _menu = menu;
      _items
        ..clear()
        ..addAll(items);
    });
  }

  @override
  void onIconClick(void Function() onClick) => _onClick = onClick;

  @override
  void dispose() {
    _guard(() => _icon?.dispose());
    _icon = null;
    _menu = null;
    _items.clear();
  }
}

/// The tray backend the desktop app uses; tests override it.
final trayBackendProvider = Provider<TrayBackend>((ref) => NativeTrayBackend());

/// Method channel handled by the desktop runners for window show and quit requests.
const desktopWindowChannel = MethodChannel('eu.opensase/window');

Future<void> _invokeWindowMethod(String method) async {
  try {
    await desktopWindowChannel.invokeMethod<void>(method);
  } on MissingPluginException {
    // Channel is absent in tests and on non-desktop platforms such as Android.
  } on PlatformException {
    // Ignore platform errors so tray actions fail quietly.
  }
}

/// Shows, restores, and focuses the main desktop window when activated from the tray.
Future<void> showAndFocusDesktopWindow() => _invokeWindowMethod('show');

/// Requests the desktop runner to quit the UI process; the opensased service keeps running.
Future<void> quitDesktopWindow() => _invokeWindowMethod('quit');

/// Manages the desktop system tray icon and keeps it synced with [coreProvider].
///
/// No-op on non-desktop platforms (such as Android).
class DesktopTrayHost extends ConsumerStatefulWidget {
  const DesktopTrayHost({super.key, required this.child, this.onShowWindow = showAndFocusDesktopWindow, this.onQuit});

  final Widget child;
  final FutureOr<void> Function() onShowWindow;
  final Future<void> Function()? onQuit;

  @override
  ConsumerState<DesktopTrayHost> createState() => _DesktopTrayHostState();
}

class _DesktopTrayHostState extends ConsumerState<DesktopTrayHost> {
  bool _active = false;
  bool _shown = false;
  TrayBackend? _tray;
  ({String tooltip, bool connectEnabled, bool disconnectEnabled, String locale})? _lastApplied;

  @override
  void initState() {
    super.initState();
    _active = isDesktop;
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
    _tray?.dispose();
    _tray = null;
    super.dispose();
  }

  void _syncFromContext() {
    final l10n = Localizations.of<AppLocalizations>(context, AppLocalizations);
    if (l10n == null) return;
    _sync(ref.read(coreProvider), l10n);
  }

  void _sync(CoreState coreState, AppLocalizations l10n) {
    if (!_active) return;
    final vm = buildTrayViewModel(coreState, l10n);
    final sig = (
      tooltip: vm.tooltip,
      connectEnabled: vm.connectEnabled,
      disconnectEnabled: vm.disconnectEnabled,
      locale: l10n.localeName,
    );
    if (_lastApplied == sig) return;
    _lastApplied = sig;

    final TrayBackend tray = _tray ?? ref.read(trayBackendProvider);
    _tray = tray;
    if (!_shown) {
      if (!tray.show(trayIconAsset)) return;
      _shown = true;
      tray.onIconClick(() => widget.onShowWindow());
    }
    tray.setTooltip(vm.tooltip);
    tray.setMenu(vm.menu, _onSelected);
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
    _tray?.dispose();
    _tray = null;
    await quitDesktopWindow();
  }

  void _onSelected(String key) {
    switch (key) {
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
