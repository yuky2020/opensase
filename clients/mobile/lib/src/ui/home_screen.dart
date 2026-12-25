import 'dart:async';

import 'package:flutter/foundation.dart' show TargetPlatform, defaultTargetPlatform, kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart' show DateFormat;
import 'package:material_ui/material_ui.dart';

import '../contracts/engine_types.dart';
import '../data/core_state.dart';
import '../data/desktop_sso.dart';
import '../data/update_notice.dart';
import '../engine/engine.dart';
import '../platform_info.dart';
import 'common.dart';
import 'theme.dart';

class HomeScreen extends ConsumerWidget {
  const HomeScreen({super.key, required this.onOpenApp});
  final void Function(String pkg) onOpenApp;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final s = ref.watch(coreProvider);
    final currentVersion = ref.watch(appVersionProvider);
    final update = s.vpn.update;
    final l = context.l10n;
    ref.listen(coreProvider.select((state) => state.reauthNotice), (prev, next) {
      if (next == null || prev?.seq == next.seq) return;
      final msg = switch (next.result) {
        'ok' => l.stepUpSignedIn,
        'failed' => l.reauthFailed,
        _ => l.stepUpDenied,
      };
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(SnackBar(content: Text(msg)));
    });
    final topBlocked = ([
      ...s.stats.where((a) => a.blocked > 0),
    ]..sort((a, b) => b.blocked.compareTo(a.blocked))).take(5).toList();
    return RefreshIndicator(
      onRefresh: () => ref.read(coreProvider.notifier).refreshAll(),
      child: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          for (final prompt in s.stepUpPrompts) _StepUpCard(key: ValueKey('stepup_${prompt.ruleId}'), prompt: prompt),
          if (update != null && updateAvailable(currentVersion, update.version)) _UpdateNoticeCard(update: update),
          if (s.status.needsSignIn) const _ReturnSignInCard(),
          _ConnectToggle(state: s),
          const SizedBox(height: 16),
          _StatusCard(state: s),
          if (s.vpn.isOn && s.vpn.privateDns.isNotEmpty) ...[
            const SizedBox(height: 12),
            _PrivateDnsCard(host: s.vpn.privateDns),
          ],
          if (s.status.postureFailing.isNotEmpty) ...[
            const SizedBox(height: 12),
            _PostureAttentionCard(failing: s.status.postureFailing),
          ],
          if (isDesktop && !s.daemonConnected) ...[const SizedBox(height: 12), const DaemonUnreachableBanner()],
          if (s.status.stale) ...[const SizedBox(height: 12), InfoBanner(l.homeStale, warning: true)],
          if (!s.status.needsSignIn) ...[
            if (s.vpn.phase == VpnPhase.failed && s.vpn.message.isNotEmpty) ...[
              const SizedBox(height: 12),
              InfoBanner(l.homeFailed(s.vpn.message == 'consent' ? l.vpnConsentDenied : s.vpn.message), warning: true),
            ] else if (s.status.state == EngineStatus.errorState && s.status.error.isNotEmpty) ...[
              const SizedBox(height: 12),
              InfoBanner(l.homeFailed(s.status.error), warning: true),
            ],
          ],
          const SizedBox(height: 16),
          _CountersCard(state: s),
          if (!isDesktop) ...[
            const SizedBox(height: 16),
            Card(
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 16),
                      child: Text(l.homeTopBlocked, style: Theme.of(context).textTheme.titleMedium),
                    ),
                    if (topBlocked.isEmpty) Padding(padding: const EdgeInsets.all(16), child: Text(l.homeNoBlocked)),
                    for (final a in topBlocked)
                      ListTile(
                        leading: AppIcon(a.app, size: 36),
                        title: Text(appLabel(ref, context, a.app), maxLines: 1, overflow: TextOverflow.ellipsis),
                        trailing: Text(
                          l.homeBlockedCount(a.blocked),
                          style: TextStyle(color: context.verdicts.block, fontWeight: FontWeight.w600),
                        ),
                        onTap: a.app.isEmpty ? null : () => onOpenApp(a.app),
                      ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _ConnectToggle extends ConsumerWidget {
  const _ConnectToggle({required this.state});
  final CoreState state;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final on = state.vpn.isOn;
    final label = switch (state.vpn.phase) {
      VpnPhase.running => state.status.isConnected ? l.stateConnected : l.stateConnecting,
      VpnPhase.connecting => l.stateConnecting,
      VpnPhase.failed => l.stateError,
      VpnPhase.idle => l.stateDisconnected,
    };
    return Column(
      children: [
        const SizedBox(height: 8),
        Semantics(
          button: true,
          toggled: on,
          label: label,
          child: Material(
            key: const Key('connect_toggle'),
            shape: const CircleBorder(),
            color: on ? scheme.primary : scheme.surfaceContainerHighest,
            elevation: on ? 8 : 2,
            child: InkWell(
              customBorder: const CircleBorder(),
              onTap: () {
                final n = ref.read(coreProvider.notifier);
                on ? n.disconnect() : n.connect();
              },
              child: SizedBox(
                width: 168,
                height: 168,
                child: Icon(Icons.power_settings_new, size: 72, color: on ? scheme.onPrimary : scheme.onSurfaceVariant),
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        Text(label, style: Theme.of(context).textTheme.headlineMedium),
        Text(
          on ? l.homeToggleOn : l.homeToggleOff,
          style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: scheme.onSurfaceVariant),
        ),
      ],
    );
  }
}

class _StatusCard extends StatelessWidget {
  const _StatusCard({required this.state});
  final CoreState state;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final st = state.status;
    Widget kv(String k, String v) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(k, style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant)),
          Flexible(
            child: Text(
              v,
              style: const TextStyle(fontWeight: FontWeight.w500),
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ],
      ),
    );
    String handshake() {
      if (st.lastHandshake <= 0) return '—';
      final d = DateTime.fromMillisecondsSinceEpoch(st.lastHandshake * 1000).toIso8601String();
      return Fmt.time(d);
    }

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (state.quantumSafe) ...[
              QuantumBadge(st.kex.isEmpty ? 'X25519MLKEM768' : st.kex),
              const SizedBox(height: 8),
            ],
            kv(l.homeEdge, st.edge.isEmpty ? '—' : st.edge),
            if (st.isActive && st.transport.isNotEmpty)
              kv(l.homeTransport, st.transport == EngineStatus.transportTcp ? l.homeTransportTcp : l.homeTransportUdp),
            kv(l.homeSnapshotVersion, st.snapshotVersion > 0 ? 'v${st.snapshotVersion}' : '—'),
            if (st.network.isNotEmpty) kv(l.homeNetwork, st.network),
            if (st.isConnected) kv(l.homeLastHandshake, handshake()),
          ],
        ),
      ),
    );
  }
}

class _CountersCard extends StatelessWidget {
  const _CountersCard({required this.state});
  final CoreState state;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final c = state.counters;
    final v = context.verdicts;
    Widget counter(int value, String label, Color color) => Expanded(
      child: Column(
        children: [
          Text('$value', style: Theme.of(context).textTheme.headlineMedium?.copyWith(color: color)),
          Text(label, style: Theme.of(context).textTheme.labelMedium, textAlign: TextAlign.center),
        ],
      ),
    );
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(l.homeToday, style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 12),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                counter(c.allowed, l.homeAllowed, v.allow),
                counter(c.blocked, l.homeBlocked, v.block),
                counter(c.dnsBlocked, l.homeDnsBlocked, v.ask),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Private DNS set to a server name: the Edge blocks it and Android does not fall back.
class _PrivateDnsCard extends ConsumerWidget {
  const _PrivateDnsCard({required this.host});
  final String host;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return Card(
      key: const ValueKey('private_dns_card'),
      color: scheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.warning_amber_rounded, color: scheme.onErrorContainer),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l.privateDnsTitle,
                    style: Theme.of(context).textTheme.titleMedium
                        ?.copyWith(color: scheme.onErrorContainer, fontWeight: FontWeight.bold),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text(l.privateDnsBody(host), style: TextStyle(color: scheme.onErrorContainer)),
            const SizedBox(height: 12),
            FilledButton(onPressed: ref.read(engineProvider).openNetworkSettings, child: Text(l.privateDnsOpen)),
          ],
        ),
      ),
    );
  }
}

class _PostureAttentionCard extends StatelessWidget {
  const _PostureAttentionCard({required this.failing});
  final List<String> failing;

  String _hintFor(BuildContext context, String check) {
    final l = context.l10n;
    return switch (check) {
      'osVersion' => l.postureHintOsVersion,
      'clientVersion' => l.postureHintClientVersion,
      'diskEncryption' => l.postureHintDiskEncryption,
      'screenLock' => l.postureHintScreenLock,
      'managed' => l.postureHintManaged,
      'firewall' => l.postureHintFirewall,
      _ => check,
    };
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return Card(
      key: const ValueKey('posture_attention_card'),
      color: scheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.warning_amber_rounded, color: scheme.onErrorContainer),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l.postureAttention,
                    style: Theme.of(context).textTheme.titleMedium
                        ?.copyWith(color: scheme.onErrorContainer, fontWeight: FontWeight.bold),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            for (final check in failing)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '• ',
                      style: TextStyle(color: scheme.onErrorContainer, fontWeight: FontWeight.bold),
                    ),
                    Expanded(
                      child: Text(_hintFor(context, check), style: TextStyle(color: scheme.onErrorContainer)),
                    ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}

/// Whether this platform can install updates directly. On Linux and Android the local
/// updater must have answered with a supported state first.
bool _canSelfInstall(UpdateState? st) {
  if (kIsWeb || st?.phase == 'unsupported') return false;
  return switch (defaultTargetPlatform) {
    TargetPlatform.windows => isDesktopOverride ?? true,
    TargetPlatform.linux => (isDesktopOverride ?? true) && st != null,
    TargetPlatform.android => st != null,
    _ => false,
  };
}

enum _InstallPermissionAction { openSettings, downloadInstead }

class _UpdateNoticeCard extends ConsumerStatefulWidget {
  const _UpdateNoticeCard({required this.update});
  final ClientUpdate update;

  @override
  ConsumerState<_UpdateNoticeCard> createState() => _UpdateNoticeCardState();
}

class _UpdateNoticeCardState extends ConsumerState<_UpdateNoticeCard> with WidgetsBindingObserver {
  UpdateState? _updateState;
  bool _starting = false;
  bool _refreshing = false;
  bool _updateStateSupported = true;
  Timer? _pollTimer;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_refreshUpdateState());
    _ensurePolling();
  }

  @override
  void didUpdateWidget(covariant _UpdateNoticeCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.update != widget.update) {
      unawaited(_refreshUpdateState());
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _pollTimer?.cancel();
    _pollTimer = null;
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && !_refreshing) {
      unawaited(_refreshUpdateState());
    }
  }

  Future<void> _refreshUpdateState() async {
    if (!_updateStateSupported) {
      if (mounted) setState(() {});
      return;
    }
    _refreshing = true;
    try {
      final st = await ref.read(engineProvider).updateState();
      if (!mounted) return;
      setState(() => _updateState = st);
    } on UnsupportedError {
      _updateStateSupported = false;
      if (mounted) setState(() {});
    } on Object {
      // Ignore when the engine does not support updateState or the service is restarting.
    } finally {
      _refreshing = false;
    }
  }

  void _ensurePolling() {
    if (_pollTimer != null) return;
    final period = ref.read(pollIntervalProvider);
    if (period == null) return;
    _pollTimer = Timer.periodic(period, (_) {
      if (!_refreshing) unawaited(_refreshUpdateState());
    });
  }

  Future<void> _install() async {
    if (_starting) return;
    setState(() => _starting = true);
    try {
      await ref.read(engineProvider).installUpdate();
      await _refreshUpdateState();
      if (mounted && (_updateState == null || _updateState!.phase == 'idle')) {
        setState(
          () => _updateState = UpdateState(
            phase: 'downloading',
            version: widget.update.version,
            request: _updateState?.request,
          ),
        );
        _ensurePolling();
      }
    } on InstallPermissionException {
      if (mounted) {
        setState(() => _starting = false);
        await _showInstallPermissionDialog();
      }
      return;
    } on Object catch (e) {
      if (mounted) {
        setState(
          () => _updateState = UpdateState(phase: 'failed', error: '$e', request: _updateState?.request),
        );
      }
    } finally {
      if (mounted && _starting) setState(() => _starting = false);
    }
  }

  Future<void> _showInstallPermissionDialog() async {
    final l = context.l10n;
    final downloadUrl = updateDownloadUrl(widget.update);
    final action = await showDialog<_InstallPermissionAction>(
      context: context,
      builder: (c) => AlertDialog(
        key: const Key('update_permission_dialog'),
        title: Text(l.updatePermissionTitle),
        content: Text(l.updatePermissionBody),
        actions: [
          TextButton(
            key: const Key('update_permission_download'),
            onPressed: downloadUrl.isEmpty ? null : () => Navigator.pop(c, _InstallPermissionAction.downloadInstead),
            child: Text(l.updatePermissionDownloadInstead),
          ),
          FilledButton(
            key: const Key('update_permission_open_settings'),
            onPressed: () => Navigator.pop(c, _InstallPermissionAction.openSettings),
            child: Text(l.updatePermissionOpenSettings),
          ),
        ],
      ),
    );
    if (!mounted || action == null) return;
    switch (action) {
      case _InstallPermissionAction.openSettings:
        await _openInstallPermission();
      case _InstallPermissionAction.downloadInstead:
        await _openDownload(downloadUrl);
    }
  }

  Future<void> _openInstallPermission() async {
    final Object engine = ref.read(engineProvider);
    if (engine is! InstallPermissionSettings) return;
    final l = context.l10n;
    try {
      await engine.openInstallPermission();
    } on Object catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(SnackBar(content: Text(l.msgError('$e'))));
      }
    }
  }

  Future<void> _openDownload(String downloadUrl) async {
    final l = context.l10n;
    try {
      await ref.read(engineProvider).openBrowser(downloadUrl);
    } on Object catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(SnackBar(content: Text(l.msgError('$e'))));
      }
    }
  }

  String _deadlineText(BuildContext context, DateTime installBy) {
    final locale = Localizations.localeOf(context).toLanguageTag();
    final local = installBy.toLocal();
    String dateStr;
    String timeStr;
    try {
      dateStr = DateFormat.MMMd(locale).format(local);
      timeStr = DateFormat.Hm(locale).format(local);
    } catch (_) {
      dateStr = DateFormat.MMMd().format(local);
      timeStr = DateFormat.Hm().format(local);
    }
    return context.l10n.updateRequestDeadline(dateStr, timeStr);
  }

  String? _phaseText(BuildContext context, UpdateState? st) {
    if (st == null) return null;
    final l = context.l10n;
    return switch (st.phase) {
      'downloading' => l.updatePhaseDownloading,
      'verifying' => l.updatePhaseVerifying,
      'installing' => l.updatePhaseInstalling,
      'failed' => st.error.isEmpty ? l.stateError : l.updatePhaseFailed(st.error),
      _ => null,
    };
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final downloadUrl = updateDownloadUrl(widget.update);
    final canInstall = _canSelfInstall(_updateState);
    final phaseText = canInstall ? _phaseText(context, _updateState) : null;
    final busy = _starting || (_updateState?.isBusy ?? false);
    final isError = _updateState?.phase == 'failed';
    final reqState = _updateState?.request;
    final requestId = reqState?.id ?? widget.update.request?.id;
    final hasRequest = requestId != null && requestId.isNotEmpty;

    if (hasRequest) {
      final laterAsync = ref.watch(updateRequestLaterProvider);
      if (!laterAsync.hasValue) {
        return const SizedBox.shrink();
      }
      final now = ref.watch(updateClockProvider)();
      final installBy = canInstall ? reqState?.installBy : null;
      final later = laterAsync.value;
      if (!requestNoticeVisible(
        requestId: requestId,
        now: now,
        installBy: installBy,
        laterRequestId: later?.requestId,
        laterAt: later?.at,
      )) {
        return const SizedBox.shrink();
      }
      final reqFailed = reqState?.failed ?? false;
      final inLastHour = requestInLastHour(now: now, installBy: installBy);
      final bodyText = reqFailed
          ? l.updateRequestFailed
          : (installBy != null ? _deadlineText(context, installBy) : null);

      return Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: Card(
          key: const ValueKey('update_notice_card'),
          color: scheme.secondaryContainer,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Icon(Icons.system_update, color: scheme.onSecondaryContainer),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        l.updateRequestTitle(widget.update.version),
                        style: Theme.of(context).textTheme.titleSmall?.copyWith(color: scheme.onSecondaryContainer),
                      ),
                    ),
                  ],
                ),
                if (bodyText != null) ...[
                  const SizedBox(height: 6),
                  Text(
                    bodyText,
                    key: Key(reqFailed ? 'update_request_failed' : 'update_request_deadline'),
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(color: reqFailed ? scheme.error : scheme.onSecondaryContainer),
                  ),
                ],
                if (phaseText != null) ...[
                  const SizedBox(height: 6),
                  Text(
                    phaseText,
                    key: const Key('update_phase_status'),
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(color: isError ? scheme.error : scheme.onSecondaryContainer),
                  ),
                ],
                const SizedBox(height: 8),
                Wrap(
                  alignment: WrapAlignment.end,
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    if (!inLastHour)
                      TextButton(
                        key: const Key('update_later'),
                        onPressed: () => ref
                            .read(updateRequestLaterProvider.notifier)
                            .snooze(requestId, ref.read(updateClockProvider)()),
                        child: Text(l.updateLater),
                      ),
                    if (canInstall)
                      FilledButton(
                        key: const Key('update_install'),
                        onPressed: busy ? null : _install,
                        child: Text(l.updateNow),
                      )
                    else
                      FilledButton(
                        key: const Key('update_download'),
                        onPressed: downloadUrl.isEmpty ? null : () => _openDownload(downloadUrl),
                        child: Text(l.updateDownload),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
      );
    }

    final dismissed = ref.watch(dismissedUpdateVersionProvider);
    if (!dismissed.hasValue || dismissed.value == widget.update.version) {
      return const SizedBox.shrink();
    }

    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        key: const ValueKey('update_notice_card'),
        color: scheme.secondaryContainer,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Icon(Icons.system_update, color: scheme.onSecondaryContainer),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l.updateAvailable(widget.update.version),
                      style: Theme.of(context).textTheme.titleSmall?.copyWith(color: scheme.onSecondaryContainer),
                    ),
                  ),
                ],
              ),
              if (phaseText != null) ...[
                const SizedBox(height: 6),
                Text(
                  phaseText,
                  key: const Key('update_phase_status'),
                  style: Theme.of(context).textTheme.bodySmall
                      ?.copyWith(color: isError ? scheme.error : scheme.onSecondaryContainer),
                ),
              ],
              const SizedBox(height: 8),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                runSpacing: 8,
                children: [
                  TextButton(
                    key: const Key('update_dismiss'),
                    onPressed: () => ref.read(dismissedUpdateVersionProvider.notifier).dismiss(widget.update.version),
                    child: Text(l.updateDismiss),
                  ),
                  if (canInstall) ...[
                    OutlinedButton(
                      key: const Key('update_download'),
                      onPressed: downloadUrl.isEmpty ? null : () => _openDownload(downloadUrl),
                      child: Text(l.updateDownload),
                    ),
                    FilledButton(
                      key: const Key('update_install'),
                      onPressed: busy ? null : _install,
                      child: Text(l.updateNow),
                    ),
                  ] else
                    FilledButton(
                      key: const Key('update_download'),
                      onPressed: downloadUrl.isEmpty ? null : () => _openDownload(downloadUrl),
                      child: Text(l.updateDownload),
                    ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

mixin _BrowserSignIn<T extends ConsumerStatefulWidget> on ConsumerState<T> {
  bool _busy = false;
  Completer<void>? _cancelDesktopReauth;

  @override
  void dispose() {
    if (_cancelDesktopReauth != null && !_cancelDesktopReauth!.isCompleted) {
      _cancelDesktopReauth!.complete();
    }
    super.dispose();
  }

  Future<void> _signIn() async {
    if (_busy) return;
    setState(() => _busy = true);
    final engine = ref.read(engineProvider);
    try {
      if (isDesktop) {
        final cancel = Completer<void>();
        _cancelDesktopReauth = cancel;
        final result = await desktopReauth(
          startReauth: engine.startReauth,
          openUrl: engine.openBrowser,
          cancel: cancel.future,
        );
        if (mounted && result != null) {
          await ref.read(coreProvider.notifier).handleReauthResult(result);
        }
      } else {
        final url = await engine.startReauth('opensase://reauth');
        await engine.openBrowser(url);
      }
    } on Object catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(SnackBar(content: Text(context.l10n.msgError('$e'))));
      }
    } finally {
      _cancelDesktopReauth = null;
      if (mounted) setState(() => _busy = false);
    }
  }
}

class _StepUpCard extends ConsumerStatefulWidget {
  const _StepUpCard({super.key, required this.prompt});
  final StepUpPrompt prompt;

  @override
  ConsumerState<_StepUpCard> createState() => _StepUpCardState();
}

class _StepUpCardState extends ConsumerState<_StepUpCard> with _BrowserSignIn<_StepUpCard> {
  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final target = widget.prompt.domain.isNotEmpty
        ? widget.prompt.domain
        : (widget.prompt.app.isNotEmpty ? appLabel(ref, context, widget.prompt.app) : l.stepUpDefaultTarget);
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        color: scheme.tertiaryContainer,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Icon(Icons.lock_clock, color: scheme.onTertiaryContainer),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l.stepUpPrompt(target),
                      style: Theme.of(context).textTheme.titleSmall?.copyWith(color: scheme.onTertiaryContainer),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                runSpacing: 8,
                children: [
                  TextButton(
                    key: Key('stepup_dismiss_${widget.prompt.ruleId}'),
                    onPressed: () => ref.read(coreProvider.notifier).dismissStepUp(widget.prompt.ruleId),
                    child: Text(l.updateDismiss),
                  ),
                  FilledButton(
                    key: Key('stepup_sign_in_${widget.prompt.ruleId}'),
                    onPressed: _busy ? null : _signIn,
                    child: Text(l.stepUpSignIn),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ReturnSignInCard extends ConsumerStatefulWidget {
  const _ReturnSignInCard();

  @override
  ConsumerState<_ReturnSignInCard> createState() => _ReturnSignInCardState();
}

class _ReturnSignInCardState extends ConsumerState<_ReturnSignInCard> with _BrowserSignIn<_ReturnSignInCard> {
  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Card(
        color: scheme.tertiaryContainer,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Icon(Icons.login, color: scheme.onTertiaryContainer),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l.returnSignIn,
                      style: Theme.of(context).textTheme.titleSmall?.copyWith(color: scheme.onTertiaryContainer),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton(
                    key: const Key('return_sign_in'),
                    onPressed: _busy ? null : _signIn,
                    child: Text(l.stepUpSignIn),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
