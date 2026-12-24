import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/policy_history.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';

/// Auto-undo confirmation timeout in seconds when the switch is on (ADR-0072).
const policyConfirmWithinSeconds = 600;

/// Shared state of pending policy changes across screens so Save and Restore stay in sync.
class PolicyPendingState {
  const PolicyPendingState({this.versions = const <String, int>{}, this.settled = const <String, Set<int>>{}});

  final Map<String, int> versions;
  final Map<String, Set<int>> settled;

  int versionOf(String tenant) => versions[tenant] ?? 0;

  bool isSettled(String tenant, int version) => settled[tenant]?.contains(version) ?? false;
}

class PolicyPendingStateNotifier extends Notifier<PolicyPendingState> {
  @override
  PolicyPendingState build() => const PolicyPendingState();

  void setVersion(String tenant, int version) {
    final normalized = version > 0 ? version : 0;
    final nextVersions = Map<String, int>.from(state.versions);
    final nextSettled = <String, Set<int>>{for (final e in state.settled.entries) e.key: Set<int>.from(e.value)};
    var changed = false;
    if (normalized == 0) {
      if (nextVersions.remove(tenant) != null) changed = true;
    } else {
      if (nextVersions[tenant] != normalized) {
        nextVersions[tenant] = normalized;
        changed = true;
      }
      if (nextSettled[tenant]?.remove(normalized) ?? false) {
        changed = true;
      }
    }
    if (!changed) return;
    state = PolicyPendingState(versions: nextVersions, settled: nextSettled);
  }

  void markSettled(String tenant, int version) {
    if (version <= 0 || state.isSettled(tenant, version)) return;
    final nextSettled = <String, Set<int>>{for (final e in state.settled.entries) e.key: Set<int>.from(e.value)};
    (nextSettled[tenant] ??= <int>{}).add(version);
    state = PolicyPendingState(versions: state.versions, settled: nextSettled);
  }
}

final policyPendingStateProvider = NotifierProvider<PolicyPendingStateNotifier, PolicyPendingState>(
  PolicyPendingStateNotifier.new,
);

/// Whether [tenant] currently has a policy change waiting for confirmation.
bool hasPendingPolicy(WidgetRef ref, String tenant) => ref.watch(policyPendingStateProvider).versionOf(tenant) > 0;

/// Banner showing a policy change that will be undone unless an administrator confirms it (ADR-0072).
class PolicyPendingBanner extends ConsumerStatefulWidget {
  const PolicyPendingBanner({
    super.key,
    required this.tenant,
    required this.onSettled,
    this.refresh,
    this.margin = const EdgeInsets.only(bottom: 8),
  });

  final String tenant;
  final void Function({required bool reverted}) onSettled;

  /// Optional trigger incremented by a parent screen when it wants an immediate reload.
  final ValueNotifier<int>? refresh;

  /// Outer margin applied only when a pending change is shown.
  final EdgeInsetsGeometry margin;

  @override
  ConsumerState<PolicyPendingBanner> createState() => _PolicyPendingBannerState();
}

class _PolicyPendingBannerState extends ConsumerState<PolicyPendingBanner> {
  static const _pollPeriod = Duration(seconds: 15);
  static const _zeroPollPeriod = Duration(seconds: 3);
  static const _tickPeriod = Duration(seconds: 1);

  bool _enabled = false;
  PolicyPending? _pending;
  final Stopwatch _stopwatch = Stopwatch();
  int _ticks = 0;
  bool _busy = false;
  int _loadSeq = 0;

  Timer? _pollTimer;
  Duration? _currentPollPeriod;
  Timer? _tickTimer;

  int get _remainingSeconds {
    final p = _pending;
    if (p == null || !p.isPending) return 0;
    final swSeconds = _stopwatch.elapsed.inSeconds;
    final elapsed = swSeconds > _ticks ? swSeconds : _ticks;
    final rem = p.seconds - elapsed;
    return rem > 0 ? rem : 0;
  }

  @override
  void initState() {
    super.initState();
    widget.refresh?.addListener(_onRefreshRequested);
    if (ref.read(hasPolicyConfirmProvider)) {
      _activate();
    }
  }

  @override
  void didUpdateWidget(PolicyPendingBanner oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.refresh != widget.refresh) {
      oldWidget.refresh?.removeListener(_onRefreshRequested);
      widget.refresh?.addListener(_onRefreshRequested);
    }
    if (oldWidget.tenant != widget.tenant) {
      _loadSeq++;
      _pending = null;
      _busy = false;
      _ticks = 0;
      _stopwatch
        ..stop()
        ..reset();
      _stopTickTimer();
      if (_enabled) {
        _ensurePollTimer(_pollPeriod);
        Future.microtask(_load);
      }
    }
  }

  @override
  void dispose() {
    widget.refresh?.removeListener(_onRefreshRequested);
    _pollTimer?.cancel();
    _tickTimer?.cancel();
    _stopwatch.stop();
    super.dispose();
  }

  void _activate() {
    _enabled = true;
    _ensurePollTimer(_pollPeriod);
    Future.microtask(_load);
  }

  void _deactivate() {
    _enabled = false;
    _loadSeq++;
    _pollTimer?.cancel();
    _pollTimer = null;
    _currentPollPeriod = null;
    _stopTickTimer();
    _stopwatch
      ..stop()
      ..reset();
    _ticks = 0;
    if (_pending != null) {
      setState(() => _pending = null);
    }
  }

  void _onRefreshRequested() {
    if (!mounted || !_enabled) return;
    _load();
  }

  void _ensurePollTimer(Duration period) {
    if (!_enabled) return;
    if (_pollTimer != null && _currentPollPeriod == period) return;
    _pollTimer?.cancel();
    _currentPollPeriod = period;
    _pollTimer = Timer.periodic(period, (_) {
      if (!mounted || !_enabled || _busy) return;
      if (ModalRoute.of(context)?.isCurrent ?? true) {
        _load();
      }
    });
  }

  void _startTickTimer() {
    if (!_enabled || _tickTimer != null) return;
    _tickTimer = Timer.periodic(_tickPeriod, _onTick);
  }

  void _stopTickTimer() {
    _tickTimer?.cancel();
    _tickTimer = null;
  }

  void _syncTimers() {
    if (!_enabled) return;
    final p = _pending;
    if (p == null || !p.isPending) {
      _stopTickTimer();
      _ensurePollTimer(_pollPeriod);
      return;
    }
    if (_remainingSeconds > 0) {
      _startTickTimer();
      _ensurePollTimer(_pollPeriod);
    } else {
      _stopTickTimer();
      _ensurePollTimer(_zeroPollPeriod);
    }
  }

  void _onTick(Timer _) {
    if (!mounted || _pending == null || !_pending!.isPending) {
      _stopTickTimer();
      return;
    }
    _ticks++;
    if (_remainingSeconds == 0) {
      _stopTickTimer();
      _ensurePollTimer(_zeroPollPeriod);
    }
    setState(() {});
  }

  Future<void> _load({bool showRevertedSnack = true}) async {
    if (!mounted || !_enabled) return;
    final tenant = widget.tenant;
    final seq = ++_loadSeq;
    try {
      final next = await ref.read(apiProvider).policyPending(tenant);
      if (!mounted || !_enabled || widget.tenant != tenant || seq != _loadSeq) return;
      final previous = _pending;
      final notifier = ref.read(policyPendingStateProvider.notifier);

      if (next.isPending) {
        _stopTickTimer();
        _ticks = 0;
        _stopwatch
          ..reset()
          ..start();
        setState(() => _pending = next);
        notifier.setVersion(tenant, next.version);
        _syncTimers();
      } else {
        _stopTickTimer();
        _stopwatch
          ..stop()
          ..reset();
        _ticks = 0;
        if (_pending != null) {
          setState(() => _pending = null);
        }
        notifier.setVersion(tenant, 0);
        _ensurePollTimer(_pollPeriod);
      }

      if (previous != null && previous.isPending && (!next.isPending || next.version != previous.version)) {
        await _handleExternalSettlement(tenant, previous, showRevertedSnack: showRevertedSnack);
      }
    } on ApiException catch (e) {
      if (!mounted || widget.tenant != tenant || seq != _loadSeq) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
      }
    } on Object {
      // Keep what is shown and try again at the next tick.
    }
  }

  Future<void> _handleExternalSettlement(
    String tenant,
    PolicyPending previous, {
    required bool showRevertedSnack,
  }) async {
    final pendingState = ref.read(policyPendingStateProvider);
    if (pendingState.isSettled(tenant, previous.version)) return;
    ref.read(policyPendingStateProvider.notifier).markSettled(tenant, previous.version);

    var wasReverted = false;
    try {
      final page = await ref.read(apiProvider).listPolicyVersions(tenant);
      if (!mounted || widget.tenant != tenant) return;
      final current = findCurrentPolicyVersion(page.versions);
      wasReverted =
          current != null &&
          current.origin == PolicyVersion.originRevert &&
          previous.revertTo > 0 &&
          current.restoredFrom == previous.revertTo;
    } on ApiException catch (e) {
      if (!mounted || widget.tenant != tenant) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
    } on Object {
      if (!mounted || widget.tenant != tenant) return;
    }

    if (wasReverted) {
      if (showRevertedSnack) {
        showSnack(context, context.l10n.policyPendingWasUndone(previous.version));
      }
      widget.onSettled(reverted: true);
    } else {
      widget.onSettled(reverted: false);
    }
  }

  void _markLocallySettled(String tenant, int version) {
    final notifier = ref.read(policyPendingStateProvider.notifier);
    notifier.markSettled(tenant, version);
    notifier.setVersion(tenant, 0);
    _stopTickTimer();
    _stopwatch
      ..stop()
      ..reset();
    _ticks = 0;
    if (_enabled) _ensurePollTimer(_pollPeriod);
    setState(() => _pending = null);
  }

  Future<void> _confirm() async {
    final pending = _pending;
    if (_busy || pending == null || !pending.isPending || _remainingSeconds == 0) return;
    final tenant = widget.tenant;
    final version = pending.version;
    _loadSeq++;
    setState(() => _busy = true);
    try {
      await ref.read(apiProvider).confirmPolicy(tenant, version);
      if (!mounted || widget.tenant != tenant) return;
      _markLocallySettled(tenant, version);
      showSnack(context, context.l10n.policyPendingConfirmed(version));
      widget.onSettled(reverted: false);
    } on ApiException catch (e) {
      if (!mounted || widget.tenant != tenant) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      if (e.status == 409) {
        showSnack(context, context.l10n.policyPendingAlreadySettled);
        await _load(showRevertedSnack: false);
        return;
      }
      showSnack(context, context.l10n.msgError(errorText(e)));
    } on Object catch (e) {
      if (!mounted || widget.tenant != tenant) return;
      showSnack(context, context.l10n.msgError(errorText(e)));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _revert() async {
    final pending = _pending;
    if (_busy || pending == null || !pending.isPending || _remainingSeconds == 0) return;
    final tenant = widget.tenant;
    final version = pending.version;
    _loadSeq++;
    setState(() => _busy = true);
    try {
      await ref.read(apiProvider).revertPolicy(tenant, version);
      if (!mounted || widget.tenant != tenant) return;
      _markLocallySettled(tenant, version);
      showSnack(context, context.l10n.policyPendingUndone(version));
      widget.onSettled(reverted: true);
    } on ApiException catch (e) {
      if (!mounted || widget.tenant != tenant) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      if (e.status == 409) {
        showSnack(context, context.l10n.policyPendingAlreadySettled);
        await _load(showRevertedSnack: false);
        return;
      }
      showSnack(context, context.l10n.msgError(errorText(e)));
    } on Object catch (e) {
      if (!mounted || widget.tenant != tenant) return;
      showSnack(context, context.l10n.msgError(errorText(e)));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  static String _formatCountdown(int seconds) {
    final clamped = seconds < 0 ? 0 : seconds;
    final mins = clamped ~/ 60;
    final secs = clamped % 60;
    return '$mins:${secs.toString().padLeft(2, '0')}';
  }

  @override
  Widget build(BuildContext context) {
    final enabled = ref.watch(hasPolicyConfirmProvider);
    ref.listen<bool>(hasPolicyConfirmProvider, (_, next) {
      if (next && !_enabled) {
        _activate();
      } else if (!next && _enabled) {
        _deactivate();
      }
    });

    final pending = _pending;
    if (!enabled || pending == null || !pending.isPending) {
      return const SizedBox.shrink();
    }

    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final identity = ref.watch(identityProvider).value;
    final canEditPolicy = identity == null || identity.isSuper || identity.tenantRole != 'viewer';
    final remaining = _remainingSeconds;
    final buttonsEnabled = !_busy && remaining > 0;
    final countdownText = remaining > 0
        ? l.policyPendingCountdown(pending.version, _formatCountdown(remaining))
        : l.policyPendingUndoing(pending.version);
    final semanticLabel = remaining > 0
        ? l.policyPendingCountdownSemantic(pending.version)
        : l.policyPendingUndoing(pending.version);

    return Container(
      key: const Key('policy_pending_banner'),
      margin: widget.margin,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(color: scheme.tertiaryContainer, borderRadius: BorderRadius.circular(12)),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final narrow = constraints.maxWidth < 600;
          final textBlock = Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(Icons.timer_outlined, size: 20, color: scheme.onTertiaryContainer),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Semantics(
                      key: const Key('policy_pending_countdown_semantics'),
                      container: true,
                      label: semanticLabel,
                      excludeSemantics: true,
                      child: Text(
                        countdownText,
                        style: tt.titleSmall?.copyWith(color: scheme.onTertiaryContainer, fontWeight: FontWeight.w600),
                      ),
                    ),
                    if (pending.note.isNotEmpty) ...[
                      const SizedBox(height: 4),
                      Text(pending.note, style: tt.bodySmall?.copyWith(color: scheme.onTertiaryContainer)),
                    ],
                  ],
                ),
              ),
            ],
          );

          final buttons = canEditPolicy
              ? Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton(
                      key: const Key('policy_pending_confirm'),
                      onPressed: buttonsEnabled ? _confirm : null,
                      child: Text(l.policyPendingConfirm),
                    ),
                    OutlinedButton(
                      key: const Key('policy_pending_revert'),
                      onPressed: buttonsEnabled ? _revert : null,
                      child: Text(l.policyPendingRevert),
                    ),
                  ],
                )
              : null;

          if (buttons == null) return textBlock;
          if (narrow) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [textBlock, const SizedBox(height: 10), buttons],
            );
          }
          return Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(child: textBlock),
              const SizedBox(width: 12),
              buttons,
            ],
          );
        },
      ),
    );
  }
}
