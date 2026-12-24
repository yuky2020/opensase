import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/policy_history.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';
import 'policy_pending.dart';
import 'policy_screen.dart' show policyProvider;
import 'theme.dart';

/// Dialog that asks for an optional single-line note and confirmation option before saving.
class PolicySaveNoteDialog extends ConsumerStatefulWidget {
  const PolicySaveNoteDialog({super.key});

  @override
  ConsumerState<PolicySaveNoteDialog> createState() => _PolicySaveNoteDialogState();
}

class _PolicySaveNoteDialogState extends ConsumerState<PolicySaveNoteDialog> {
  final _note = TextEditingController();
  bool _requireConfirm = false;

  @override
  void dispose() {
    _note.dispose();
    super.dispose();
  }

  void _submit() {
    final hasConfirm = ref.read(hasPolicyConfirmProvider);
    Navigator.of(context).pop((
      note: cleanPolicyNote(_note.text),
      confirmWithin: hasConfirm && _requireConfirm ? policyConfirmWithinSeconds : 0,
    ));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final hasConfirm = ref.watch(hasPolicyConfirmProvider);
    return AlertDialog(
      key: const Key('policy_save_note_dialog'),
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 24),
      title: Text(hasConfirm ? l.policySaveWithOptions : l.policySaveWithNote),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const Key('policy_save_note_field'),
                controller: _note,
                autofocus: true,
                maxLength: maxPolicyNoteLength,
                maxLines: 1,
                inputFormatters: [FilteringTextInputFormatter.singleLineFormatter],
                decoration: InputDecoration(labelText: l.policyHistoryNoteLabel, border: const OutlineInputBorder()),
                onSubmitted: (_) => _submit(),
              ),
              if (hasConfirm) ...[
                const SizedBox(height: 8),
                SwitchListTile(
                  key: const Key('policy_confirm_switch'),
                  contentPadding: EdgeInsets.zero,
                  title: Text(l.policyConfirmSwitchTitle),
                  subtitle: Text(l.policyConfirmSwitchSubtitle),
                  value: _requireConfirm,
                  onChanged: (v) => setState(() => _requireConfirm = v),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('policy_save_note_cancel'),
          onPressed: () => Navigator.of(context).pop(),
          child: Text(l.actionCancel),
        ),
        FilledButton(key: const Key('policy_save_note_confirm'), onPressed: _submit, child: Text(l.actionSave)),
      ],
    );
  }
}

/// Full-page policy history screen: version list, version comparison, and restore.
class PolicyHistoryScreen extends ConsumerStatefulWidget {
  const PolicyHistoryScreen({super.key, required this.tenant, this.hasUnsavedChanges, this.onRestored});

  final String tenant;

  /// Returns true when the policy editor behind this route has unsaved edits.
  final bool Function()? hasUnsavedChanges;

  /// Called after a version is restored so the policy editor can refresh its state.
  final VoidCallback? onRestored;

  @override
  ConsumerState<PolicyHistoryScreen> createState() => _PolicyHistoryScreenState();
}

class _PolicyHistoryScreenState extends ConsumerState<PolicyHistoryScreen> {
  List<PolicyVersion> _versions = const [];
  int _next = 0;
  bool _loadingInitial = true;
  String? _initialError;
  bool _loadingMore = false;
  String? _loadMoreError;

  PolicyVersion? _selected;
  PolicyCompareTarget _compareWith = PolicyCompareTarget.previous;
  PolicyDiff? _diff;
  bool _diffLoading = false;
  String? _diffError;
  bool _diffCanRetry = false;
  bool _noPrevious = false;
  bool _restored = false;

  final _pendingRefresh = ValueNotifier<int>(0);
  int _listRequestId = 0;
  int _diffRequestId = 0;

  @override
  void initState() {
    super.initState();
    Future.microtask(_loadInitial);
  }

  @override
  void dispose() {
    _pendingRefresh.dispose();
    super.dispose();
  }

  void _onPendingSettled({required bool reverted}) {
    if (reverted) {
      _restored = true;
      widget.onRestored?.call();
      ref.invalidate(policyProvider(widget.tenant));
    }
    _loadInitial();
  }

  void _refreshAll() {
    if (ref.read(hasPolicyConfirmProvider)) {
      _pendingRefresh.value++;
    }
    _loadInitial();
  }

  Future<void> _loadInitial() async {
    final reqId = ++_listRequestId;
    _diffRequestId++;
    if (!mounted) return;
    setState(() {
      _loadingInitial = true;
      _initialError = null;
      _loadingMore = false;
      _loadMoreError = null;
      _selected = null;
      _diff = null;
      _diffLoading = false;
      _diffError = null;
      _diffCanRetry = false;
      _noPrevious = false;
    });
    try {
      final page = await ref.read(apiProvider).listPolicyVersions(widget.tenant);
      if (!mounted || reqId != _listRequestId) return;
      setState(() {
        _versions = page.versions;
        _next = page.next;
        _loadingInitial = false;
      });
    } on ApiException catch (e) {
      if (!mounted || reqId != _listRequestId) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      setState(() {
        _initialError = errorText(e);
        _loadingInitial = false;
      });
    } on Object catch (e) {
      if (!mounted || reqId != _listRequestId) return;
      setState(() {
        _initialError = errorText(e);
        _loadingInitial = false;
      });
    }
  }

  void _appendPage(PolicyVersions page) {
    final seen = {for (final v in _versions) v.version};
    _versions = [
      ..._versions,
      for (final v in page.versions)
        if (seen.add(v.version)) v,
    ];
    _next = page.next;
  }

  Future<void> _loadMore() async {
    if (_loadingMore || _next <= 0) return;
    final listId = _listRequestId;
    setState(() {
      _loadingMore = true;
      _loadMoreError = null;
    });
    try {
      final page = await ref.read(apiProvider).listPolicyVersions(widget.tenant, before: _next);
      if (!mounted || listId != _listRequestId) return;
      setState(() {
        _appendPage(page);
        _loadingMore = false;
      });
    } on ApiException catch (e) {
      if (!mounted || listId != _listRequestId) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      setState(() {
        _loadMoreError = errorText(e);
        _loadingMore = false;
      });
    } on Object catch (e) {
      if (!mounted || listId != _listRequestId) return;
      setState(() {
        _loadMoreError = errorText(e);
        _loadingMore = false;
      });
    }
  }

  void _selectVersion(PolicyVersion v) {
    if (v.erased) return;
    setState(() => _selected = v);
    _loadDiff(v, _compareWith);
  }

  void _changeCompareTarget(PolicyCompareTarget target) {
    if (target == _compareWith) return;
    setState(() => _compareWith = target);
    final selected = _selected;
    if (selected != null) {
      _loadDiff(selected, target);
    }
  }

  Future<void> _loadDiff(PolicyVersion selected, PolicyCompareTarget target) async {
    final reqId = ++_diffRequestId;
    final listId = _listRequestId;
    setState(() {
      _diff = null;
      _diffLoading = true;
      _diffError = null;
      _diffCanRetry = false;
      _noPrevious = false;
    });

    final api = ref.read(apiProvider);
    try {
      int fromVersion;
      final int toVersion = selected.version;

      if (target == PolicyCompareTarget.previous) {
        var older = findNextOlderVersion(_versions, selected.version);
        if (older == null && _next > 0) {
          final page = await api.listPolicyVersions(widget.tenant, before: _next);
          if (!mounted || reqId != _diffRequestId || listId != _listRequestId) return;
          setState(() => _appendPage(page));
          older = findNextOlderVersion(_versions, selected.version);
        }
        if (older == null) {
          if (!mounted || reqId != _diffRequestId) return;
          setState(() {
            _diffLoading = false;
            _noPrevious = true;
          });
          return;
        }
        if (older.erased && !older.current) {
          if (!mounted || reqId != _diffRequestId) return;
          setState(() {
            _diffLoading = false;
            _diffError = context.l10n.policyHistoryErased;
            _diffCanRetry = false;
          });
          return;
        }
        fromVersion = older.version;
      } else {
        final current = findCurrentPolicyVersion(_versions);
        if (current == null || current.version == selected.version) {
          if (!mounted || reqId != _diffRequestId) return;
          setState(() {
            _diff = PolicyDiff(from: selected.version, to: selected.version);
            _diffLoading = false;
          });
          return;
        }
        fromVersion = current.version;
      }

      final diff = await api.policyDiff(widget.tenant, fromVersion, toVersion);
      if (!mounted || reqId != _diffRequestId) return;
      setState(() {
        _diff = diff;
        _diffLoading = false;
      });
    } on ApiException catch (e) {
      if (!mounted || reqId != _diffRequestId) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      final l = context.l10n;
      final (msg, canRetry) = switch (e.status) {
        410 => (l.policyHistoryErased, false),
        404 => (l.policyHistoryNotKept, false),
        _ => (l.msgError(errorText(e)), true),
      };
      setState(() {
        _diffLoading = false;
        _diffError = msg;
        _diffCanRetry = canRetry;
      });
    } on Object catch (e) {
      if (!mounted || reqId != _diffRequestId) return;
      setState(() {
        _diffLoading = false;
        _diffError = context.l10n.msgError(errorText(e));
        _diffCanRetry = true;
      });
    }
  }

  Future<void> _startRestore(PolicyVersion version) async {
    if (!_restored && (widget.hasUnsavedChanges?.call() ?? false)) {
      final discard = await confirmDiscardChanges(context);
      if (!discard || !mounted) return;
    }
    var pendingCreated = false;
    final created = await showDialog<PolicyVersion>(
      context: context,
      barrierDismissible: false,
      builder: (_) => PolicyRestoreDialog(
        tenant: widget.tenant,
        targetVersion: version.version,
        onPendingCreated: () => pendingCreated = true,
      ),
    );
    if (created == null || !mounted) return;
    _restored = true;
    widget.onRestored?.call();
    ref.invalidate(policyProvider(widget.tenant));
    if (pendingCreated) {
      _pendingRefresh.value++;
    }
    showSnack(context, context.l10n.policyRestoreSuccess(version.version, created.version));
    await _loadInitial();
  }

  Widget _buildVersionCard(BuildContext context, PolicyVersion v, Map<String, String> tokenNames) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final selected = _selected?.version == v.version;
    final author = formatPolicyActor(v.actor, tokenNames, l);
    final originText = switch (v.origin) {
      PolicyVersion.originRestore => l.policyHistoryRestoredFrom(v.restoredFrom),
      PolicyVersion.originRevert => l.policyHistoryRevertedTo(v.restoredFrom),
      PolicyVersion.originBaseline => l.policyHistoryBaseline,
      _ => '',
    };

    return Card(
      key: Key('policy_version_${v.version}'),
      margin: const EdgeInsets.only(bottom: 8),
      color: selected ? scheme.secondaryContainer : null,
      child: InkWell(
        borderRadius: BorderRadius.circular(16),
        onTap: v.erased ? null : () => _selectVersion(v),
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Opacity(
            opacity: v.erased ? 0.65 : 1,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(
                      l.policyHistoryVersion(v.version),
                      style: tt.titleSmall?.copyWith(fontWeight: FontWeight.w600),
                    ),
                    if (v.current)
                      StatusChip(
                        key: Key('policy_version_current_${v.version}'),
                        label: l.policyHistoryInForce,
                        color: context.verdicts.allow,
                      ),
                  ],
                ),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 8,
                  runSpacing: 2,
                  children: [
                    Text(formatTime(context, v.at), style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
                    if (v.actor.isNotEmpty)
                      Tooltip(
                        message: v.actor,
                        child: Text(author, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
                      )
                    else
                      Text(author, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
                  ],
                ),
                if (originText.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(originText, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
                ],
                if (v.note.isNotEmpty) ...[const SizedBox(height: 4), Text(v.note, style: tt.bodyMedium)],
                if (v.erased) ...[
                  const SizedBox(height: 6),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.block, size: 16, color: scheme.error),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Text(l.policyHistoryErased, style: tt.bodySmall?.copyWith(color: scheme.error)),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildListPane(BuildContext context, Map<String, String> tokenNames) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return ListView(
      padding: const EdgeInsets.all(12),
      children: [
        for (final v in _versions) _buildVersionCard(context, v, tokenNames),
        if (_loadMoreError != null)
          Padding(
            padding: const EdgeInsets.only(top: 4, bottom: 8),
            child: Text(
              l.msgError(_loadMoreError!),
              key: const Key('policy_history_load_more_error'),
              style: TextStyle(color: scheme.error),
            ),
          ),
        if (_next > 0)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: Center(
              child: OutlinedButton.icon(
                key: const Key('policy_history_load_more'),
                onPressed: _loadingMore ? null : _loadMore,
                icon: _loadingMore
                    ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.expand_more),
                label: Text(l.policyHistoryLoadMore),
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildDetailPane(
    BuildContext context, {
    required bool narrow,
    required bool canEditPolicy,
    required bool hasPending,
  }) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final selected = _selected;
    if (selected == null) {
      return EmptyState(text: l.policyHistorySelectVersion, icon: Icons.compare_arrows);
    }

    final showRestore = canEditPolicy && !selected.current && !selected.erased;

    Widget diffContent;
    if (_diffLoading) {
      diffContent = const Center(
        child: Padding(padding: EdgeInsets.all(24), child: CircularProgressIndicator()),
      );
    } else if (_noPrevious) {
      diffContent = EmptyState(text: l.policyHistoryNoPrevious, icon: Icons.history);
    } else if (_diffError != null) {
      diffContent = Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.error_outline, color: scheme.error, size: 40),
              const SizedBox(height: 12),
              Text(_diffError!, textAlign: TextAlign.center),
              if (_diffCanRetry) ...[
                const SizedBox(height: 12),
                FilledButton.tonalIcon(
                  key: const Key('policy_diff_retry'),
                  onPressed: () => _loadDiff(selected, _compareWith),
                  icon: const Icon(Icons.refresh),
                  label: Text(l.policyHistoryRetry),
                ),
              ],
            ],
          ),
        ),
      );
    } else if (_diff != null) {
      diffContent = ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
        children: [
          if (_diff!.from > 0 && _diff!.to > 0 && _diff!.from != _diff!.to)
            Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: Text(
                l.policyHistoryComparing(_diff!.from, _diff!.to),
                style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
              ),
            ),
          PolicyDiffView(diff: _diff!),
        ],
      );
    } else {
      diffContent = const SizedBox.shrink();
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (narrow)
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: TextButton.icon(
                    key: const Key('policy_history_back_to_list'),
                    onPressed: () => setState(() => _selected = null),
                    icon: const Icon(Icons.arrow_back, size: 18),
                    label: Text(l.policyHistoryAllVersions),
                  ),
                ),
              Wrap(
                spacing: 12,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(l.policyHistoryVersion(selected.version), style: tt.titleLarge),
                  if (selected.current) StatusChip(label: l.policyHistoryInForce, color: context.verdicts.allow),
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 240),
                    child: InputDecorator(
                      decoration: InputDecoration(
                        labelText: l.policyHistoryCompareWith,
                        border: const OutlineInputBorder(),
                        isDense: true,
                        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                      ),
                      child: DropdownButtonHideUnderline(
                        child: DropdownButton<PolicyCompareTarget>(
                          key: const Key('policy_diff_compare_with'),
                          value: _compareWith,
                          isExpanded: true,
                          isDense: true,
                          items: [
                            DropdownMenuItem(
                              key: const Key('policy_diff_compare_previous'),
                              value: PolicyCompareTarget.previous,
                              child: Text(l.policyHistoryComparePrevious),
                            ),
                            DropdownMenuItem(
                              key: const Key('policy_diff_compare_current'),
                              value: PolicyCompareTarget.current,
                              child: Text(l.policyHistoryCompareCurrent),
                            ),
                          ],
                          onChanged: (v) {
                            if (v != null) _changeCompareTarget(v);
                          },
                        ),
                      ),
                    ),
                  ),
                  if (showRestore)
                    Tooltip(
                      message: hasPending ? l.policyPendingSaveDisabled : '',
                      child: FilledButton.icon(
                        key: const Key('policy_history_restore'),
                        onPressed: hasPending ? null : () => _startRestore(selected),
                        icon: const Icon(Icons.restore),
                        label: Text(l.policyHistoryRestore),
                      ),
                    ),
                ],
              ),
            ],
          ),
        ),
        const Divider(height: 1),
        Expanded(child: diffContent),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    // The history belongs to one tenant: choosing another one closes it.
    ref.listen(currentTenantProvider, (_, tenant) {
      final route = ModalRoute.of(context);
      if (tenant != null && tenant != widget.tenant && route != null && route.isCurrent && !route.isFirst) {
        Navigator.of(context).pop();
      }
    });
    final identity = ref.watch(identityProvider).value;
    final canEditPolicy = identity == null || identity.isSuper || identity.tenantRole != 'viewer';
    final hasPolicyConfirm = ref.watch(hasPolicyConfirmProvider);
    final hasPending = hasPolicyConfirm && hasPendingPolicy(ref, widget.tenant);
    final tokenNames = {
      for (final t in ref.watch(adminTokensProvider(widget.tenant)).value ?? const <AdminToken>[]) t.id: t.name,
    };

    Widget body;
    if (_loadingInitial) {
      body = const Center(child: CircularProgressIndicator());
    } else if (_initialError != null) {
      body = Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.error_outline, color: scheme.error, size: 40),
              const SizedBox(height: 12),
              Text(l.msgError(_initialError!), textAlign: TextAlign.center),
              const SizedBox(height: 12),
              FilledButton.tonalIcon(
                key: const Key('policy_history_retry'),
                onPressed: _loadInitial,
                icon: const Icon(Icons.refresh),
                label: Text(l.policyHistoryRetry),
              ),
            ],
          ),
        ),
      );
    } else if (_versions.isEmpty) {
      body = EmptyState(text: l.policyHistoryEmpty, icon: Icons.history);
    } else {
      body = LayoutBuilder(
        builder: (context, constraints) {
          final wide = constraints.maxWidth >= 840;
          if (wide) {
            return Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SizedBox(width: 360, child: _buildListPane(context, tokenNames)),
                const VerticalDivider(width: 1),
                Expanded(
                  child: _buildDetailPane(context, narrow: false, canEditPolicy: canEditPolicy, hasPending: hasPending),
                ),
              ],
            );
          }
          if (_selected != null) {
            return _buildDetailPane(context, narrow: true, canEditPolicy: canEditPolicy, hasPending: hasPending);
          }
          return _buildListPane(context, tokenNames);
        },
      );
    }

    return Scaffold(
      appBar: AppBar(
        leading: const BackButton(key: Key('policy_history_back')),
        title: Text(l.policyHistoryTitle),
        actions: [
          IconButton(
            key: const Key('policy_history_refresh'),
            tooltip: l.actionRefresh,
            onPressed: _loadingInitial ? null : _refreshAll,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          PolicyPendingBanner(
            tenant: widget.tenant,
            refresh: _pendingRefresh,
            onSettled: _onPendingSettled,
            margin: const EdgeInsets.fromLTRB(12, 12, 12, 0),
          ),
          Expanded(child: body),
        ],
      ),
    );
  }
}

/// Reusable widget that displays a [PolicyDiff] grouped by policy section.
class PolicyDiffView extends StatelessWidget {
  const PolicyDiffView({super.key, required this.diff});

  final PolicyDiff diff;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;

    if (diff.changes.isEmpty && diff.omitted == 0) {
      return Padding(
        key: const Key('policy_diff_empty'),
        padding: const EdgeInsets.symmetric(vertical: 16),
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(Icons.check_circle_outline, size: 20, color: scheme.outline),
            const SizedBox(width: 8),
            Flexible(child: Text(l.policyDiffNoDifferences, style: tt.bodyMedium)),
          ],
        ),
      );
    }

    final groups = groupPolicyDiffEntries(diff.changes);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        for (final group in groups)
          Card(
            key: Key('policy_diff_section_${group.section}'),
            margin: const EdgeInsets.only(bottom: 12),
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text(
                    policySectionTitle(group.section, l),
                    style: tt.titleMedium?.copyWith(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 8),
                  for (final (index, entry) in group.entries.indexed) ...[
                    if (index > 0) const Divider(height: 16),
                    _DiffEntryRow(entry: entry, toggleKey: Key('policy_diff_json_toggle_${group.section}_$index')),
                  ],
                ],
              ),
            ),
          ),
        if (diff.omitted > 0)
          Container(
            key: const Key('policy_diff_omitted'),
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(color: scheme.surfaceContainerHighest, borderRadius: BorderRadius.circular(12)),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(Icons.info_outline, size: 18, color: scheme.onSurfaceVariant),
                const SizedBox(width: 8),
                Expanded(child: Text(l.policyDiffOmitted(diff.omitted), style: tt.bodySmall)),
              ],
            ),
          ),
      ],
    );
  }
}

class _DiffEntryRow extends StatefulWidget {
  const _DiffEntryRow({required this.entry, required this.toggleKey});

  final PolicyDiffEntry entry;
  final Key toggleKey;

  @override
  State<_DiffEntryRow> createState() => _DiffEntryRowState();
}

class _DiffEntryRowState extends State<_DiffEntryRow> {
  bool _showJson = false;
  final _unfolded = <String>{};

  (IconData, String, Color) _kindVisual(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return switch (widget.entry.kind) {
      PolicyDiffEntry.kindAdded => (Icons.add_circle_outline, l.policyDiffAdded, context.verdicts.allow),
      PolicyDiffEntry.kindRemoved => (Icons.remove_circle_outline, l.policyDiffRemoved, context.verdicts.block),
      PolicyDiffEntry.kindChanged => (Icons.edit_outlined, l.policyDiffChanged, context.verdicts.ask),
      PolicyDiffEntry.kindReordered => (Icons.swap_vert, l.policyDiffReordered, scheme.primary),
      _ => (Icons.info_outline, widget.entry.kind, scheme.outline),
    };
  }

  Widget _valuePill(BuildContext context, String text, {Color? tint}) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: tint?.withValues(alpha: 0.12) ?? scheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: tint?.withValues(alpha: 0.4) ?? scheme.outlineVariant),
      ),
      child: Text(text, style: Theme.of(context).textTheme.bodySmall),
    );
  }

  /// The names added to or removed from a list. A long list starts folded, so it does not push the
  /// other changes out of sight.
  List<Widget> _buildNames(BuildContext context, String sign, List<String> names, int total, Color color) {
    const folded = 8;
    final l = context.l10n;
    final tt = Theme.of(context).textTheme;
    final all = _unfolded.contains(sign) || names.length <= folded + 1;
    final shown = all ? names : names.take(folded);
    return [
      for (final name in shown)
        Padding(
          padding: const EdgeInsets.only(bottom: 2),
          child: Text('$sign $name', style: tt.bodySmall?.copyWith(color: color)),
        ),
      if (!all)
        TextButton(
          key: ValueKey('policy_diff_unfold_$sign'),
          onPressed: () => setState(() => _unfolded.add(sign)),
          child: Text(l.policyDiffShowMore(total - folded)),
        )
      else if (total > names.length)
        Padding(
          padding: const EdgeInsets.only(bottom: 4),
          child: Text(
            l.policyDiffAndMore(total - names.length),
            style: tt.bodySmall?.copyWith(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
              fontStyle: FontStyle.italic,
            ),
          ),
        ),
    ];
  }

  Widget _buildValues(BuildContext context) {
    final e = widget.entry;
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;

    if (hasListDiffChanges(e)) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ..._buildNames(context, '+', e.added, e.addedCount, context.verdicts.allow),
          ..._buildNames(context, '-', e.removed, e.removedCount, context.verdicts.block),
        ],
      );
    }

    if (e.kind == PolicyDiffEntry.kindAdded || e.kind == PolicyDiffEntry.kindRemoved) {
      final content = e.kind == PolicyDiffEntry.kindAdded ? e.newValue : e.oldValue;
      final compact = formatCompactDiffValue(content, hidden: e.hidden, l: l);
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(compact, style: tt.bodySmall),
          const SizedBox(height: 4),
          TextButton.icon(
            key: widget.toggleKey,
            style: TextButton.styleFrom(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
              minimumSize: Size.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            onPressed: () => setState(() => _showJson = !_showJson),
            icon: Icon(_showJson ? Icons.expand_less : Icons.expand_more, size: 16),
            label: Text(_showJson ? l.policyDiffHideJson : l.policyDiffShowJson),
          ),
          if (_showJson) ...[
            const SizedBox(height: 6),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(color: scheme.surfaceContainerHighest, borderRadius: BorderRadius.circular(8)),
              child: Text(
                formatDiffJson(content, hidden: e.hidden, hiddenLabel: l.policyDiffHiddenValue),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
            ),
          ],
        ],
      );
    }

    if (e.kind == PolicyDiffEntry.kindReordered) {
      if (e.oldValue == null && e.newValue == null) {
        return const SizedBox.shrink();
      }
      final oldText = formatCompactDiffValue(e.oldValue, hidden: e.hidden, l: l);
      final newText = formatCompactDiffValue(e.newValue, hidden: e.hidden, l: l);
      return Wrap(
        spacing: 6,
        runSpacing: 4,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          _valuePill(context, oldText),
          Icon(Icons.arrow_forward, size: 14, color: scheme.onSurfaceVariant),
          _valuePill(context, newText),
        ],
      );
    }

    if (e.hidden && e.oldValue == null && e.newValue == null) {
      return Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.lock_outline, size: 16, color: scheme.onSurfaceVariant),
          const SizedBox(width: 6),
          Expanded(
            child: Text(l.policyDiffHiddenChanged, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ),
        ],
      );
    }

    final isBool = isBooleanDiffChange(e);
    final oldText = formatChangedDiffSide(e.oldValue, isBool: isBool, hidden: e.hidden, l: l);
    final newText = formatChangedDiffSide(e.newValue, isBool: isBool, hidden: e.hidden, l: l);
    final structured = isStructuredDiffValue(e.oldValue) || isStructuredDiffValue(e.newValue);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (e.hidden)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Text(l.policyDiffHiddenChanged, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ),
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            _valuePill(context, oldText),
            Icon(Icons.arrow_forward, size: 14, color: scheme.onSurfaceVariant),
            _valuePill(context, newText),
          ],
        ),
        if (structured) ...[
          const SizedBox(height: 4),
          TextButton.icon(
            key: widget.toggleKey,
            style: TextButton.styleFrom(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
              minimumSize: Size.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            onPressed: () => setState(() => _showJson = !_showJson),
            icon: Icon(_showJson ? Icons.expand_less : Icons.expand_more, size: 16),
            label: Text(_showJson ? l.policyDiffHideJson : l.policyDiffShowJson),
          ),
          if (_showJson) ...[
            const SizedBox(height: 6),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(color: scheme.surfaceContainerHighest, borderRadius: BorderRadius.circular(8)),
              child: Text(
                formatDiffJson(
                  {'old': e.oldValue, 'new': e.newValue},
                  hidden: e.hidden,
                  hiddenLabel: l.policyDiffHiddenValue,
                ),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
            ),
          ],
        ],
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final e = widget.entry;
    final (icon, label, color) = _kindVisual(context);
    final tt = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;
    final values = _buildValues(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
              decoration: BoxDecoration(
                color: color.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: color.withValues(alpha: 0.6)),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(icon, size: 14, color: color),
                  const SizedBox(width: 4),
                  Text(
                    label,
                    style: TextStyle(color: color, fontWeight: FontWeight.w600, fontSize: 12),
                  ),
                ],
              ),
            ),
            if (e.id.isNotEmpty)
              Text(
                e.id,
                style: tt.bodyMedium?.copyWith(fontWeight: FontWeight.w600, fontFamily: 'monospace'),
              ),
            if (e.field.isNotEmpty)
              Text(
                e.field,
                style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant, fontFamily: 'monospace'),
              ),
          ],
        ),
        if (values is! SizedBox) ...[const SizedBox(height: 6), values],
      ],
    );
  }
}

/// Confirmation dialog that loads the current etag, version in force and diff before restoring.
class PolicyRestoreDialog extends ConsumerStatefulWidget {
  const PolicyRestoreDialog({super.key, required this.tenant, required this.targetVersion, this.onPendingCreated});

  final String tenant;
  final int targetVersion;

  /// Called right before closing when the restore was sent with confirmWithin.
  final VoidCallback? onPendingCreated;

  @override
  ConsumerState<PolicyRestoreDialog> createState() => _PolicyRestoreDialogState();
}

class _PolicyRestoreDialogState extends ConsumerState<PolicyRestoreDialog> {
  final _note = TextEditingController();
  bool _requireConfirm = false;
  bool _loading = true;
  bool _restoring = false;
  String _etag = '';
  PolicyDiff? _diff;
  String? _loadError;
  bool _canRetryLoad = false;
  String? _actionError;
  bool _restoreBlocked = false;
  int _loadSeq = 0;

  @override
  void initState() {
    super.initState();
    Future.microtask(_load);
  }

  @override
  void dispose() {
    _note.dispose();
    super.dispose();
  }

  Future<void> _load({bool keepActionError = false}) async {
    final seq = ++_loadSeq;
    if (!mounted) return;
    setState(() {
      _loading = true;
      _loadError = null;
      _canRetryLoad = false;
      if (!keepActionError) _actionError = null;
    });

    final api = ref.read(apiProvider);
    try {
      // Required order: current policy (for etag), first page of versions, then diff from current to target.
      final policy = await api.getPolicy(widget.tenant);
      if (!mounted || seq != _loadSeq) return;
      final versions = await api.listPolicyVersions(widget.tenant);
      if (!mounted || seq != _loadSeq) return;
      final current = findCurrentPolicyVersion(versions.versions) ?? versions.versions.firstOrNull;
      final currentVersion = current?.version ?? 0;
      final diff = await api.policyDiff(widget.tenant, currentVersion, widget.targetVersion);
      if (!mounted || seq != _loadSeq) return;
      setState(() {
        _etag = policy.etag;
        _diff = diff;
        _loading = false;
      });
    } on ApiException catch (e) {
      if (!mounted || seq != _loadSeq) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        Navigator.of(context).pop();
        return;
      }
      final l = context.l10n;
      final (msg, canRetry) = switch (e.status) {
        410 => (l.policyHistoryErased, false),
        404 => (l.policyHistoryNotKept, false),
        _ => (l.msgError(errorText(e)), true),
      };
      setState(() {
        _loading = false;
        _loadError = msg;
        _canRetryLoad = canRetry;
      });
    } on Object catch (e) {
      if (!mounted || seq != _loadSeq) return;
      setState(() {
        _loading = false;
        _loadError = context.l10n.msgError(errorText(e));
        _canRetryLoad = true;
      });
    }
  }

  Future<void> _restore() async {
    if (_restoring || _loading) return;
    setState(() {
      _restoring = true;
      _actionError = null;
    });
    try {
      final confirmWithin = ref.read(hasPolicyConfirmProvider) && _requireConfirm ? policyConfirmWithinSeconds : 0;
      final created = await ref
          .read(apiProvider)
          .restorePolicy(
            widget.tenant,
            widget.targetVersion,
            note: cleanPolicyNote(_note.text),
            etag: _etag,
            confirmWithin: confirmWithin,
          );
      if (!mounted) return;
      if (confirmWithin > 0) {
        widget.onPendingCreated?.call();
      }
      Navigator.of(context).pop(created);
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        Navigator.of(context).pop();
        return;
      }
      final l = context.l10n;
      if (e.status == 412) {
        setState(() {
          _restoring = false;
          _actionError = l.policyRestoreConflict;
        });
        await _load(keepActionError: true);
        return;
      }
      final msg = switch (e.status) {
        400 => l.policyRestoreInvalid(e.field.isEmpty ? e.message : '${e.field}: ${e.message}'),
        410 => l.policyHistoryErased,
        404 => l.policyHistoryNotKept,
        _ => l.msgError(errorText(e)),
      };
      setState(() {
        _restoring = false;
        _actionError = msg;
        _restoreBlocked = e.status == 410 || e.status == 404;
      });
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _restoring = false;
        _actionError = context.l10n.msgError(errorText(e));
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final hasConfirm = ref.watch(hasPolicyConfirmProvider);
    final hasDifferences = _diff != null && (_diff!.changes.isNotEmpty || _diff!.omitted > 0);
    final canRestore = !_loading && !_restoring && _loadError == null && !_restoreBlocked && hasDifferences;

    Widget content;
    if (_loading) {
      content = Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_actionError != null) _errorBox(context, _actionError!, key: const Key('policy_restore_error')),
          const Padding(
            padding: EdgeInsets.all(24),
            child: Center(child: CircularProgressIndicator()),
          ),
        ],
      );
    } else if (_loadError != null) {
      content = Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_actionError != null) _errorBox(context, _actionError!),
          _errorBox(context, _loadError!, key: const Key('policy_restore_error')),
          if (_canRetryLoad)
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton.tonalIcon(
                key: const Key('policy_restore_retry'),
                onPressed: _load,
                icon: const Icon(Icons.refresh),
                label: Text(l.policyHistoryRetry),
              ),
            ),
        ],
      );
    } else {
      content = Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_actionError != null) _errorBox(context, _actionError!, key: const Key('policy_restore_error')),
          Text(l.policyRestoreWarning, style: Theme.of(context).textTheme.bodyMedium),
          const SizedBox(height: 12),
          PolicyDiffView(diff: _diff!),
          const SizedBox(height: 12),
          TextField(
            key: const Key('policy_restore_note'),
            controller: _note,
            enabled: !_restoring,
            maxLength: maxPolicyNoteLength,
            maxLines: 1,
            inputFormatters: [FilteringTextInputFormatter.singleLineFormatter],
            decoration: InputDecoration(labelText: l.policyHistoryNoteLabel, border: const OutlineInputBorder()),
          ),
          if (hasConfirm) ...[
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('policy_confirm_switch'),
              contentPadding: EdgeInsets.zero,
              title: Text(l.policyConfirmSwitchTitle),
              subtitle: Text(l.policyConfirmSwitchSubtitle),
              value: _requireConfirm,
              onChanged: _restoring ? null : (v) => setState(() => _requireConfirm = v),
            ),
          ],
        ],
      );
    }

    return PopScope(
      canPop: !_restoring,
      child: AlertDialog(
        key: const Key('policy_restore_dialog'),
        insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 24),
        title: Text(l.policyRestoreTitle(widget.targetVersion)),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 560),
          child: SingleChildScrollView(child: content),
        ),
        actions: [
          TextButton(
            key: const Key('policy_restore_cancel'),
            onPressed: _restoring ? null : () => Navigator.of(context).pop(),
            child: Text(l.actionCancel),
          ),
          FilledButton(
            key: const Key('policy_restore_confirm'),
            onPressed: canRestore ? _restore : null,
            child: _restoring
                ? SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2, color: scheme.onPrimary),
                  )
                : Text(l.policyHistoryRestore),
          ),
        ],
      ),
    );
  }

  Widget _errorBox(BuildContext context, String message, {Key? key}) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      key: key,
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(color: scheme.errorContainer, borderRadius: BorderRadius.circular(8)),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.error_outline, size: 18, color: scheme.onErrorContainer),
          const SizedBox(width: 8),
          Expanded(
            child: Text(message, style: TextStyle(color: scheme.onErrorContainer)),
          ),
        ],
      ),
    );
  }
}
