import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../data/flow_search.dart';
import '../data/security_events.dart';
import '../l10n/app_localizations.dart';
import 'common.dart';

/// Display label of a [SecurityKind].
String securityKindLabel(AppLocalizations l, SecurityKind k) => switch (k) {
  SecurityKind.dlp => l.secKindDlp,
  SecurityKind.malware => l.secKindMalware,
  SecurityKind.url => l.secKindUrl,
  SecurityKind.category => l.secKindCategory,
  SecurityKind.safeSearch => l.secKindSafeSearch,
  SecurityKind.saas => l.secKindSaas,
  SecurityKind.inspection => l.secKindInspection,
};

/// Human-readable error message for flow search and count failures.
String flowSearchErrorText(AppLocalizations l, Object error) {
  if (error is ApiException) {
    if (error.status == 422) return l.flowSearchErrorTooSlow;
    if (error.status == 429) return l.flowSearchErrorTooMany;
  }
  return errorText(error);
}

/// Display label of a [FlowPeriodPreset].
String flowPeriodPresetLabel(AppLocalizations l, FlowPeriodPreset preset) => switch (preset) {
  FlowPeriodPreset.hour1 => l.flowPeriodLastHour,
  FlowPeriodPreset.hours24 => l.flowPeriodLast24Hours,
  FlowPeriodPreset.days7 => l.flowPeriodLast7Days,
  FlowPeriodPreset.all => l.flowPeriodAll,
  FlowPeriodPreset.custom => l.flowPeriodCustom,
};

/// Compact outlined dropdown whose selected value always follows [value].
class FlowFilterDropdown<T> extends StatelessWidget {
  const FlowFilterDropdown({
    super.key,
    required this.label,
    required this.value,
    required this.items,
    required this.onChanged,
    this.width = 180,
    this.enabled = true,
    this.dropdownKey,
  });

  final String label;
  final T value;
  final List<({T value, String label})> items;
  final ValueChanged<T> onChanged;
  final double width;
  final bool enabled;
  final Key? dropdownKey;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: width,
      child: InputDecorator(
        decoration: InputDecoration(
          labelText: label,
          border: const OutlineInputBorder(),
          isDense: true,
          enabled: enabled,
          contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
        ),
        child: DropdownButtonHideUnderline(
          child: DropdownButton<T>(
            key: dropdownKey,
            value: value,
            isExpanded: true,
            isDense: true,
            items: [
              for (final item in items)
                DropdownMenuItem<T>(
                  value: item.value,
                  child: Text(item.label, maxLines: 1, overflow: TextOverflow.ellipsis),
                ),
            ],
            onChanged: enabled
                ? (v) {
                    if (v != null) onChanged(v);
                  }
                : null,
          ),
        ),
      ),
    );
  }
}

/// Shared period selector: last hour, last 24 hours, last 7 days, all, and a custom range.
class FlowPeriodMenu extends StatelessWidget {
  const FlowPeriodMenu({
    super.key,
    required this.period,
    required this.now,
    required this.onChanged,
    this.menuKey = const Key('flow_period'),
  });

  final FlowPeriod period;
  final DateTime Function() now;
  final ValueChanged<FlowPeriod> onChanged;
  final Key menuKey;

  Future<void> _pickCustomRange(BuildContext context) async {
    final picked = await showFlowCustomRangeDialog(context, initial: period, now: now());
    if (picked != null && context.mounted) {
      onChanged(picked);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final customStart = period.preset == FlowPeriodPreset.custom ? period.start : null;
    final customEnd = period.preset == FlowPeriodPreset.custom ? period.end : null;
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        FlowFilterDropdown<FlowPeriodPreset>(
          dropdownKey: menuKey,
          label: l.flowPeriod,
          value: period.preset,
          items: [for (final p in FlowPeriodPreset.values) (value: p, label: flowPeriodPresetLabel(l, p))],
          onChanged: (p) {
            if (p == FlowPeriodPreset.custom) {
              _pickCustomRange(context);
            } else {
              onChanged(FlowPeriod.preset(p));
            }
          },
        ),
        if (customStart != null && customEnd != null)
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 320),
            child: ActionChip(
              key: const Key('flow_period_custom_range'),
              avatar: const Icon(Icons.date_range, size: 18),
              label: Text(
                '${formatLocalDateTime(customStart)} – ${formatLocalDateTime(customEnd)}',
                overflow: TextOverflow.ellipsis,
              ),
              onPressed: () => _pickCustomRange(context),
            ),
          ),
      ],
    );
  }
}

/// Dialog for picking a custom local start and end date/time. Start must be before end.
Future<FlowPeriod?> showFlowCustomRangeDialog(
  BuildContext context, {
  required FlowPeriod initial,
  required DateTime now,
}) {
  return showDialog<FlowPeriod>(
    context: context,
    builder: (_) => _CustomRangeDialog(initial: initial, now: now),
  );
}

class _CustomRangeDialog extends StatefulWidget {
  const _CustomRangeDialog({required this.initial, required this.now});

  final FlowPeriod initial;
  final DateTime now;

  @override
  State<_CustomRangeDialog> createState() => _CustomRangeDialogState();
}

class _CustomRangeDialogState extends State<_CustomRangeDialog> {
  late final TextEditingController _fromController;
  late final TextEditingController _toController;

  @override
  void initState() {
    super.initState();
    final DateTime start;
    final DateTime end;
    if (widget.initial.preset == FlowPeriodPreset.custom &&
        widget.initial.start != null &&
        widget.initial.end != null) {
      start = widget.initial.start!.toLocal();
      end = widget.initial.end!.toLocal();
    } else {
      final resolved = widget.initial.resolve(widget.now);
      end = widget.now.toLocal();
      start = (resolved.since ?? widget.now.subtract(const Duration(hours: 24))).toLocal();
    }
    _fromController = TextEditingController(text: formatLocalDateTime(start));
    _toController = TextEditingController(text: formatLocalDateTime(end));
  }

  @override
  void dispose() {
    _fromController.dispose();
    _toController.dispose();
    super.dispose();
  }

  Future<void> _pickDateTime(TextEditingController c) async {
    final current = parseLocalDateTime(c.text) ?? widget.now.toLocal();
    final date = await showDatePicker(
      context: context,
      initialDate: current,
      firstDate: DateTime(2000),
      lastDate: DateTime(2100),
    );
    if (date == null || !mounted) return;
    final time = await showTimePicker(
      context: context,
      initialTime: TimeOfDay(hour: current.hour, minute: current.minute),
    );
    if (time == null || !mounted) return;
    final picked = DateTime(date.year, date.month, date.day, time.hour, time.minute);
    setState(() => c.text = formatLocalDateTime(picked));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final from = parseLocalDateTime(_fromController.text);
    final to = parseLocalDateTime(_toController.text);
    final fromErr = from == null ? l.flowPeriodInvalidDate : null;
    final toErr = to == null
        ? l.flowPeriodInvalidDate
        : (from != null && !from.isBefore(to) ? l.flowPeriodFromBeforeTo : null);
    final validPeriod = from != null && to != null && from.isBefore(to) ? FlowPeriod.custom(from, to) : null;
    return AlertDialog(
      key: const Key('custom_range_dialog'),
      title: Text(l.flowPeriodCustomTitle),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 360),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const Key('custom_range_from'),
                controller: _fromController,
                decoration: InputDecoration(
                  labelText: l.flowPeriodFrom,
                  hintText: l.flowPeriodDateHint,
                  errorText: fromErr,
                  border: const OutlineInputBorder(),
                  isDense: true,
                  suffixIcon: IconButton(
                    key: const Key('custom_range_pick_from'),
                    tooltip: l.flowPeriodPickDateTime,
                    icon: const Icon(Icons.calendar_today, size: 18),
                    onPressed: () => _pickDateTime(_fromController),
                  ),
                ),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('custom_range_to'),
                controller: _toController,
                decoration: InputDecoration(
                  labelText: l.flowPeriodTo,
                  hintText: l.flowPeriodDateHint,
                  errorText: toErr,
                  border: const OutlineInputBorder(),
                  isDense: true,
                  suffixIcon: IconButton(
                    key: const Key('custom_range_pick_to'),
                    tooltip: l.flowPeriodPickDateTime,
                    icon: const Icon(Icons.calendar_today, size: 18),
                    onPressed: () => _pickDateTime(_toController),
                  ),
                ),
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('custom_range_cancel'),
          onPressed: () => Navigator.pop(context),
          child: Text(l.actionCancel),
        ),
        FilledButton(
          key: const Key('custom_range_apply'),
          onPressed: validPeriod != null ? () => Navigator.pop(context, validPeriod) : null,
          child: Text(l.flowPeriodApply),
        ),
      ],
    );
  }
}

/// Shared notices for audited subject searches and in-progress indexing.
class FlowSearchNotices extends StatelessWidget {
  const FlowSearchNotices({super.key, this.audited = false, this.completeFrom});

  final bool audited;
  final DateTime? completeFrom;

  @override
  Widget build(BuildContext context) {
    if (!audited && completeFrom == null) return const SizedBox.shrink();
    final l = context.l10n;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (audited)
          _NoticeBox(key: const Key('flow_audit_notice'), icon: Icons.info_outline, text: l.flowSearchAuditNotice),
        if (completeFrom != null)
          _NoticeBox(
            key: const Key('flow_complete_from_notice'),
            icon: Icons.schedule,
            text: l.flowSearchCompleteFromNotice(formatTime(context, completeFrom)),
          ),
      ],
    );
  }
}

class _NoticeBox extends StatelessWidget {
  const _NoticeBox({super.key, required this.icon, required this.text});

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: scheme.outlineVariant),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 1),
            child: Icon(icon, size: 16, color: scheme.onSurfaceVariant),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(text, style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ),
        ],
      ),
    );
  }
}

/// Single-line error banner shown when a refresh fails while older records stay visible.
class FlowRefreshErrorBanner extends StatelessWidget {
  const FlowRefreshErrorBanner({super.key, required this.error, this.onRetry});

  final Object error;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final msg = flowSearchErrorText(context.l10n, error);
    final scheme = Theme.of(context).colorScheme;
    return Container(
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(color: scheme.errorContainer, borderRadius: BorderRadius.circular(8)),
      child: Row(
        children: [
          Icon(Icons.error_outline, size: 18, color: scheme.onErrorContainer),
          const SizedBox(width: 8),
          Expanded(
            child: Tooltip(
              message: msg,
              child: Text(
                msg,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onErrorContainer),
              ),
            ),
          ),
          if (onRetry != null)
            IconButton(
              key: const Key('flow_refresh_error_retry'),
              tooltip: context.l10n.actionRefresh,
              visualDensity: VisualDensity.compact,
              iconSize: 18,
              color: scheme.onErrorContainer,
              onPressed: onRetry,
              icon: const Icon(Icons.refresh),
            ),
        ],
      ),
    );
  }
}

/// Centered error state shown when the first page fails to load.
class FlowSearchErrorView extends StatelessWidget {
  const FlowSearchErrorView({super.key, required this.error, required this.onRetry});

  final Object error;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.error_outline, color: Theme.of(context).colorScheme.error, size: 40),
            const SizedBox(height: 12),
            SelectableText(flowSearchErrorText(l, error), textAlign: TextAlign.center),
            const SizedBox(height: 12),
            FilledButton.tonalIcon(
              key: const Key('flow_search_retry'),
              onPressed: onRetry,
              icon: const Icon(Icons.refresh),
              label: Text(l.actionRefresh),
            ),
          ],
        ),
      ),
    );
  }
}

/// Footer bar below the table: "Load more" button (with retry on error) or end-of-period note.
class FlowLoadMoreBar extends StatelessWidget {
  const FlowLoadMoreBar({
    super.key,
    required this.hasMore,
    required this.loadingMore,
    required this.hasRecords,
    this.error,
    required this.onLoadMore,
  });

  final bool hasMore;
  final bool loadingMore;
  final bool hasRecords;
  final Object? error;
  final VoidCallback onLoadMore;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    if (hasMore) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (error != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(
                  flowSearchErrorText(l, error!),
                  key: const Key('flow_load_more_error'),
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.error),
                ),
              ),
            OutlinedButton.icon(
              key: const Key('flow_load_more'),
              onPressed: loadingMore ? null : onLoadMore,
              icon: loadingMore
                  ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.expand_more),
              label: Text(l.flowSearchLoadMore),
            ),
          ],
        ),
      );
    }
    if (!hasRecords) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Center(
        child: Text(
          l.flowSearchNoOlder,
          key: const Key('flow_no_older'),
          textAlign: TextAlign.center,
          style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
        ),
      ),
    );
  }
}

/// Horizontally scrollable DataTable suitable for embedding inside a vertical ListView.
class HorizontalTable extends StatelessWidget {
  const HorizontalTable({super.key, required this.columns, required this.rows});

  final List<DataColumn> columns;
  final List<DataRow> rows;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, c) => SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: ConstrainedBox(
        constraints: BoxConstraints(minWidth: c.maxWidth),
        child: DataTable(columns: columns, rows: rows, headingRowHeight: 44),
      ),
    ),
  );
}
