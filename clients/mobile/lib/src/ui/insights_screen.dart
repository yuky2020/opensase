import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart' show DateFormat;
import 'package:material_ui/material_ui.dart';

import '../data/core_state.dart';
import '../data/insights.dart';
import '../data/insights_store.dart';
import '../l10n/app_localizations.dart';
import 'charts.dart';
import 'common.dart';
import 'stats_screen.dart';
import 'theme.dart';

/// Memoized aggregation feeding [InsightsScreen] so no heavy work runs inside `build()`.
final insightsReportProvider = Provider<InsightsReport>((ref) {
  final history = ref.watch(insightsHistoryProvider);
  final period = ref.watch(insightsPeriodProvider);
  final clock = ref.watch(insightsClockProvider);
  final localOffset = ref.watch(insightsLocalOffsetProvider);
  final flows = ref.watch(coreProvider.select((s) => s.flows));
  final stats = ref.watch(coreProvider.select((s) => s.stats));
  return buildInsightsReport(
    history: history,
    recentFlows: flows,
    appStats: stats,
    period: period,
    now: clock(),
    maxRecentFlows: CoreNotifier.maxFlows,
    localOffset: localOffset,
  );
});

/// On-device traffic and security insights with an Overview tab and the per-app Apps tab.
class InsightsScreen extends ConsumerWidget {
  const InsightsScreen({super.key, required this.onOpenApp});

  final void Function(String pkg) onOpenApp;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final textScale = MediaQuery.textScalerOf(context).scale(1.0);
    final tabHeight = textScale > 1.3 ? 46.0 * textScale.clamp(1.0, 1.5) : null;
    return DefaultTabController(
      length: 2,
      child: Scaffold(
        appBar: AppBar(
          title: Text(l.navInsights),
          bottom: TabBar(
            tabs: [
              Tab(key: const Key('insights_tab_overview'), height: tabHeight, text: l.insightsTabOverview),
              Tab(key: const Key('insights_tab_apps'), height: tabHeight, text: l.navApps),
            ],
          ),
        ),
        body: TabBarView(
          children: [
            const _InsightsOverviewTab(),
            ContentWidth(child: StatsScreen(onOpenApp: onOpenApp)),
          ],
        ),
      ),
    );
  }
}

class _InsightsOverviewTab extends ConsumerWidget {
  const _InsightsOverviewTab();

  Future<void> _confirmClear(BuildContext context, WidgetRef ref) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(l.insightsClearConfirmTitle),
        content: Text(l.insightsClearConfirmBody),
        actions: [
          TextButton(
            key: const Key('insights_clear_cancel'),
            onPressed: () => Navigator.pop(dialogContext, false),
            child: Text(l.actionCancel),
          ),
          FilledButton(
            key: const Key('insights_clear_confirm'),
            onPressed: () => Navigator.pop(dialogContext, true),
            child: Text(l.insightsClearData),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    await ref.read(insightsHistoryProvider.notifier).clear();
    if (!context.mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(l.insightsCleared)));
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final report = ref.watch(insightsReportProvider);
    final period = ref.watch(insightsPeriodProvider);
    final locale = Localizations.localeOf(context).toLanguageTag();
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final verdicts = context.verdicts;
    final textScale = MediaQuery.textScalerOf(context).scale(1.0);

    return ContentWidth(
      maxWidth: 1200,
      child: LayoutBuilder(
        builder: (context, constraints) {
          final innerWidth = constraints.maxWidth - 32;
          final summaryCols = innerWidth >= 920 && textScale < 1.5
              ? 4
              : (innerWidth >= 560 || (innerWidth >= 320 && textScale < 1.35) ? 2 : 1);
          final timeSeriesCols = innerWidth >= 720 && textScale < 1.75 ? 2 : 1;
          final rankingCols = innerWidth >= 1020 && textScale < 1.4
              ? 3
              : (innerWidth >= 720 && textScale < 1.75 ? 2 : 1);

          final partialCaption = report.isPartialHistory
              ? (period == InsightsPeriod.last24Hours
                    ? l.insightsPartialHistory(report.coveredSlots, report.slots.length)
                    : l.insightsPartialDays(report.coveredSlots, report.slots.length))
              : null;

          final coverageText = _formatRecentCoverage(l, report.recentCoverage, locale);

          return RefreshIndicator(
            onRefresh: () => ref.read(coreProvider.notifier).refreshAll(),
            child: ListView(
              key: const Key('insights_overview_list'),
              padding: const EdgeInsets.all(16),
              children: [
                SizedBox(
                  width: double.infinity,
                  child: Wrap(
                    spacing: 12,
                    runSpacing: 8,
                    alignment: WrapAlignment.spaceBetween,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      SegmentedButton<InsightsPeriod>(
                        key: const Key('insights_period_selector'),
                        showSelectedIcon: false,
                        style: const ButtonStyle(visualDensity: VisualDensity.compact),
                        segments: [
                          ButtonSegment(
                            value: InsightsPeriod.last24Hours,
                            label: Text(l.insightsPeriod24h, maxLines: 1, overflow: TextOverflow.ellipsis),
                          ),
                          ButtonSegment(
                            value: InsightsPeriod.last7Days,
                            label: Text(l.insightsPeriod7d, maxLines: 1, overflow: TextOverflow.ellipsis),
                          ),
                        ],
                        selected: {period},
                        onSelectionChanged: (s) => ref.read(insightsPeriodProvider.notifier).set(s.first),
                      ),
                      OutlinedButton.icon(
                        key: const Key('insights_clear_data'),
                        onPressed: () => _confirmClear(context, ref),
                        icon: const Icon(Icons.delete_outline, size: 18),
                        label: Text(l.insightsClearData),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Padding(
                      padding: const EdgeInsets.only(top: 2),
                      child: Icon(Icons.shield_outlined, size: 16, color: scheme.onSurfaceVariant),
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        l.insightsPrivacyNote,
                        key: const Key('insights_privacy_note'),
                        style: theme.textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                _ResponsiveGrid(
                  columns: summaryCols,
                  spacing: 12,
                  equalHeight: true,
                  children: [
                    _SummaryCard(
                      key: const Key('insights_summary_received'),
                      icon: Icons.south_west,
                      iconColor: scheme.primary,
                      label: l.insightsSummaryReceived,
                      value: Fmt.bytes(report.totalBytesIn),
                    ),
                    _SummaryCard(
                      key: const Key('insights_summary_sent'),
                      icon: Icons.north_east,
                      iconColor: scheme.tertiary,
                      label: l.insightsSummarySent,
                      value: Fmt.bytes(report.totalBytesOut),
                    ),
                    _SummaryCard(
                      key: const Key('insights_summary_connections'),
                      icon: Icons.hub_outlined,
                      iconColor: scheme.secondary,
                      label: l.insightsSummaryConnections,
                      value: '${report.totalConnections}',
                    ),
                    _SummaryCard(
                      key: const Key('insights_summary_blocked'),
                      icon: Icons.block,
                      iconColor: verdicts.block,
                      label: l.insightsSummaryBlocked,
                      value: '${report.totalBlocked}',
                      valueColor: report.totalBlocked > 0 ? verdicts.block : null,
                      subtitle: l.insightsBlockedPercent(_formatPercent(report.blockedPercent)),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                _ResponsiveGrid(
                  columns: timeSeriesCols,
                  spacing: 12,
                  children: [
                    _buildTrafficCard(context, l, report, period, locale, scheme, partialCaption),
                    _buildConnectionsCard(context, l, report, period, locale, verdicts, partialCaption),
                  ],
                ),
                if (coverageText != null) ...[
                  const SizedBox(height: 16),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Padding(
                        padding: const EdgeInsets.only(top: 2),
                        child: Icon(Icons.schedule, size: 16, color: scheme.onSurfaceVariant),
                      ),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          coverageText,
                          key: const Key('insights_recent_coverage'),
                          style: theme.textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
                        ),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 12),
                _ResponsiveGrid(
                  columns: rankingCols,
                  spacing: 12,
                  children: [
                    _buildTopSitesCard(l, report, period, scheme),
                    _buildMostBlockedSitesCard(l, report, period, verdicts),
                    _buildTopAppsCard(context, ref, l, report, scheme),
                  ],
                ),
                const SizedBox(height: 12),
                _buildWhyBlockedCard(context, l, report, period, scheme, verdicts),
              ],
            ),
          );
        },
      ),
    );
  }

  Widget _buildTrafficCard(
    BuildContext context,
    AppLocalizations l,
    InsightsReport report,
    InsightsPeriod period,
    String locale,
    ColorScheme scheme,
    String? subtitle,
  ) {
    final points = [
      for (final slot in report.slots)
        TimeSeriesBarPoint(
          axisLabel: _formatSlotAxis(slot.localTime, period, locale),
          primary: slot.bytesIn.toDouble(),
          secondary: slot.bytesOut.toDouble(),
          hasData: slot.hasData,
          tooltip: slot.hasData
              ? l.insightsTrafficTooltip(
                  _formatSlotTooltip(slot.localTime, period, locale),
                  Fmt.bytes(slot.bytesIn),
                  Fmt.bytes(slot.bytesOut),
                )
              : l.insightsNoDataTooltip(_formatSlotTooltip(slot.localTime, period, locale)),
        ),
    ];

    return _ChartCard(
      key: const Key('insights_card_traffic'),
      title: l.insightsTrafficOverTime,
      subtitle: subtitle,
      child: !report.hasTrafficData
          ? EmptyState(l.insightsEmptyTraffic)
          : TimeSeriesBarChart(
              points: points,
              style: TimeSeriesBarStyle.grouped,
              primaryColor: scheme.primary,
              secondaryColor: scheme.tertiary,
              primaryLabel: l.appDetailIn,
              secondaryLabel: l.appDetailOut,
              formatAxisValue: (v) => Fmt.bytes(v.round()),
              isBytes: true,
              animationKey: period,
              semanticsLabel: l.insightsSemanticsTraffic(
                Fmt.bytes(report.totalBytesIn),
                Fmt.bytes(report.totalBytesOut),
                report.coveredSlots,
              ),
            ),
    );
  }

  Widget _buildConnectionsCard(
    BuildContext context,
    AppLocalizations l,
    InsightsReport report,
    InsightsPeriod period,
    String locale,
    VerdictColors verdicts,
    String? subtitle,
  ) {
    final points = [
      for (final slot in report.slots)
        TimeSeriesBarPoint(
          axisLabel: _formatSlotAxis(slot.localTime, period, locale),
          primary: slot.allowed.toDouble(),
          secondary: slot.blocked.toDouble(),
          hasData: slot.hasData,
          tooltip: slot.hasData
              ? l.insightsConnectionsTooltip(
                  _formatSlotTooltip(slot.localTime, period, locale),
                  slot.allowed,
                  slot.blocked,
                )
              : l.insightsNoDataTooltip(_formatSlotTooltip(slot.localTime, period, locale)),
        ),
    ];

    return _ChartCard(
      key: const Key('insights_card_connections'),
      title: l.insightsConnectionsOverTime,
      subtitle: subtitle,
      child: !report.hasConnectionsData
          ? EmptyState(l.insightsEmptyConnections)
          : TimeSeriesBarChart(
              points: points,
              style: TimeSeriesBarStyle.stacked,
              primaryColor: verdicts.allow,
              secondaryColor: verdicts.block,
              primaryLabel: l.verdictAllow,
              secondaryLabel: l.verdictBlock,
              formatAxisValue: _formatCountAxis,
              animationKey: period,
              semanticsLabel: l.insightsSemanticsConnections(
                report.totalAllowed,
                report.totalBlocked,
                report.coveredSlots,
              ),
            ),
    );
  }

  Widget _buildTopSitesCard(
    AppLocalizations l,
    InsightsReport report,
    InsightsPeriod period,
    ColorScheme scheme,
  ) {
    final items = [
      for (final s in report.topSites)
        () {
          final name = s.isUnknown ? l.insightsUnknownDestination : s.host;
          return HorizontalBarItem(
            label: name,
            value: s.totalBytes.toDouble(),
            valueText: Fmt.bytes(s.totalBytes),
            tooltip: l.insightsTrafficBreakdown(name, Fmt.bytes(s.bytesIn), Fmt.bytes(s.bytesOut)),
          );
        }(),
    ];

    return _ChartCard(
      key: const Key('insights_card_top_sites'),
      title: l.insightsTopSites,
      child: items.isEmpty
          ? EmptyState(l.insightsEmptySites)
          : HorizontalBarChart(
              items: items,
              barColor: scheme.primary,
              animationKey: period,
              semanticsLabel: l.insightsSemanticsTopSites(
                items.length,
                items.first.label,
                items.first.valueText,
              ),
            ),
    );
  }

  Widget _buildMostBlockedSitesCard(
    AppLocalizations l,
    InsightsReport report,
    InsightsPeriod period,
    VerdictColors verdicts,
  ) {
    final items = [
      for (final s in report.mostBlockedSites)
        () {
          final name = s.isUnknown ? l.insightsUnknownDestination : s.host;
          return HorizontalBarItem(
            label: name,
            value: s.blocked.toDouble(),
            valueText: '${s.blocked}',
            tooltip: l.insightsBlockedSiteTooltip(name, s.blocked),
          );
        }(),
    ];

    return _ChartCard(
      key: const Key('insights_card_most_blocked'),
      title: l.insightsMostBlockedSites,
      child: items.isEmpty
          ? EmptyState(l.insightsEmptyBlockedSites)
          : HorizontalBarChart(
              items: items,
              barColor: verdicts.block,
              animationKey: period,
              semanticsLabel: l.insightsSemanticsMostBlocked(
                items.length,
                items.first.label,
                report.mostBlockedSites.first.blocked,
              ),
            ),
    );
  }

  Widget _buildTopAppsCard(
    BuildContext context,
    WidgetRef ref,
    AppLocalizations l,
    InsightsReport report,
    ColorScheme scheme,
  ) {
    final items = [
      for (final a in report.topApps)
        () {
          final name = appLabel(ref, context, a.app);
          return HorizontalBarItem(
            label: name,
            value: a.totalBytes.toDouble(),
            valueText: Fmt.bytes(a.totalBytes),
            tooltip: l.insightsTrafficBreakdown(name, Fmt.bytes(a.bytesIn), Fmt.bytes(a.bytesOut)),
            leading: AppIcon(a.app, size: 24),
          );
        }(),
    ];

    return _ChartCard(
      key: const Key('insights_card_top_apps'),
      title: l.insightsTopApps,
      subtitle: l.insightsTopAppsSubtitle,
      child: items.isEmpty
          ? EmptyState(l.insightsEmptyApps)
          : HorizontalBarChart(
              items: items,
              barColor: scheme.secondary,
              semanticsLabel: l.insightsSemanticsTopApps(
                items.length,
                items.first.label,
                items.first.valueText,
              ),
            ),
    );
  }

  Widget _buildWhyBlockedCard(
    BuildContext context,
    AppLocalizations l,
    InsightsReport report,
    InsightsPeriod period,
    ColorScheme scheme,
    VerdictColors verdicts,
  ) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final total = report.totalBlockedInRecent;
    final slices = [
      for (final s in report.blockReasons)
        () {
          final label = _reasonLabel(l, s.reason);
          final pct = total > 0 ? _formatPercent((s.count * 100.0) / total) : '0%';
          return DonutSlice(
            label: label,
            count: s.count,
            color: _reasonColor(s.reason, scheme, verdicts, isDark: isDark),
            legendText: l.insightsReasonLegend(label, s.count, pct),
          );
        }(),
    ];

    return _ChartCard(
      key: const Key('insights_card_why_blocked'),
      title: l.insightsWhyBlocked,
      child: slices.isEmpty
          ? EmptyState(l.insightsEmptyWhyBlocked)
          : DonutChart(
              slices: slices,
              centerTotalText: '$total',
              centerSubtitle: l.insightsBlockedTotalLabel,
              animationKey: period,
              semanticsLabel: l.insightsSemanticsWhyBlocked(
                total,
                slices.map((s) => s.legendText).join(', '),
              ),
            ),
    );
  }

  static String _reasonLabel(AppLocalizations l, BlockReason reason) => switch (reason) {
    BlockReason.firewallRules => l.insightsReasonFirewall,
    BlockReason.dns => l.insightsReasonDns,
    BlockReason.web => l.insightsReasonWeb,
    BlockReason.app => l.insightsReasonApp,
    BlockReason.other => l.insightsReasonOther,
  };

  static Color _reasonColor(
    BlockReason reason,
    ColorScheme scheme,
    VerdictColors verdicts, {
    required bool isDark,
  }) => switch (reason) {
    BlockReason.firewallRules => verdicts.block,
    BlockReason.dns => verdicts.ask,
    BlockReason.web => scheme.primary,
    BlockReason.app => isDark ? scheme.secondary : verdicts.quantumSafe,
    BlockReason.other => scheme.outline,
  };

  static String _formatPercent(double pct) {
    if (pct <= 0) return '0%';
    if (pct < 10) return '${pct.toStringAsFixed(1)}%';
    return '${pct.round()}%';
  }

  static String _formatCountAxis(double v) {
    final n = v.round();
    if (n >= 1000000) return '${(n / 1000000).toStringAsFixed(1)}M';
    if (n >= 1000) return '${(n / 1000).toStringAsFixed(n >= 10000 ? 0 : 1)}k';
    return '$n';
  }

  static String _formatSlotAxis(DateTime localWall, InsightsPeriod period, String locale) {
    if (period == InsightsPeriod.last24Hours) {
      return '${localWall.hour.toString().padLeft(2, '0')}:00';
    }
    try {
      return DateFormat.E(locale).format(localWall);
    } catch (_) {
      return DateFormat.E().format(localWall);
    }
  }

  static String _formatSlotTooltip(DateTime localWall, InsightsPeriod period, String locale) {
    if (period == InsightsPeriod.last24Hours) {
      final start = '${localWall.hour.toString().padLeft(2, '0')}:00';
      final end = '${((localWall.hour + 1) % 24).toString().padLeft(2, '0')}:00';
      return '$start – $end';
    }
    try {
      return DateFormat.MMMEd(locale).format(localWall);
    } catch (_) {
      return DateFormat.MMMEd().format(localWall);
    }
  }

  static String? _formatRecentCoverage(AppLocalizations l, RecentFlowsCoverage coverage, String locale) {
    if (coverage.flowCount <= 0 || coverage.earliestLocal == null || coverage.latestLocal == null) {
      return null;
    }
    final earliest = coverage.earliestLocal!;
    final latest = coverage.latestLocal!;
    final sameDay = earliest.year == latest.year && earliest.month == latest.month && earliest.day == latest.day;
    final from = _formatCoverageStamp(earliest, locale, sameDay: sameDay);
    final to = _formatCoverageStamp(latest, locale, sameDay: sameDay);
    return coverage.bufferFull
        ? l.insightsRecentCoverageBufferFull(coverage.flowCount, from, to)
        : l.insightsRecentCoverage(coverage.flowCount, from, to);
  }

  static String _formatCoverageStamp(DateTime wall, String locale, {required bool sameDay}) {
    try {
      return sameDay ? DateFormat.Hm(locale).format(wall) : DateFormat.MMMd(locale).add_Hm().format(wall);
    } catch (_) {
      return sameDay ? DateFormat.Hm().format(wall) : DateFormat.MMMd().add_Hm().format(wall);
    }
  }
}

class _SummaryCard extends StatelessWidget {
  const _SummaryCard({
    super.key,
    required this.icon,
    required this.iconColor,
    required this.label,
    required this.value,
    this.valueColor,
    this.subtitle,
  });

  final IconData icon;
  final Color iconColor;
  final String label;
  final String value;
  final Color? valueColor;
  final String? subtitle;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(icon, size: 18, color: iconColor),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    label,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium?.copyWith(color: scheme.onSurfaceVariant),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              value,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: theme.textTheme.titleLarge?.copyWith(
                color: valueColor ?? scheme.onSurface,
                fontWeight: FontWeight.w600,
              ),
            ),
            if (subtitle != null) ...[
              const SizedBox(height: 2),
              Text(
                subtitle!,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: theme.textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _ChartCard extends StatelessWidget {
  const _ChartCard({super.key, required this.title, this.subtitle, required this.child});

  final String title;
  final String? subtitle;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: theme.textTheme.titleMedium),
            if (subtitle != null) ...[
              const SizedBox(height: 2),
              Text(
                subtitle!,
                style: theme.textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
              ),
            ],
            const SizedBox(height: 12),
            child,
          ],
        ),
      ),
    );
  }
}

/// Arranges [children] in rows of [columns] equal-width slots without fixed aspect ratios,
/// so tall text at large text scales never overflows.
class _ResponsiveGrid extends StatelessWidget {
  const _ResponsiveGrid({
    required this.columns,
    required this.spacing,
    this.equalHeight = false,
    required this.children,
  });

  final int columns;
  final double spacing;
  final bool equalHeight;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    if (columns <= 1) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (var i = 0; i < children.length; i++) ...[
            if (i > 0) SizedBox(height: spacing),
            children[i],
          ],
        ],
      );
    }

    final rows = <Widget>[];
    for (var i = 0; i < children.length; i += columns) {
      if (rows.isNotEmpty) rows.add(SizedBox(height: spacing));
      final rowChildren = <Widget>[];
      for (var c = 0; c < columns; c++) {
        if (c > 0) rowChildren.add(SizedBox(width: spacing));
        final idx = i + c;
        rowChildren.add(Expanded(child: idx < children.length ? children[idx] : const SizedBox.shrink()));
      }
      final row = Row(
        crossAxisAlignment: equalHeight ? CrossAxisAlignment.stretch : CrossAxisAlignment.start,
        children: rowChildren,
      );
      rows.add(equalHeight ? IntrinsicHeight(child: row) : row);
    }
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: rows);
  }
}
