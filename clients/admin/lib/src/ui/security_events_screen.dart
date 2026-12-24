import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_models.dart';
import '../data/flow_search.dart';
import '../data/providers.dart';
import '../data/security_events.dart';
import '../data/session.dart';
import 'common.dart';
import 'flow_search_widgets.dart';
import 'theme.dart';

export 'flow_search_widgets.dart' show securityKindLabel;

/// Security events (issue #26, ADR-0070): DLP, malware, URL rule, category, SafeSearch, SaaS and
/// inspection events of the tenant, backed by server-side search and counts.
class SecurityEventsScreen extends ConsumerWidget {
  const SecurityEventsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) => TenantScoped(
    builder: (tenant) => _SecurityEventsView(key: ValueKey('security-events-$tenant'), tenant: tenant),
  );
}

class _SecurityEventsView extends ConsumerStatefulWidget {
  const _SecurityEventsView({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<_SecurityEventsView> createState() => _SecurityEventsViewState();
}

class _SecurityEventsViewState extends ConsumerState<_SecurityEventsView> {
  FlowPeriod _period = FlowPeriod.days7;
  SecurityKind? _kind;
  late ({DateTime? since, DateTime? until}) _range;

  late final FlowSearchController _searchController = FlowSearchController(
    fetch: (q, {after}) => ref.read(apiProvider).searchFlows(widget.tenant, q, after: after),
    onUnauthorized: () {
      if (mounted) ref.read(sessionProvider.notifier).logout();
    },
  );

  late final FlowCountsController _countsController = FlowCountsController(
    fetch: (q) => ref.read(apiProvider).countFlows(widget.tenant, q),
    onUnauthorized: () {
      if (mounted) ref.read(sessionProvider.notifier).logout();
    },
  );

  late final Listenable _combined = Listenable.merge([_searchController, _countsController]);

  @override
  void initState() {
    super.initState();
    _loadAll();
  }

  FlowQuery _countsQuery() => FlowQuery(since: _range.since, until: _range.until);

  FlowQuery _searchQuery() => FlowQuery(since: _range.since, until: _range.until, kind: _kind?.wire ?? FlowKinds.any);

  void _loadAll() {
    _range = _period.resolve(ref.read(clockProvider)());
    _countsController.load(_countsQuery());
    _searchController.search(_searchQuery());
  }

  void _selectKind(SecurityKind? kind) {
    setState(() => _kind = kind);
    _searchController.search(_searchQuery());
  }

  void _refresh() {
    _range = _period.resolve(ref.read(clockProvider)());
    _countsController.refresh(_countsQuery());
    _searchController.refresh(_searchQuery());
  }

  @override
  void dispose() {
    _searchController.dispose();
    _countsController.dispose();
    super.dispose();
  }

  DataRow _row(BuildContext context, FlowRecord r) {
    final l = context.l10n;
    final k = securityKind(r);
    return DataRow(
      cells: [
        DataCell(Text(formatTime(context, r.start))),
        DataCell(Text(k == null ? '' : securityKindLabel(l, k))),
        DataCell(SelectableText(r.decision.ruleId, style: const TextStyle(fontFamily: 'monospace'))),
        DataCell(Text(r.flow.domain.isEmpty ? r.flow.dstIp : r.flow.domain)),
        DataCell(Text(r.deviceId.length > 8 ? r.deviceId.substring(0, 8) : r.deviceId)),
        DataCell(
          r.decision.action == 'block'
              ? StatusChip(label: l.statusBlocked, color: context.verdicts.block)
              : StatusChip(label: l.secLogged, color: Theme.of(context).colorScheme.outline),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    return PageFrame(
      title: l.navSecurityEvents,
      subtitle: l.secEventsHelp,
      actions: [
        IconButton(
          key: const Key('sec_refresh'),
          tooltip: l.actionRefresh,
          onPressed: _refresh,
          icon: const Icon(Icons.refresh),
        ),
      ],
      child: ListenableBuilder(
        listenable: _combined,
        builder: (context, _) {
          final search = _searchController.state;
          final countsState = _countsController.state;
          final counts = countsState.counts;
          final completeFrom = search.completeFrom ?? counts?.completeFrom;
          final refreshError = search.error ?? countsState.error;

          return ListView(
            padding: const EdgeInsets.only(top: 8, bottom: 16), // top: room for the field labels
            children: [
              FlowPeriodMenu(
                period: _period,
                now: ref.read(clockProvider),
                onChanged: (p) {
                  setState(() => _period = p);
                  _loadAll();
                },
              ),
              FlowSearchNotices(completeFrom: completeFrom),
              if (counts != null) ...[
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    ChoiceChip(
                      key: const Key('sec_all'),
                      label: Text(l.secAll(counts.totalSecurityEvents)),
                      selected: _kind == null,
                      onSelected: (_) => _selectKind(null),
                    ),
                    for (final k in SecurityKind.values)
                      if ((counts.kinds[k.wire] ?? 0) > 0 || _kind == k)
                        ChoiceChip(
                          key: Key('sec_${k.name}'),
                          label: Text('${securityKindLabel(l, k)} · ${counts.kinds[k.wire] ?? 0}'),
                          selected: _kind == k,
                          onSelected: (_) => _selectKind(_kind == k ? null : k),
                        ),
                  ],
                ),
              ],
              const SizedBox(height: 12),
              if (!search.hasLoaded && search.loading)
                const Padding(
                  padding: EdgeInsets.all(48),
                  child: Center(child: CircularProgressIndicator()),
                )
              else if (!search.hasLoaded && search.error != null)
                FlowSearchErrorView(key: const Key('flow_search_error'), error: search.error!, onRetry: _refresh)
              else ...[
                if (refreshError != null)
                  FlowRefreshErrorBanner(key: const Key('flow_refresh_error'), error: refreshError, onRetry: _refresh),
                if (search.records.isEmpty)
                  EmptyState(text: l.secEmpty, icon: Icons.shield_outlined)
                else
                  HorizontalTable(
                    columns: [
                      DataColumn(label: Text(l.fieldTime)),
                      DataColumn(label: Text(l.secFieldKind)),
                      DataColumn(label: Text(l.secFieldRule)),
                      DataColumn(label: Text(l.secFieldHost)),
                      DataColumn(label: Text(l.secFieldDevice)),
                      DataColumn(label: Text(l.fieldResult)),
                    ],
                    rows: [for (final r in search.records) _row(context, r)],
                  ),
                FlowLoadMoreBar(
                  hasMore: search.hasMore,
                  loadingMore: search.loadingMore,
                  hasRecords: search.records.isNotEmpty,
                  error: search.loadMoreError,
                  onLoadMore: _searchController.loadMore,
                ),
              ],
            ],
          );
        },
      ),
    );
  }
}
