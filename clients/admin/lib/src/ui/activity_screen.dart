import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_models.dart';
import '../api/policy_models.dart';
import '../data/flow_search.dart';
import '../data/flow_stats.dart';
import '../data/providers.dart';
import '../data/security_events.dart';
import '../data/session.dart';
import 'common.dart';
import 'flow_search_widgets.dart';
import 'theme.dart';

/// Refresh period of the Activity screen; null disables the timer (tests).
final activityRefreshProvider = Provider<Duration?>((ref) => const Duration(seconds: 10));

class ActivityScreen extends ConsumerWidget {
  const ActivityScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) => TenantScoped(
    builder: (t) => _ActivityView(key: ValueKey('activity-$t'), tenant: t),
  );
}

class _ActivityView extends ConsumerStatefulWidget {
  const _ActivityView({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<_ActivityView> createState() => _ActivityViewState();
}

class _ActivityViewState extends ConsumerState<_ActivityView> {
  FlowPeriod _period = FlowPeriod.hours24;
  String _verdict = '';
  String _kind = '';
  String _device = '';
  String _user = '';
  String _domain = '';

  FlowFilter _f = const FlowFilter();
  bool _auto = true;
  Timer? _timer;
  Timer? _domainTimer;
  final _domainController = TextEditingController();
  final _localSearchController = TextEditingController();

  late final FlowSearchController _controller = FlowSearchController(
    fetch: (q, {after}) => ref.read(apiProvider).searchFlows(widget.tenant, q, after: after),
    onUnauthorized: () {
      if (mounted) ref.read(sessionProvider.notifier).logout();
    },
  );

  @override
  void initState() {
    super.initState();
    _controller.search(_buildQuery());
    _schedule();
  }

  FlowQuery _buildQuery() {
    final range = _period.resolve(ref.read(clockProvider)());
    return FlowQuery(
      since: range.since,
      until: range.until,
      device: _device,
      user: _user,
      domain: _domain,
      blocked: switch (_verdict) {
        Verdicts.allow => false,
        Verdicts.block => true,
        _ => null,
      },
      kind: _kind,
    );
  }

  void _schedule() {
    _timer?.cancel();
    _timer = null;
    final period = ref.read(activityRefreshProvider);
    if (_auto && period != null) {
      _timer = Timer.periodic(period, (_) {
        if (!mounted) return;
        if (_controller.state.canAutoRefresh) {
          _controller.refresh(_buildQuery());
        }
      });
    }
  }

  void _startSearch() {
    _controller.search(_buildQuery());
  }

  void _refresh() {
    ref.invalidate(devicesProvider(widget.tenant));
    ref.invalidate(usersProvider(widget.tenant));
    _controller.refresh(_buildQuery());
  }

  void _onDomainChanged(String value) {
    setState(() {});
    _domainTimer?.cancel();
    _domainTimer = Timer(const Duration(milliseconds: 500), () {
      if (!mounted) return;
      _applyDomain(_domainController.text);
    });
  }

  void _onDomainSubmitted(String value) {
    _domainTimer?.cancel();
    _applyDomain(value);
  }

  void _clearDomain() {
    _domainTimer?.cancel();
    _domainController.clear();
    _applyDomain('');
  }

  void _applyDomain(String raw) {
    final next = raw.trim();
    if (next == _domain) {
      setState(() {});
      return;
    }
    setState(() => _domain = next);
    _startSearch();
  }

  @override
  void dispose() {
    _timer?.cancel();
    _domainTimer?.cancel();
    _domainController.dispose();
    _localSearchController.dispose();
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final devicesAsync = ref.watch(devicesProvider(widget.tenant));
    final usersAsync = ref.watch(usersProvider(widget.tenant));
    final devices = devicesAsync.value ?? const <AdminDevice>[];
    final users = usersAsync.value ?? const <AdminUser>[];

    final deviceNames = <String, String>{
      for (final d in devices)
        if (d.name.trim().isNotEmpty) d.id: d.name.trim(),
    };

    final seenDeviceIds = <String>{};
    final sortedDevices = [
      for (final d in devices)
        if (seenDeviceIds.add(d.id)) (value: d.id, label: d.name.trim().isNotEmpty ? d.name.trim() : d.id),
    ]..sort((a, b) => a.label.toLowerCase().compareTo(b.label.toLowerCase()));
    final deviceItems = <({String value, String label})>[
      (value: '', label: l.flowsAny),
      ...sortedDevices,
      if (_device.isNotEmpty && !seenDeviceIds.contains(_device)) (value: _device, label: _device),
    ];

    final seenUserIds = <String>{};
    final sortedUsers = [
      for (final u in users)
        if (seenUserIds.add(u.id)) (value: u.id, label: u.email.trim().isNotEmpty ? u.email.trim() : u.id),
    ]..sort((a, b) => a.label.toLowerCase().compareTo(b.label.toLowerCase()));
    final userItems = <({String value, String label})>[
      (value: '', label: l.flowsAny),
      ...sortedUsers,
      if (_user.isNotEmpty && !seenUserIds.contains(_user)) (value: _user, label: _user),
    ];

    final kindItems = <({String value, String label})>[
      (value: '', label: l.flowsKindAnyEvent),
      (value: FlowKinds.any, label: l.flowsKindSecurityEvents),
      for (final k in SecurityKind.values) (value: k.wire, label: securityKindLabel(l, k)),
    ];

    final layerOptions = ['', ...Layers.all, if (_f.layer.isNotEmpty && !Layers.all.contains(_f.layer)) _f.layer];
    const baseWhere = ['device', 'device-mesh', 'edge', 'cloud', 'isolation'];
    final whereOptions = ['', ...baseWhere, if (_f.where.isNotEmpty && !baseWhere.contains(_f.where)) _f.where];

    return PageFrame(
      title: l.navActivity,
      actions: [
        FilterChip(
          key: const Key('auto_refresh'),
          label: Text(l.flowsAutoRefresh),
          selected: _auto,
          onSelected: (v) {
            setState(() => _auto = v);
            _schedule();
          },
        ),
        IconButton(
          key: const Key('activity_refresh'),
          tooltip: l.actionRefresh,
          onPressed: _refresh,
          icon: const Icon(Icons.refresh),
        ),
      ],
      child: ListenableBuilder(
        listenable: _controller,
        builder: (context, _) {
          final state = _controller.state;
          final shown = filterFlows(state.records, _f);
          return ListView(
            padding: const EdgeInsets.only(top: 8, bottom: 16), // top: room for the field labels
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.start,
                children: [
                  FlowPeriodMenu(
                    period: _period,
                    now: ref.read(clockProvider),
                    onChanged: (p) {
                      setState(() => _period = p);
                      _startSearch();
                    },
                  ),
                  FlowFilterDropdown<String>(
                    dropdownKey: const Key('activity_verdict'),
                    width: 150,
                    label: l.flowsVerdict,
                    value: _verdict,
                    items: [
                      (value: '', label: l.flowsAny),
                      (value: Verdicts.allow, label: l.verdictAllow),
                      (value: Verdicts.block, label: l.verdictBlock),
                    ],
                    onChanged: (v) {
                      setState(() => _verdict = v);
                      _startSearch();
                    },
                  ),
                  FlowFilterDropdown<String>(
                    dropdownKey: const Key('activity_kind'),
                    width: 180,
                    label: l.flowsSecurityEvent,
                    value: _kind,
                    items: kindItems,
                    onChanged: (v) {
                      setState(() => _kind = v);
                      _startSearch();
                    },
                  ),
                  FlowFilterDropdown<String>(
                    dropdownKey: const Key('activity_device'),
                    width: 180,
                    label: l.flowsDevice,
                    value: _device,
                    items: deviceItems,
                    enabled: !devicesAsync.hasError,
                    onChanged: (v) {
                      setState(() => _device = v);
                      _startSearch();
                    },
                  ),
                  FlowFilterDropdown<String>(
                    dropdownKey: const Key('activity_user'),
                    width: 200,
                    label: l.flowsUser,
                    value: _user,
                    items: userItems,
                    enabled: !usersAsync.hasError,
                    onChanged: (v) {
                      setState(() => _user = v);
                      _startSearch();
                    },
                  ),
                  SizedBox(
                    width: 220,
                    child: TextField(
                      key: const Key('activity_domain'),
                      controller: _domainController,
                      decoration: InputDecoration(
                        labelText: l.flowsDomain,
                        helperText: l.flowsDomainHelp,
                        border: const OutlineInputBorder(),
                        isDense: true,
                        suffixIcon: _domainController.text.isNotEmpty
                            ? IconButton(
                                key: const Key('activity_domain_clear'),
                                tooltip: l.actionClear,
                                icon: const Icon(Icons.clear, size: 18),
                                onPressed: _clearDomain,
                              )
                            : null,
                      ),
                      onChanged: _onDomainChanged,
                      onSubmitted: _onDomainSubmitted,
                    ),
                  ),
                ],
              ),
              FlowSearchNotices(audited: _device.isNotEmpty || _user.isNotEmpty, completeFrom: state.completeFrom),
              const SizedBox(height: 12),
              Text(
                l.flowsFilterLoaded,
                key: const Key('activity_local_filter_title'),
                style: Theme.of(context).textTheme.labelMedium
                    ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  FlowFilterDropdown<String>(
                    dropdownKey: const Key('flows_layer'),
                    width: 160,
                    label: l.flowsLayer,
                    value: _f.layer,
                    items: [for (final o in layerOptions) (value: o, label: o.isEmpty ? l.flowsAny : o)],
                    onChanged: (v) => setState(() => _f = _f.copyWith(layer: v)),
                  ),
                  FlowFilterDropdown<String>(
                    dropdownKey: const Key('flows_where'),
                    width: 150,
                    label: l.flowsWhere,
                    value: _f.where,
                    items: [for (final o in whereOptions) (value: o, label: o.isEmpty ? l.flowsAny : o)],
                    onChanged: (v) => setState(() => _f = _f.copyWith(where: v)),
                  ),
                  FilterChip(
                    key: const Key('filter_ips_alerts'),
                    avatar: const Icon(Icons.shield_outlined, size: 18),
                    label: Text(l.flowsIpsAlerts),
                    selected: _f.layer == 'ips',
                    onSelected: (v) => setState(() => _f = _f.copyWith(layer: v ? 'ips' : '')),
                  ),
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 300),
                    child: TextField(
                      key: const Key('flows_search'),
                      controller: _localSearchController,
                      decoration: InputDecoration(
                        labelText: l.flowsSearch,
                        prefixIcon: const Icon(Icons.search),
                        border: const OutlineInputBorder(),
                        isDense: true,
                      ),
                      onChanged: (s) => setState(() => _f = _f.copyWith(text: s.trim())),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              if (!state.hasLoaded && state.loading)
                const Padding(
                  padding: EdgeInsets.all(48),
                  child: Center(child: CircularProgressIndicator()),
                )
              else if (!state.hasLoaded && state.error != null)
                FlowSearchErrorView(key: const Key('flow_search_error'), error: state.error!, onRetry: _refresh)
              else ...[
                if (state.error != null)
                  FlowRefreshErrorBanner(key: const Key('flow_refresh_error'), error: state.error!, onRetry: _refresh),
                const SizedBox(height: 4),
                Text(
                  l.flowsShown(shown.length, state.records.length),
                  key: const Key('activity_shown_count'),
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                if (shown.isEmpty)
                  EmptyState(text: l.emptyNothingHere, icon: Icons.list_alt)
                else
                  HorizontalTable(
                    columns: [
                      DataColumn(label: Text(l.flowsTime)),
                      DataColumn(label: Text(l.flowsVerdict)),
                      DataColumn(label: Text(l.flowsLayer)),
                      DataColumn(label: Text(l.flowsRule)),
                      DataColumn(label: Text(l.flowsDestination)),
                      DataColumn(label: Text(l.flowsApp)),
                      DataColumn(label: Text(l.flowsWhere)),
                      DataColumn(label: Text(l.flowsExit)),
                      DataColumn(label: Text(l.flowsDevice)),
                      DataColumn(label: Text(l.flowsBytes), numeric: true),
                    ],
                    rows: [for (final r in shown) _row(context, r, deviceNames)],
                  ),
                FlowLoadMoreBar(
                  hasMore: state.hasMore,
                  loadingMore: state.loadingMore,
                  hasRecords: state.records.isNotEmpty,
                  error: state.loadMoreError,
                  onLoadMore: _controller.loadMore,
                ),
              ],
            ],
          );
        },
      ),
    );
  }

  String _ipsSeverityLabel(BuildContext context, int severity) {
    final l = context.l10n;
    return switch (severity) {
      1 => l.ipsSeverityHigh,
      2 => l.ipsSeverityMedium,
      3 => l.ipsSeverityLow,
      _ => l.ipsSeverityLevel(severity),
    };
  }

  Color _ipsSeverityColor(BuildContext context, int severity) => switch (severity) {
    1 => context.verdicts.block,
    2 => context.verdicts.ask,
    3 => Theme.of(context).colorScheme.secondary,
    _ => Theme.of(context).colorScheme.outline,
  };

  Widget _exitCell(BuildContext context, FlowRecord r) {
    final text = switch (r.egress) {
      '' => '',
      ForwardingKinds.edge => context.l10n.forwardingExitEdge,
      final v => v,
    };
    final child = Text(text);
    return r.forwardRule.isEmpty ? child : Tooltip(message: r.forwardRule, child: child);
  }

  Widget _deviceCell(FlowRecord r, Map<String, String> deviceNames) {
    final name = deviceNames[r.deviceId];
    if (name != null) {
      return Tooltip(message: r.deviceId, child: Text(name));
    }
    return Text(r.deviceId);
  }

  DataRow _row(BuildContext context, FlowRecord r, Map<String, String> deviceNames) {
    final f = r.flow;
    final isIps = r.decision.layer == 'ips';
    final alert = r.alert;
    final dst = [
      if (f.domain.isNotEmpty) f.domain,
      '${f.dstIp.contains(':') ? '[${f.dstIp}]' : f.dstIp}:${f.dstPort}',
    ].join(' ');
    return DataRow(
      cells: [
        DataCell(Text(formatTime(context, r.start))),
        DataCell(
          StatusChip(label: actionLabel(context, r.decision.action), color: verdictColor(context, r.decision.action)),
        ),
        DataCell(
          isIps
              ? Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(Icons.shield, size: 16, color: _ipsSeverityColor(context, alert?.severity ?? 0)),
                    const SizedBox(width: 4),
                    Text(r.decision.layer),
                  ],
                )
              : Text(r.decision.layer),
        ),
        DataCell(
          isIps && alert != null
              ? Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    StatusChip(
                      label: _ipsSeverityLabel(context, alert.severity),
                      color: _ipsSeverityColor(context, alert.severity),
                    ),
                    const SizedBox(width: 8),
                    ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 320),
                      child: Tooltip(
                        message: [
                          if (alert.signature.isNotEmpty) alert.signature,
                          if (alert.category.isNotEmpty) alert.category,
                          if (r.decision.ruleId.isNotEmpty) r.decision.ruleId,
                        ].join(' · '),
                        child: Text(
                          alert.signature.isNotEmpty ? alert.signature : r.decision.ruleId,
                          overflow: TextOverflow.ellipsis,
                          maxLines: 1,
                        ),
                      ),
                    ),
                  ],
                )
              : Text(r.decision.ruleId),
        ),
        DataCell(Text('${f.protocol.toUpperCase()} $dst')),
        DataCell(Text(f.app)),
        DataCell(Text(r.where)),
        DataCell(_exitCell(context, r)),
        DataCell(_deviceCell(r, deviceNames)),
        DataCell(Text('${r.bytesOut}/${r.bytesIn}')),
      ],
    );
  }
}
