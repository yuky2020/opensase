import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/parsers.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';
import 'fields_dialog.dart';
import 'theme.dart';

/// Connectors of the tenant (ADR-0013).
class ConnectorsScreen extends ConsumerWidget {
  const ConnectorsScreen({super.key});

  Future<void> _create(BuildContext context, WidgetRef ref, String tenant) async {
    final l = context.l10n;
    final v = await showFieldsDialog(
      context,
      title: l.connectorsCreate,
      fields: [
        FieldSpec('name', l.fieldName, validator: (s) => s.isEmpty ? l.fieldRequired : null),
        FieldSpec('group', l.fieldGroup, initial: 'default', hint: l.connectorsGroupHint),
      ],
    );
    if (v == null || !context.mounted) return;
    final created = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).createConnector(tenant, AdminConnectorRequest(name: v['name']!, group: v['group']!)),
    );
    if (created == null || !context.mounted) return;
    ref.invalidate(connectorsProvider(tenant));
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: Text(l.connectorsCreated(created.connector.name)),
        content: SizedBox(
          width: 440,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(l.provShownOnce, style: TextStyle(color: Theme.of(ctx).colorScheme.error)),
              const SizedBox(height: 12),
              OneTimeSecret(secret: created.provisioningKey),
              const SizedBox(height: 8),
              Text(l.connectorsKeyHelp),
            ],
          ),
        ),
        actions: [FilledButton(onPressed: () => Navigator.pop(ctx), child: Text(l.actionClose))],
      ),
    );
  }

  Future<void> _revoke(BuildContext context, WidgetRef ref, String tenant, AdminConnector c) async {
    final l = context.l10n;
    if (!await confirmRevoke(context, name: c.name.isEmpty ? c.id : c.name, body: l.revokeConfirmConnector)) return;
    if (!context.mounted) return;
    await runAction(context, ref, () => ref.read(apiProvider).revokeConnector(tenant, c.id));
    ref.invalidate(connectorsProvider(tenant));
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final now = ref.watch(clockProvider)();
    return TenantScoped(
      builder: (tenant) => PageFrame(
        title: l.navConnectors,
        actions: [
          IconButton(
            tooltip: l.actionRefresh,
            onPressed: () => ref.invalidate(connectorsProvider(tenant)),
            icon: const Icon(Icons.refresh),
          ),
          FilledButton.icon(
            key: const Key('connector_create'),
            onPressed: () => _create(context, ref, tenant),
            icon: const Icon(Icons.add),
            label: Text(l.connectorsCreate),
          ),
        ],
        child: AsyncBody(
          value: ref.watch(connectorsProvider(tenant)),
          onRetry: () => ref.invalidate(connectorsProvider(tenant)),
          builder: (list) => list.isEmpty
              ? EmptyState(text: l.emptyNothingHere, icon: Icons.hub_outlined)
              : ScrollTable(
                  columns: [
                    DataColumn(label: Text(l.fieldName)),
                    DataColumn(label: Text(l.fieldGroup)),
                    DataColumn(label: Text(l.fieldLastSeen)),
                    DataColumn(label: Text(l.fieldStatus)),
                    DataColumn(label: Text(l.fieldId)),
                    const DataColumn(label: SizedBox.shrink()),
                  ],
                  rows: [
                    for (final c in list)
                      DataRow(
                        cells: [
                          DataCell(Text(c.name)),
                          DataCell(Text(c.group)),
                          DataCell(Text(formatTime(context, c.lastSeen))),
                          DataCell(
                            c.revoked
                                ? StatusChip(label: l.statusRevoked, color: context.verdicts.block)
                                : c.isOnline(now)
                                ? StatusChip(label: l.statusOnline, color: context.verdicts.allow)
                                : StatusChip(label: l.statusOffline, color: Theme.of(context).colorScheme.outline),
                          ),
                          DataCell(SelectableText(c.id)),
                          DataCell(
                            c.revoked
                                ? const SizedBox.shrink()
                                : TextButton(
                                    key: Key('revoke_${c.id}'),
                                    onPressed: () => _revoke(context, ref, tenant, c),
                                    child: Text(l.actionRevoke),
                                  ),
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

/// Enrolled devices (Clients) of the tenant.
class DevicesScreen extends ConsumerWidget {
  const DevicesScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) => TenantScoped(
    builder: (tenant) => _DevicesView(key: ValueKey('devices-$tenant'), tenant: tenant),
  );
}

class _DevicesView extends ConsumerStatefulWidget {
  const _DevicesView({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<_DevicesView> createState() => _DevicesViewState();
}

class _DevicesViewState extends ConsumerState<_DevicesView> {
  final _search = TextEditingController();

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  Future<void> _revoke(BuildContext context, AdminDevice d) async {
    final l = context.l10n;
    if (!await confirmRevoke(context, name: d.name.isEmpty ? d.id : d.name, body: l.revokeConfirmDevice)) return;
    if (!context.mounted) return;
    await runAction(context, ref, () => ref.read(apiProvider).revokeDevice(widget.tenant, d.id));
    ref.invalidate(devicesProvider(widget.tenant));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tenant = widget.tenant;
    return PageFrame(
      title: l.navDevices,
      actions: [
        IconButton(
          tooltip: l.actionRefresh,
          onPressed: () => ref.invalidate(devicesProvider(tenant)),
          icon: const Icon(Icons.refresh),
        ),
      ],
      child: AsyncBody(
        value: ref.watch(devicesProvider(tenant)),
        onRetry: () => ref.invalidate(devicesProvider(tenant)),
        builder: (list) => list.isEmpty
            ? EmptyState(text: l.emptyNothingHere, icon: Icons.phone_android)
            : PagedTable<AdminDevice>(
                keyPrefix: 'devices',
                searchController: _search,
                items: list,
                matches: (d, q) =>
                    d.name.toLowerCase().contains(q) ||
                    d.userId.toLowerCase().contains(q) ||
                    d.platform.toLowerCase().contains(q) ||
                    d.id.toLowerCase().contains(q),
                columns: [
                  DataColumn(label: Text(l.fieldName)),
                  DataColumn(label: Text(l.fieldUser)),
                  DataColumn(label: Text(l.fieldPlatform)),
                  DataColumn(label: Text(l.fieldCreated)),
                  DataColumn(label: Text(l.fieldPosture)),
                  DataColumn(label: Text(l.fieldStatus)),
                  DataColumn(label: Text(l.fieldId)),
                  const DataColumn(label: SizedBox.shrink()),
                ],
                buildRow: (d) => DataRow(
                  cells: [
                    DataCell(Text(d.name)),
                    DataCell(Text(d.userId)),
                    DataCell(Text(d.platform)),
                    DataCell(Text(formatTime(context, d.createdAt))),
                    DataCell(_DevicePostureChip(tenant: tenant, device: d)),
                    DataCell(revokedChip(context, d.revoked)),
                    DataCell(SelectableText(d.id)),
                    DataCell(
                      d.revoked
                          ? const SizedBox.shrink()
                          : TextButton(onPressed: () => _revoke(context, d), child: Text(l.actionRevoke)),
                    ),
                  ],
                ),
              ),
      ),
    );
  }
}

void _showDevicePostureDialog(BuildContext context, AdminDevice device, DevicePosture posture) {
  final l = context.l10n;
  String boolLabel(bool? b) => b == null ? l.postureUnknown : (b ? l.yes : l.no);

  Widget row(String label, String value) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 4),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 140,
          child: Text(label, style: const TextStyle(fontWeight: FontWeight.w600)),
        ),
        Expanded(child: SelectableText(value)),
      ],
    ),
  );

  showDialog<void>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(l.postureDialogTitle),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              row(l.fieldName, device.name.isEmpty ? device.id : device.name),
              row(l.postureOs, posture.os.isEmpty ? l.postureUnknown : posture.os),
              row(l.postureOsVersion, posture.osVersion.isEmpty ? l.postureUnknown : posture.osVersion),
              row(l.postureClientVersion, posture.clientVersion.isEmpty ? l.postureUnknown : posture.clientVersion),
              row(l.postureDiskEncrypted, boolLabel(posture.diskEncrypted)),
              row(l.postureScreenLock, boolLabel(posture.screenLock)),
              row(l.postureFirewall, boolLabel(posture.firewall)),
              row(l.postureManaged, boolLabel(posture.managed)),
              row(l.postureBootTime, formatTime(ctx, posture.bootTime)),
              row(l.postureCollectedAt, formatTime(ctx, posture.collectedAt)),
              row(l.postureReportedAt, formatTime(ctx, posture.reportedAt)),
              const Divider(height: 16),
              Text(l.postureFailingChecks, style: const TextStyle(fontWeight: FontWeight.w600)),
              const SizedBox(height: 4),
              if (posture.failing.isEmpty)
                Text(l.postureNone, style: TextStyle(color: ctx.verdicts.allow))
              else
                for (final f in posture.failing)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 2),
                    child: Text('• $f', style: TextStyle(color: ctx.verdicts.block)),
                  ),
            ],
          ),
        ),
      ),
      actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: Text(l.actionClose))],
    ),
  );
}

class _DevicePostureChip extends ConsumerWidget {
  const _DevicePostureChip({required this.tenant, required this.device});

  final String tenant;
  final AdminDevice device;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final async = ref.watch(devicePostureProvider((tenant, device.id)));
    return async.when(
      loading: () => const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)),
      error: (e, _) {
        if (e is ApiException && e.status == 401) {
          WidgetsBinding.instance.addPostFrameCallback((_) => ref.read(sessionProvider.notifier).logout());
        }
        return Tooltip(message: l.msgError(errorText(e)), child: const Icon(Icons.error_outline, size: 16));
      },
      data: (posture) {
        if (posture == null) {
          return StatusChip(
            key: ValueKey('posture_chip_${device.id}'),
            label: l.postureNoReport,
            color: Theme.of(context).colorScheme.outline,
          );
        }
        final color = posture.isCompliant ? context.verdicts.allow : context.verdicts.block;
        final label = posture.isCompliant ? l.postureCompliant : l.postureChecksFailing(posture.failing.length);
        return InkWell(
          key: ValueKey('posture_chip_${device.id}'),
          borderRadius: BorderRadius.circular(8),
          onTap: () => _showDevicePostureDialog(context, device, posture),
          child: StatusChip(label: label, color: color),
        );
      },
    );
  }
}

/// Edges registered with the Control Plane (global, not per tenant).
class EdgesScreen extends ConsumerWidget {
  const EdgesScreen({super.key});

  Future<void> _create(BuildContext context, WidgetRef ref) async {
    final l = context.l10n;
    final v = await showFieldsDialog(
      context,
      title: l.edgesCreate,
      description: l.edgesCreateHelp,
      fields: [
        FieldSpec('id', l.fieldId, hint: 'edge-eu-south-1', validator: (s) => validId(s) ? null : l.fieldInvalidId),
        FieldSpec(
          'tenant',
          l.edgesFieldTenant,
          helper: l.edgesFieldTenantHelp,
          validator: (s) => s.isEmpty || validId(s) ? null : l.fieldInvalidId,
        ),
      ],
    );
    if (v == null || !context.mounted) return;
    await runAction(context, ref, () => ref.read(apiProvider).createEdge(v['id']!, tenantId: v['tenant'] ?? ''));
    ref.invalidate(edgesProvider);
  }

  Future<void> _revoke(BuildContext context, WidgetRef ref, AdminEdge e) async {
    if (!await confirmRevoke(context, name: e.id, body: context.l10n.revokeConfirmEdge)) return;
    if (!context.mounted) return;
    await runAction(context, ref, () => ref.read(apiProvider).revokeEdge(e.id));
    ref.invalidate(edgesProvider);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    return PageFrame(
      title: l.navEdges,
      actions: [
        IconButton(
          tooltip: l.actionRefresh,
          onPressed: () => ref.invalidate(edgesProvider),
          icon: const Icon(Icons.refresh),
        ),
        FilledButton.icon(
          onPressed: () => _create(context, ref),
          icon: const Icon(Icons.add),
          label: Text(l.edgesCreate),
        ),
      ],
      child: AsyncBody(
        value: ref.watch(edgesProvider),
        onRetry: () => ref.invalidate(edgesProvider),
        builder: (list) => list.isEmpty
            ? EmptyState(text: l.emptyNothingHere, icon: Icons.cell_tower)
            : ScrollTable(
                columns: [
                  DataColumn(label: Text(l.fieldId)),
                  DataColumn(label: Text(l.edgesFieldTenant)),
                  DataColumn(label: Text(l.fieldCreated)),
                  DataColumn(label: Text(l.fieldStatus)),
                  const DataColumn(label: SizedBox.shrink()),
                ],
                rows: [
                  for (final e in list)
                    DataRow(
                      cells: [
                        DataCell(SelectableText(e.id)),
                        DataCell(Text(e.tenantId.isEmpty ? l.edgesPublic : e.tenantId)),
                        DataCell(Text(formatTime(context, e.createdAt))),
                        DataCell(revokedChip(context, e.revoked)),
                        DataCell(
                          e.revoked
                              ? const SizedBox.shrink()
                              : TextButton(onPressed: () => _revoke(context, ref, e), child: Text(l.actionRevoke)),
                        ),
                      ],
                    ),
                ],
              ),
      ),
    );
  }
}

/// Isolation nodes (ADR-0059): deployment-owned hosts that run the remote browser sessions of
/// the isolate outcome. Super-admin only.
class IsolationNodesScreen extends ConsumerWidget {
  const IsolationNodesScreen({super.key});

  Future<void> _create(BuildContext context, WidgetRef ref) async {
    final l = context.l10n;
    final v = await showFieldsDialog(
      context,
      title: l.isoNodesCreate,
      description: l.isoNodesCreateHelp,
      fields: [
        FieldSpec('name', l.fieldName, validator: (s) => s.trim().isEmpty || s.length > 64 ? l.fieldRequired : null),
        FieldSpec(
          'edges',
          l.isoNodesFieldEdges,
          hint: 'edge-eu-south-1, edge-eu-west-1',
          helper: l.isoNodesFieldEdgesHelp,
          validator: (s) {
            final ids = _ids(s);
            return ids.isEmpty ? l.fieldRequired : (ids.every(validId) ? null : l.fieldInvalidId);
          },
        ),
      ],
    );
    if (v == null || !context.mounted) return;
    final created = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).createIsolationNode(v['name']!, _ids(v['edges']!)),
    );
    if (created == null || !context.mounted) return;
    ref.invalidate(isolationNodesProvider);
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: Text(l.isoNodesCreated(created.node.name)),
        content: SizedBox(
          width: 440,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(l.provShownOnce, style: TextStyle(color: Theme.of(ctx).colorScheme.error)),
              const SizedBox(height: 12),
              OneTimeSecret(secret: created.provisioningKey),
              const SizedBox(height: 8),
              Text(l.isoNodesKeyHelp),
            ],
          ),
        ),
        actions: [FilledButton(onPressed: () => Navigator.pop(ctx), child: Text(l.actionClose))],
      ),
    );
  }

  static List<String> _ids(String s) => [
    for (final x in s.split(RegExp(r'[,\s]+')))
      if (x.trim().isNotEmpty) x.trim(),
  ];

  Future<void> _revoke(BuildContext context, WidgetRef ref, AdminIsolationNode n) async {
    final l = context.l10n;
    if (!await confirmRevoke(context, name: n.name.isEmpty ? n.id : n.name, body: l.revokeConfirmIsolationNode)) {
      return;
    }
    if (!context.mounted) return;
    await runAction(context, ref, () => ref.read(apiProvider).revokeIsolationNode(n.id));
    ref.invalidate(isolationNodesProvider);
  }

  /// Edges that some active node should serve but that no node is connected to.
  static List<String> _uncovered(List<AdminIsolationNode> nodes) {
    final assigned = <String>{
      for (final n in nodes)
        if (!n.revoked) ...n.edges,
    };
    final connected = <String>{
      for (final n in nodes)
        if (!n.revoked) ...n.edgesConnected,
    };
    return [...assigned.difference(connected)]..sort();
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final now = ref.watch(clockProvider)();
    final scheme = Theme.of(context).colorScheme;
    return PageFrame(
      title: l.navIsolationNodes,
      actions: [
        IconButton(
          tooltip: l.actionRefresh,
          onPressed: () => ref.invalidate(isolationNodesProvider),
          icon: const Icon(Icons.refresh),
        ),
        FilledButton.icon(
          key: const Key('isolation_node_create'),
          onPressed: () => _create(context, ref),
          icon: const Icon(Icons.add),
          label: Text(l.isoNodesCreate),
        ),
      ],
      child: AsyncBody(
        value: ref.watch(isolationNodesProvider),
        onRetry: () => ref.invalidate(isolationNodesProvider),
        builder: (list) {
          if (list.isEmpty) return EmptyState(text: l.isoNodesEmpty, icon: Icons.web_asset_off_outlined);
          final uncovered = _uncovered(list);
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final e in uncovered)
                Container(
                  key: Key('isolation_uncovered_$e'),
                  margin: const EdgeInsets.only(bottom: 8),
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(color: scheme.errorContainer, borderRadius: BorderRadius.circular(12)),
                  child: Text(l.isoNodesEdgeUncovered(e), style: TextStyle(color: scheme.onErrorContainer)),
                ),
              Expanded(
                child: ScrollTable(
                  columns: [
                    DataColumn(label: Text(l.fieldName)),
                    DataColumn(label: Text(l.fieldStatus)),
                    DataColumn(label: Text(l.isoNodesEdgesConnected)),
                    DataColumn(label: Text(l.isoNodesSessions)),
                    DataColumn(label: Text(l.isoNodesVersions)),
                    DataColumn(label: Text(l.fieldLastSeen)),
                    const DataColumn(label: SizedBox.shrink()),
                  ],
                  rows: [
                    for (final n in list)
                      DataRow(
                        cells: [
                          DataCell(Text(n.name.isEmpty ? n.id : n.name)),
                          DataCell(
                            n.revoked
                                ? StatusChip(label: l.statusRevoked, color: context.verdicts.block)
                                : !n.enrolled
                                ? StatusChip(label: l.isoNodesNotEnrolled, color: scheme.outline)
                                : n.isOnline(now)
                                ? StatusChip(label: l.statusOnline, color: context.verdicts.allow)
                                : StatusChip(label: l.statusOffline, color: scheme.outline),
                          ),
                          DataCell(Text('${n.edgesConnected.length}/${n.edges.length}')),
                          DataCell(Text('${n.inUse}/${n.slots}')),
                          DataCell(
                            Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Text(
                                  [
                                    if (n.version.isNotEmpty) n.version,
                                    if (n.chromiumVersion.isNotEmpty) 'Chromium ${n.chromiumVersion}',
                                  ].join(' · '),
                                ),
                                if (n.chromiumOutdated(now)) ...[
                                  const SizedBox(width: 6),
                                  Tooltip(
                                    message: l.isoNodesChromiumOld,
                                    child: Icon(
                                      Icons.warning_amber,
                                      key: Key('isolation_chromium_old_${n.id}'),
                                      size: 18,
                                      color: scheme.error,
                                    ),
                                  ),
                                ],
                              ],
                            ),
                          ),
                          DataCell(Text(formatTime(context, n.lastSeen))),
                          DataCell(
                            n.revoked
                                ? const SizedBox.shrink()
                                : TextButton(
                                    key: Key('revoke_${n.id}'),
                                    onPressed: () => _revoke(context, ref, n),
                                    child: Text(l.actionRevoke),
                                  ),
                          ),
                        ],
                      ),
                  ],
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}
