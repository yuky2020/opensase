import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/parsers.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';
import 'device_updates.dart';
import 'fields_dialog.dart';
import 'theme.dart';

/// Return status chip for an expired device, Connector or isolation node (ADR-0074).
Widget? _returnStatusChip(
  BuildContext context, {
  required bool revoked,
  required bool waitsForReturn,
  required DateTime? returnAskedAt,
  required DateTime? readmittedUntil,
}) {
  if (revoked) return null;
  final l = context.l10n;
  final scheme = Theme.of(context).colorScheme;
  if (waitsForReturn) {
    return Tooltip(
      message: l.returnWaitingHelp(formatTime(context, returnAskedAt)),
      child: StatusChip(label: l.returnWaiting, color: scheme.error),
    );
  }
  if (readmittedUntil != null) {
    return Tooltip(
      message: l.returnReadmittedHelp(formatTime(context, readmittedUntil)),
      child: StatusChip(label: l.returnReadmitted, color: scheme.outline),
    );
  }
  return null;
}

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

  Future<void> _readmit(BuildContext context, WidgetRef ref, String tenant, AdminConnector c) async {
    if (!await confirmReadmit(context, name: c.name.isEmpty ? c.id : c.name)) return;
    if (!context.mounted) return;
    final ok = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).readmitConnector(tenant, c.id);
      return true;
    });
    if (ok != true || !context.mounted) return;
    showSnack(context, context.l10n.readmitDone);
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
                                : _returnStatusChip(
                                        context,
                                        revoked: c.revoked,
                                        waitsForReturn: c.waitsForReturn,
                                        returnAskedAt: c.returnAskedAt,
                                        readmittedUntil: c.readmittedUntil,
                                      ) ??
                                      StatusChip(label: l.statusOffline, color: Theme.of(context).colorScheme.outline),
                          ),
                          DataCell(SelectableText(c.id)),
                          DataCell(
                            c.revoked
                                ? const SizedBox.shrink()
                                : Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      if (c.waitsForReturn)
                                        TextButton(
                                          key: Key('readmit_${c.id}'),
                                          onPressed: () => _readmit(context, ref, tenant, c),
                                          child: Text(l.actionReadmit),
                                        ),
                                      TextButton(
                                        key: Key('revoke_${c.id}'),
                                        onPressed: () => _revoke(context, ref, tenant, c),
                                        child: Text(l.actionRevoke),
                                      ),
                                    ],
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

class _DevicesViewState extends ConsumerState<_DevicesView> with WidgetsBindingObserver {
  final _search = TextEditingController();
  Set<String> _selectedIds = <String>{};
  bool _onlyNotUpToDate = false;
  bool _openingDialog = false;
  Timer? _timer;
  bool _visible = true;
  bool _tickersEnabled = true;
  bool _hasOpenRequest = false;

  @override
  void initState() {
    super.initState();
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    _visible = lifecycle == null || _isVisible(lifecycle);
    WidgetsBinding.instance.addObserver(this);
    _search.addListener(_onSearchChanged);
  }

  void _onSearchChanged() => setState(() {});

  // An unfocused browser window is "inactive" but can still be on screen.
  static bool _isVisible(AppLifecycleState s) => s == AppLifecycleState.resumed || s == AppLifecycleState.inactive;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _tickersEnabled = TickerMode.valuesOf(context).enabled;
    _syncTimer();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final nowVisible = _isVisible(state);
    if (nowVisible == _visible) return;
    _visible = nowVisible;
    _syncTimer();
  }

  void _syncTimer() {
    final period = ref.read(deviceUpdatesRefreshPeriodProvider);
    final shouldRun = mounted && _visible && _tickersEnabled && _hasOpenRequest && period != null;
    if (!shouldRun) {
      _timer?.cancel();
      _timer = null;
      return;
    }
    if (_timer != null && _timer!.isActive) return;
    _timer = Timer.periodic(period, (_) {
      if (!mounted) return;
      ref.invalidate(deviceUpdatesProvider(widget.tenant));
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _timer = null;
    WidgetsBinding.instance.removeObserver(this);
    _search.removeListener(_onSearchChanged);
    _search.dispose();
    super.dispose();
  }

  void _refreshAll() {
    ref.invalidate(devicesProvider(widget.tenant));
    ref.invalidate(deviceUpdatesProvider(widget.tenant));
  }

  static bool _matchesDevice(AdminDevice d, String q, Map<String, ClientUpdateDevice>? updatesById) {
    if (d.name.toLowerCase().contains(q) ||
        d.userId.toLowerCase().contains(q) ||
        d.platform.toLowerCase().contains(q) ||
        d.id.toLowerCase().contains(q)) {
      return true;
    }
    final version = updatesById?[d.id]?.clientVersion ?? '';
    return version.isNotEmpty && version.toLowerCase().contains(q);
  }

  Future<void> _revoke(BuildContext context, AdminDevice d) async {
    final l = context.l10n;
    if (!await confirmRevoke(context, name: d.name.isEmpty ? d.id : d.name, body: l.revokeConfirmDevice)) return;
    if (!context.mounted) return;
    await runAction(context, ref, () => ref.read(apiProvider).revokeDevice(widget.tenant, d.id));
    _refreshAll();
  }

  Future<void> _readmit(BuildContext context, AdminDevice d) async {
    if (!await confirmReadmit(context, name: d.name.isEmpty ? d.id : d.name)) return;
    if (!context.mounted) return;
    final ok = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).readmitDevice(widget.tenant, d.id);
      return true;
    });
    if (ok != true || !context.mounted) return;
    showSnack(context, context.l10n.readmitDone);
    _refreshAll();
  }

  Future<void> _requestUpdates(
    BuildContext context,
    List<AdminDevice> devices,
    Map<String, ClientUpdateDevice> updatesById,
    Set<String> selectedIds,
  ) async {
    final ids = [
      for (final d in devices)
        if (selectedIds.contains(d.id)) d.id,
    ];
    if (ids.isEmpty) return;
    final byHandCount = countUpdatesByHand(ids, updatesById);

    setState(() => _openingDialog = true);
    var effectiveVersion = '';
    try {
      final settings = await ref.read(apiProvider).getClientUpdates(widget.tenant);
      effectiveVersion = settings.effectiveVersion;
    } on ApiException catch (e) {
      if (e.status == 401) {
        if (context.mounted) {
          showSnack(context, context.l10n.msgSessionExpired);
          ref.read(sessionProvider.notifier).logout();
        }
        return;
      }
      // Fall back to empty so the admin can still type a target version.
    } on Object {
      // Leave effectiveVersion empty.
    } finally {
      if (mounted) setState(() => _openingDialog = false);
    }
    if (!context.mounted) return;

    final result = await showDialog<ClientUpdateRequestResult>(
      context: context,
      barrierDismissible: false,
      builder: (_) => RequestClientUpdatesDialog(
        tenant: widget.tenant,
        deviceIds: ids,
        byHandCount: byHandCount,
        effectiveVersion: effectiveVersion,
      ),
    );
    if (result == null || !context.mounted) return;
    setState(() => _selectedIds = <String>{});
    showSnack(context, context.l10n.deviceUpdatesResult(result.requested.length, result.upToDate.length));
    _refreshAll();
  }

  Future<void> _cancelUpdate(BuildContext context, AdminDevice d, PendingClientUpdate req) async {
    final ok = await confirmCancelClientUpdate(context, deviceName: d.name.isEmpty ? d.id : d.name);
    if (!ok || !context.mounted) return;
    final done = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).cancelClientUpdate(widget.tenant, req.id);
      return true;
    });
    if (done != true || !context.mounted) return;
    showSnack(context, context.l10n.deviceUpdateCancelled);
    ref.invalidate(deviceUpdatesProvider(widget.tenant));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tenant = widget.tenant;
    final devicesAsync = ref.watch(devicesProvider(tenant));
    final updatesAsync = ref.watch(deviceUpdatesProvider(tenant));
    if (updatesAsync.hasError) {
      final err = updatesAsync.error;
      if (err is ApiException && err.status == 401) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) ref.read(sessionProvider.notifier).logout();
        });
      }
    }
    final updatesById = updatesAsync.value;
    final hasOpen = hasOpenClientUpdateRequest(updatesById);
    if (hasOpen != _hasOpenRequest) {
      _hasOpenRequest = hasOpen;
      _syncTimer();
    }

    final identity = ref.watch(identityProvider).value;
    final isAdmin = identity != null && (identity.isSuper || identity.tenantRole == 'admin');
    final updatesAvailable = updatesById != null;
    final canRequestUpdates = isAdmin && updatesAvailable;

    final devicesList = devicesAsync.value;
    final effectiveSelected = devicesList != null && updatesAvailable
        ? pruneSelectedDeviceIds(_selectedIds, devicesList, updatesById)
        : const <String>{};
    if (devicesList != null && updatesAvailable && effectiveSelected.length != _selectedIds.length) {
      _selectedIds = effectiveSelected;
    }
    final selectedCount = effectiveSelected.length;

    return PageFrame(
      title: l.navDevices,
      actions: [
        if (canRequestUpdates)
          FilledButton.icon(
            key: const Key('devices_update_selected'),
            onPressed: selectedCount > 0 && !_openingDialog && devicesList != null
                ? () => _requestUpdates(context, devicesList, updatesById, effectiveSelected)
                : null,
            icon: const Icon(Icons.download),
            label: Text(l.deviceUpdatesUpdateSelected(selectedCount)),
          ),
        IconButton(
          key: const Key('devices_refresh'),
          tooltip: l.actionRefresh,
          onPressed: _refreshAll,
          icon: const Icon(Icons.refresh),
        ),
      ],
      child: AsyncBody(
        value: devicesAsync,
        onRetry: _refreshAll,
        builder: (list) {
          if (list.isEmpty) {
            return EmptyState(text: l.emptyNothingHere, icon: Icons.phone_android);
          }
          final query = _search.text.trim().toLowerCase();
          final filteredByChip = _onlyNotUpToDate && updatesAvailable
              ? [
                  for (final d in list)
                    if (isDeviceSelectable(d, updatesById)) d,
                ]
              : list;
          final shownSelectableIds = <String>[
            for (final d in filteredByChip)
              if ((query.isEmpty || _matchesDevice(d, query, updatesById)) && isDeviceSelectable(d, updatesById)) d.id,
          ];
          return PagedTable<AdminDevice>(
            keyPrefix: 'devices',
            searchController: _search,
            items: filteredByChip,
            matches: (d, q) => _matchesDevice(d, q, updatesById),
            toolbar: [
              if (updatesAvailable)
                FilterChip(
                  key: const Key('devices_filter_not_up_to_date'),
                  label: Text(l.deviceUpdatesFilterNotUpToDate),
                  selected: _onlyNotUpToDate,
                  onSelected: (v) => setState(() => _onlyNotUpToDate = v),
                ),
              if (canRequestUpdates)
                TextButton(
                  key: const Key('devices_select_all_shown'),
                  onPressed: shownSelectableIds.isEmpty
                      ? null
                      : () => setState(() {
                          _selectedIds = {..._selectedIds, ...shownSelectableIds};
                        }),
                  child: Text(l.deviceUpdatesSelectAllShown),
                ),
              if (canRequestUpdates && selectedCount > 0)
                TextButton(
                  key: const Key('devices_clear_selection'),
                  onPressed: () => setState(() => _selectedIds = <String>{}),
                  child: Text(l.deviceUpdatesClearSelection),
                ),
            ],
            columns: [
              if (canRequestUpdates) const DataColumn(label: SizedBox.shrink()),
              DataColumn(label: Text(l.fieldName)),
              DataColumn(label: Text(l.fieldUser)),
              DataColumn(label: Text(l.fieldPlatform)),
              DataColumn(label: Text(l.fieldVersion)),
              DataColumn(label: Text(l.fieldUpdate)),
              DataColumn(label: Text(l.fieldCreated)),
              DataColumn(label: Text(l.fieldPosture)),
              DataColumn(label: Text(l.fieldDeviceKey)),
              DataColumn(label: Text(l.fieldStatus)),
              DataColumn(label: Text(l.fieldId)),
              const DataColumn(label: SizedBox.shrink()),
            ],
            buildRow: (d) {
              final update = updatesById?[d.id];
              final selectable = isDeviceSelectable(d, updatesById);
              final versionText = d.revoked || update == null || update.clientVersion.isEmpty
                  ? '—'
                  : update.clientVersion;
              final req = update?.request;
              return DataRow(
                cells: [
                  if (canRequestUpdates)
                    DataCell(
                      selectable
                          ? Checkbox(
                              key: Key('device_select_${d.id}'),
                              value: effectiveSelected.contains(d.id),
                              onChanged: (v) => setState(() {
                                final next = Set<String>.of(_selectedIds);
                                if (v == true) {
                                  next.add(d.id);
                                } else {
                                  next.remove(d.id);
                                }
                                _selectedIds = next;
                              }),
                            )
                          : const SizedBox.shrink(),
                    ),
                  DataCell(Text(d.name)),
                  DataCell(Text(d.userId)),
                  DataCell(Text(d.platform)),
                  DataCell(Text(versionText, key: Key('device_version_${d.id}'))),
                  DataCell(DeviceUpdateChip(deviceId: d.id, revoked: d.revoked, update: update)),
                  DataCell(Text(formatTime(context, d.createdAt))),
                  DataCell(_DevicePostureChip(tenant: tenant, device: d)),
                  DataCell(_DeviceKeyChip(device: d)),
                  DataCell(
                    _returnStatusChip(
                          context,
                          revoked: d.revoked,
                          waitsForReturn: d.waitsForReturn,
                          returnAskedAt: d.returnAskedAt,
                          readmittedUntil: d.readmittedUntil,
                        ) ??
                        revokedChip(context, d.revoked),
                  ),
                  DataCell(SelectableText(d.id)),
                  DataCell(
                    d.revoked
                        ? const SizedBox.shrink()
                        : Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              if (canRequestUpdates && req != null && req.id.isNotEmpty)
                                TextButton(
                                  key: Key('device_cancel_update_${d.id}'),
                                  onPressed: () => _cancelUpdate(context, d, req),
                                  child: Text(l.deviceUpdateCancel),
                                ),
                              if (d.waitsForReturn)
                                TextButton(
                                  key: Key('readmit_${d.id}'),
                                  onPressed: () => _readmit(context, d),
                                  child: Text(l.actionReadmit),
                                ),
                              TextButton(
                                key: Key('device_revoke_${d.id}'),
                                onPressed: () => _revoke(context, d),
                                child: Text(l.actionRevoke),
                              ),
                            ],
                          ),
                  ),
                ],
              );
            },
          );
        },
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

class _DeviceKeyChip extends StatelessWidget {
  const _DeviceKeyChip({required this.device});

  final AdminDevice device;

  @override
  Widget build(BuildContext context) {
    if (device.keyProtection.isEmpty) {
      return const Text('—');
    }
    final l = context.l10n;
    final isHardware = device.keyProtection == 'tee' || device.keyProtection == 'strongbox';
    final label = switch (device.keyProtection) {
      'tee' => l.deviceKeyHardware,
      'strongbox' => l.deviceKeyStrongBox,
      _ => l.deviceKeySoftware,
    };
    final color = isHardware
        ? (device.verifiedBoot == 'verified' ? context.verdicts.allow : context.verdicts.ask)
        : Theme.of(context).colorScheme.outline;
    final lines = <String>[
      isHardware ? l.deviceKeyHardwareHelp : l.deviceKeySoftwareHelp,
      if (device.keyMoved) l.deviceKeyMovedHelp,
      if (device.verifiedBoot.isNotEmpty) l.deviceKeyBootHelp(device.verifiedBoot),
      if (device.keyResult.isNotEmpty && device.keyResult != 'ok') l.deviceKeyResultHelp(device.keyResult),
    ];
    return Tooltip(
      message: lines.join('\n'),
      child: StatusChip(key: ValueKey('device_key_${device.id}'), label: label, color: color),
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

  Future<void> _readmit(BuildContext context, WidgetRef ref, AdminIsolationNode n) async {
    if (!await confirmReadmit(context, name: n.name.isEmpty ? n.id : n.name)) return;
    if (!context.mounted) return;
    final ok = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).readmitIsolationNode(n.id);
      return true;
    });
    if (ok != true || !context.mounted) return;
    showSnack(context, context.l10n.readmitDone);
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
                                : _returnStatusChip(
                                        context,
                                        revoked: n.revoked,
                                        waitsForReturn: n.waitsForReturn,
                                        returnAskedAt: n.returnAskedAt,
                                        readmittedUntil: n.readmittedUntil,
                                      ) ??
                                      StatusChip(label: l.statusOffline, color: scheme.outline),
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
                                : Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      if (n.waitsForReturn)
                                        TextButton(
                                          key: Key('readmit_${n.id}'),
                                          onPressed: () => _readmit(context, ref, n),
                                          child: Text(l.actionReadmit),
                                        ),
                                      TextButton(
                                        key: Key('revoke_${n.id}'),
                                        onPressed: () => _revoke(context, ref, n),
                                        child: Text(l.actionRevoke),
                                      ),
                                    ],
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
