import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_models.dart';
import '../data/parsers.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';
import 'theme.dart';

/// Branch office sites and their active/standby Branch Connectors (ADR-0041).
class SitesScreen extends ConsumerWidget {
  const SitesScreen({super.key});

  Future<void> _openDialog(BuildContext context, WidgetRef ref, String tenant, {Site? existing}) async {
    final saved = await showDialog<Site>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _SiteDialog(tenant: tenant, existing: existing),
    );
    if (saved == null || !context.mounted) return;
    ref.invalidate(sitesProvider(tenant));
    showSnack(context, context.l10n.siteSaved);
  }

  Future<void> _delete(BuildContext context, WidgetRef ref, String tenant, Site site) async {
    final l = context.l10n;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.siteDeleteConfirmTitle(site.name)),
        content: Text(l.siteDeleteConfirmBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_delete_site'),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.actionDelete),
          ),
        ],
      ),
    );
    if (ok != true || !context.mounted) return;
    final deleted = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).deleteSite(tenant, site.id);
      return true;
    });
    if (deleted != true || !context.mounted) return;
    ref.invalidate(sitesProvider(tenant));
    showSnack(context, context.l10n.siteDeleted);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final identity = ref.watch(identityProvider).value;
    final canEdit = identity != null && (identity.isSuper || identity.tenantRole == 'admin');
    return TenantScoped(
      builder: (tenant) => PageFrame(
        title: l.navSites,
        subtitle: l.sitesSubtitle,
        actions: [
          IconButton(
            tooltip: l.actionRefresh,
            onPressed: () {
              ref.invalidate(sitesProvider(tenant));
              ref.invalidate(devicesProvider(tenant));
            },
            icon: const Icon(Icons.refresh),
          ),
          if (canEdit)
            FilledButton.icon(
              key: const Key('site_add'),
              onPressed: () => _openDialog(context, ref, tenant),
              icon: const Icon(Icons.add),
              label: Text(l.sitesAdd),
            ),
        ],
        child: AsyncBody(
          value: ref.watch(sitesProvider(tenant)),
          onRetry: () => ref.invalidate(sitesProvider(tenant)),
          builder: (list) => list.isEmpty
              ? EmptyState(text: l.sitesEmpty, icon: Icons.location_city_outlined)
              : ListView.separated(
                  padding: const EdgeInsets.only(bottom: 16),
                  itemCount: list.length,
                  separatorBuilder: (_, _) => const SizedBox(height: 12),
                  itemBuilder: (context, i) {
                    final site = list[i];
                    return _SiteCard(
                      site: site,
                      canEdit: canEdit,
                      onEdit: () => _openDialog(context, ref, tenant, existing: site),
                      onDelete: () => _delete(context, ref, tenant, site),
                    );
                  },
                ),
        ),
      ),
    );
  }
}

class _SiteCard extends StatelessWidget {
  const _SiteCard({required this.site, required this.canEdit, required this.onEdit, required this.onDelete});

  final Site site;
  final bool canEdit;
  final VoidCallback onEdit;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final isRouted = site.mode == Site.modeRouted;
    final mappedBySubnet = {for (final m in site.mappings) m.subnet: m.mappedTo};
    return Card(
      key: Key('site_card_${site.id}'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          Text(site.name, style: tt.titleMedium),
                          StatusChip(
                            key: Key('site_mode_${site.id}'),
                            label: isRouted ? l.siteModeRouted : l.siteModeNat,
                            color: isRouted ? scheme.primary : scheme.secondary,
                          ),
                          if (site.egress)
                            StatusChip(
                              key: Key('site_egress_${site.id}'),
                              label: l.siteEgressChip,
                              color: scheme.tertiary,
                            ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        children: [
                          for (final cidr in site.subnets)
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                              decoration: BoxDecoration(
                                color: scheme.surfaceContainerHighest,
                                borderRadius: BorderRadius.circular(6),
                              ),
                              child: SelectableText(
                                mappedBySubnet[cidr] != null && mappedBySubnet[cidr]!.isNotEmpty
                                    ? '$cidr → ${mappedBySubnet[cidr]}'
                                    : cidr,
                                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                              ),
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
                if (canEdit)
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      IconButton(
                        key: Key('site_edit_${site.id}'),
                        tooltip: l.actionEdit,
                        icon: const Icon(Icons.edit),
                        onPressed: onEdit,
                      ),
                      IconButton(
                        key: Key('site_delete_${site.id}'),
                        tooltip: l.actionDelete,
                        icon: const Icon(Icons.delete_outline),
                        onPressed: onDelete,
                      ),
                    ],
                  ),
              ],
            ),
            const SizedBox(height: 12),
            if (site.status.isEmpty)
              Text(l.siteNoConnectors, style: tt.bodyMedium?.copyWith(color: scheme.onSurfaceVariant))
            else
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: DataTable(
                  headingRowHeight: 40,
                  columnSpacing: 20,
                  columns: [
                    DataColumn(label: Text(l.siteColConnector)),
                    DataColumn(label: Text(l.fieldStatus)),
                    DataColumn(label: Text(l.siteColEdge)),
                    DataColumn(label: Text(l.fieldLastSeen)),
                    DataColumn(label: Text(l.siteColVersion)),
                  ],
                  rows: [
                    for (final c in site.status)
                      DataRow(
                        cells: [
                          DataCell(Tooltip(message: c.deviceId, child: Text(c.name.isEmpty ? c.deviceId : c.name))),
                          DataCell(
                            Wrap(
                              spacing: 6,
                              runSpacing: 4,
                              children: [
                                StatusChip(
                                  key: Key('site_conn_online_${c.deviceId}'),
                                  label: c.online ? l.statusOnline : l.statusOffline,
                                  color: c.online ? context.verdicts.allow : scheme.outline,
                                ),
                                StatusChip(
                                  key: Key('site_conn_role_${c.deviceId}'),
                                  label: c.active ? l.siteRoleActive : l.siteRoleStandby,
                                  color: c.active ? scheme.primary : scheme.outline,
                                ),
                              ],
                            ),
                          ),
                          DataCell(Text(c.edgeId.isEmpty ? '—' : c.edgeId)),
                          DataCell(Text(formatTime(context, c.lastSeen))),
                          DataCell(Text(c.version.isEmpty ? '—' : c.version)),
                        ],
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

/// Parses a CIDR prefix ("192.168.1.0/24", "fd00:1::/64") and returns its address family
/// and prefix length, or null if not a valid CIDR.
({bool isV6, int bits})? _parseCidrInfo(String s) {
  final trimmed = s.trim();
  final slash = trimmed.indexOf('/');
  if (slash <= 0) return null;
  final addr = trimmed.substring(0, slash);
  final bitsStr = trimmed.substring(slash + 1);
  if (!RegExp(r'^\d+$').hasMatch(bitsStr)) return null;
  final isV6 = addr.contains(':');
  try {
    isV6 ? Uri.parseIPv6Address(addr) : Uri.parseIPv4Address(addr);
  } on FormatException {
    return null;
  }
  final bits = int.tryParse(bitsStr);
  if (bits == null || bits < 1 || bits > (isV6 ? 128 : 32)) return null;
  return (isV6: isV6, bits: bits);
}

class _SiteDialog extends ConsumerStatefulWidget {
  const _SiteDialog({required this.tenant, this.existing});

  final String tenant;
  final Site? existing;

  @override
  ConsumerState<_SiteDialog> createState() => _SiteDialogState();
}

class _SiteDialogState extends ConsumerState<_SiteDialog> {
  final _form = GlobalKey<FormState>();
  late final _name = TextEditingController(text: widget.existing?.name ?? '');
  late final _subnets = TextEditingController(text: widget.existing?.subnets.join(', ') ?? '');
  late String _mode = widget.existing?.mode ?? Site.modeNat;
  late bool _egress = widget.existing?.egress ?? false;
  late final List<String> _connectors = [...?widget.existing?.connectors];
  final List<TextEditingController> _mapControllers = [];
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    final existingMaps = {for (final m in widget.existing?.mappings ?? const <SiteMapping>[]) m.subnet: m.mappedTo};
    for (final cidr in parseList(_subnets.text)) {
      _mapControllers.add(TextEditingController(text: existingMaps[cidr] ?? ''));
    }
    _subnets.addListener(_onSubnetsChanged);
  }

  void _onSubnetsChanged() {
    final count = parseList(_subnets.text).length;
    while (_mapControllers.length < count) {
      _mapControllers.add(TextEditingController());
    }
    while (_mapControllers.length > count) {
      _mapControllers.removeLast().dispose();
    }
    setState(() {});
  }

  @override
  void dispose() {
    _subnets.removeListener(_onSubnetsChanged);
    _name.dispose();
    _subnets.dispose();
    for (final c in _mapControllers) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _save() async {
    if (!_form.currentState!.validate()) return;
    setState(() => _saving = true);
    final subnets = parseList(_subnets.text);
    final mappings = <SiteMapping>[
      if (_mode == Site.modeRouted)
        for (var i = 0; i < subnets.length && i < _mapControllers.length; i++)
          if (_mapControllers[i].text.trim().isNotEmpty)
            SiteMapping(subnet: subnets[i], mappedTo: _mapControllers[i].text.trim()),
    ];
    final payload = Site(
      id: widget.existing?.id ?? '',
      name: _name.text.trim(),
      mode: _mode,
      subnets: subnets,
      connectors: [..._connectors],
      mappings: mappings,
      egress: _egress,
    );
    final saved = await runAction(
      context,
      ref,
      () => widget.existing == null
          ? ref.read(apiProvider).createSite(widget.tenant, payload)
          : ref.read(apiProvider).updateSite(widget.tenant, payload),
    );
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved != null) Navigator.pop(context, saved);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tt = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;
    final devicesAsync = ref.watch(devicesProvider(widget.tenant));
    final subnets = parseList(_subnets.text);

    return AlertDialog(
      title: Text(widget.existing == null ? l.siteNew : l.siteEdit),
      content: SizedBox(
        width: 520,
        child: Form(
          key: _form,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextFormField(
                  key: const Key('site_name'),
                  controller: _name,
                  enabled: !_saving,
                  decoration: InputDecoration(labelText: l.fieldName, border: const OutlineInputBorder()),
                  validator: (s) {
                    final v = s?.trim() ?? '';
                    if (v.isEmpty || v.runes.length > 64) return l.siteErrorName;
                    return null;
                  },
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<String>(
                  key: const Key('site_mode'),
                  isExpanded: true,
                  initialValue: _mode,
                  decoration: InputDecoration(labelText: l.siteFieldMode, border: const OutlineInputBorder()),
                  items: [
                    DropdownMenuItem(value: Site.modeNat, child: Text(l.siteModeNat)),
                    DropdownMenuItem(value: Site.modeRouted, child: Text(l.siteModeRouted)),
                  ],
                  onChanged: _saving ? null : (v) => setState(() => _mode = v ?? Site.modeNat),
                ),
                const SizedBox(height: 8),
                SwitchListTile(
                  key: const Key('site_egress'),
                  contentPadding: EdgeInsets.zero,
                  title: Text(l.siteFieldEgress),
                  subtitle: Text(l.siteEgressHelp),
                  value: _egress,
                  onChanged: _saving ? null : (v) => setState(() => _egress = v),
                ),
                const SizedBox(height: 8),
                TextFormField(
                  key: const Key('site_subnets'),
                  controller: _subnets,
                  enabled: !_saving,
                  minLines: 1,
                  maxLines: 4,
                  decoration: InputDecoration(
                    labelText: l.siteFieldSubnets,
                    hintText: l.siteSubnetsHint,
                    helperText: l.siteSubnetsHelp,
                    helperMaxLines: 2,
                    border: const OutlineInputBorder(),
                  ),
                  validator: (s) {
                    final list = parseList(s ?? '');
                    if (list.isEmpty) return l.fieldRequired;
                    if (list.length > Site.maxSubnets) return l.siteSubnetsTooMany;
                    for (final c in list) {
                      final err = cidrError(c);
                      if (err != null) return err;
                    }
                    return null;
                  },
                ),
                if (_mode == Site.modeRouted && subnets.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  for (var i = 0; i < subnets.length && i < _mapControllers.length; i++) ...[
                    if (i > 0) const SizedBox(height: 8),
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Padding(
                          padding: const EdgeInsets.only(top: 16, right: 8),
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 220),
                            child: Text(
                              '${subnets[i]} →',
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                            ),
                          ),
                        ),
                        Expanded(
                          child: TextFormField(
                            key: Key('site_map_$i'),
                            controller: _mapControllers[i],
                            enabled: !_saving,
                            decoration: InputDecoration(
                              labelText: l.siteMapLabel,
                              helperText: i == subnets.length - 1 ? l.siteMapHelp : null,
                              helperMaxLines: 3,
                              border: const OutlineInputBorder(),
                            ),
                            validator: (s) {
                              final v = s?.trim() ?? '';
                              if (v.isEmpty) return null;
                              final subInfo = _parseCidrInfo(subnets[i]);
                              final mapInfo = _parseCidrInfo(v);
                              if (subInfo == null ||
                                  mapInfo == null ||
                                  subInfo.isV6 != mapInfo.isV6 ||
                                  subInfo.bits != mapInfo.bits) {
                                return l.siteMapInvalid;
                              }
                              return null;
                            },
                          ),
                        ),
                      ],
                    ),
                  ],
                ],
                const SizedBox(height: 16),
                Text(l.siteFieldConnectors, style: tt.titleSmall),
                const SizedBox(height: 4),
                Text(l.siteConnectorsHelp, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
                const SizedBox(height: 8),
                devicesAsync.when(
                  loading: () => const LinearProgressIndicator(),
                  error: (e, _) => Text(l.msgError(errorText(e)), style: TextStyle(color: scheme.error)),
                  data: (devices) {
                    final activeDevices = [
                      for (final d in devices)
                        if (!d.revoked || _connectors.contains(d.id)) d,
                    ];
                    final knownIds = {for (final d in activeDevices) d.id};
                    final extraIds = [
                      for (final id in _connectors)
                        if (!knownIds.contains(id)) id,
                    ];
                    if (activeDevices.isEmpty && extraIds.isEmpty) {
                      return Text(l.siteNoDevices, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant));
                    }
                    final atLimit = _connectors.length >= Site.maxConnectors;
                    return Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        for (final d in activeDevices)
                          FilterChip(
                            key: Key('site_device_${d.id}'),
                            label: Text(d.name.isEmpty ? d.id : d.name),
                            selected: _connectors.contains(d.id),
                            onSelected: _saving || (!_connectors.contains(d.id) && atLimit)
                                ? null
                                : (on) => setState(() {
                                    if (on) {
                                      if (!_connectors.contains(d.id)) _connectors.add(d.id);
                                    } else {
                                      _connectors.remove(d.id);
                                    }
                                  }),
                          ),
                        for (final id in extraIds)
                          FilterChip(
                            key: Key('site_device_$id'),
                            label: Text(id),
                            selected: true,
                            onSelected: _saving ? null : (_) => setState(() => _connectors.remove(id)),
                          ),
                      ],
                    );
                  },
                ),
              ],
            ),
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: _saving ? null : () => Navigator.pop(context), child: Text(l.actionCancel)),
        FilledButton(key: const Key('dialog_save'), onPressed: _saving ? null : _save, child: Text(l.actionSave)),
      ],
    );
  }
}
