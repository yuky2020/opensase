import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_models.dart';
import '../api/policy_models.dart';
import '../data/parsers.dart';
import '../data/policy_editor.dart';
import '../data/providers.dart';
import 'common.dart';

const _connectorProtocols = ['tcp', 'udp'];

InputDecoration _dec(String label, {String? hint, String? helper}) => InputDecoration(
  labelText: label,
  hintText: hint,
  helperText: helper,
  helperMaxLines: 2,
  border: const OutlineInputBorder(),
  alignLabelWithHint: true,
);

String? _portsError(String s) {
  try {
    parsePorts(s);
    return null;
  } on FormatException catch (e) {
    return e.message;
  }
}

/// Forwarding rules tab of the Policy screen (ADR-0060).
class ForwardingTab extends ConsumerWidget {
  const ForwardingTab({super.key, required this.editor, required this.tenant, this.canEdit});

  final PolicyEditor editor;
  final String tenant;
  final bool? canEdit;

  TenantPolicy get _p => editor.policy;

  void _set(void Function() f) {
    f();
    editor.formChanged();
  }

  Future<void> _editRule(
    BuildContext context,
    int? index,
    List<String> connectorGroups,
    List<Site> egressSites,
    Map<String, String> siteNames,
  ) async {
    final isNew = index == null;
    final existingIds = {for (final r in _p.forwarding) r.id};
    final maxPrio = _p.forwarding.fold<int>(0, (m, r) => r.priority > m ? r.priority : m);
    var n = _p.forwarding.length + 1;
    while (existingIds.contains('forward-$n')) {
      n++;
    }
    final rule = isNew
        ? ForwardingRule(id: 'forward-$n', priority: maxPrio + 10, fallback: ForwardingFallbacks.block)
        : _p.forwarding[index];
    final out = await showDialog<ForwardingRule>(
      context: context,
      builder: (_) => ForwardingRuleDialog(
        rule: rule,
        isNew: isNew,
        existingIds: existingIds,
        connectorGroups: connectorGroups,
        egressSites: egressSites,
        siteNames: siteNames,
      ),
    );
    if (out == null) return;
    _set(() {
      isNew ? _p.forwarding.add(out) : _p.forwarding[index] = out;
      final indexed = _p.forwarding.indexed.toList()
        ..sort(
          (a, b) => a.$2.priority != b.$2.priority ? a.$2.priority.compareTo(b.$2.priority) : a.$1.compareTo(b.$1),
        );
      _p.forwarding = [for (final e in indexed) e.$2];
    });
  }

  String _postureLabel(BuildContext context, String v) {
    final l = context.l10n;
    return switch (v) {
      'compliant' => l.postureConditionCompliant,
      'noncompliant' => l.postureConditionNoncompliant,
      _ => l.postureConditionAny,
    };
  }

  String _conditionsSummary(BuildContext context, ForwardingRule r) {
    final l = context.l10n;
    final m = r.match;
    final parts = [
      if (m.domains.isNotEmpty) m.domains.join(', '),
      if (m.cidrs.isNotEmpty) m.cidrs.join(', '),
      if (m.srcCidrs.isNotEmpty) 'src ${m.srcCidrs.join(', ')}',
      if (m.countries.isNotEmpty) m.countries.join(', '),
      if (m.asns.isNotEmpty) m.asns.map((a) => 'AS$a').join(', '),
      if (m.ports.isNotEmpty) 'port ${m.ports.join(', ')}',
      if (m.protocols.isNotEmpty) m.protocols.join('/'),
      if (r.users.isNotEmpty) '${l.forwardingUsers}: ${r.users.join(', ')}',
      if (r.groups.isNotEmpty) '${l.forwardingGroups}: ${r.groups.join(', ')}',
      if (r.posture.isNotEmpty) _postureLabel(context, r.posture),
    ];
    return parts.isEmpty ? l.ruleMatchAny : parts.join(' · ');
  }

  Widget _exitChip(BuildContext context, ForwardingTarget via, Map<String, String> siteNames) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final siteName = siteNames[via.site];
    final siteLabel = siteName != null && siteName.isNotEmpty ? siteName : via.site;
    return switch (via.kind) {
      '' || ForwardingKinds.edge => StatusChip(label: l.forwardingExitEdge, color: scheme.secondary),
      ForwardingKinds.connector => StatusChip(
        label: via.connectorGroup.isEmpty
            ? l.forwardingExitConnector
            : '${l.forwardingExitConnector}: ${via.connectorGroup}',
        color: scheme.primary,
      ),
      ForwardingKinds.site => StatusChip(
        label: via.site.isEmpty ? l.forwardingExitSite : '${l.forwardingExitSite}: $siteLabel',
        color: scheme.tertiary,
      ),
      final other => StatusChip(label: other, color: scheme.outline),
    };
  }

  String _fallbackLabel(BuildContext context, String fallback) {
    final l = context.l10n;
    return fallback == ForwardingFallbacks.edge ? l.forwardingFallbackEdge : l.forwardingFallbackBlock;
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final connectors = ref.watch(connectorsProvider(tenant)).value ?? const <AdminConnector>[];
    final connectorGroups = {
      for (final c in connectors)
        if (!c.revoked && c.group.isNotEmpty) c.group,
    }.toList()..sort();
    final sites = ref.watch(sitesProvider(tenant)).value ?? const <Site>[];
    final siteNames = {for (final s in sites) s.id: s.name};
    final egressSites = [
      for (final s in sites)
        if (s.egress) s,
    ]..sort((a, b) => a.name.compareTo(b.name));
    final identity = ref.watch(identityProvider).value;
    final editable = canEdit ?? (identity == null || identity.isSuper || identity.tenantRole != 'viewer');

    return ListenableBuilder(
      listenable: editor,
      builder: (context, _) {
        final on = editor.canEditForm;
        final ordered = _p.forwarding.indexed.toList()
          ..sort(
            (a, b) => a.$2.priority != b.$2.priority ? a.$2.priority.compareTo(b.$2.priority) : a.$1.compareTo(b.$1),
          );
        return ListView(
          padding: const EdgeInsets.symmetric(vertical: 12),
          children: [
            if (!on)
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: Text(
                  l.policyJsonLocked,
                  key: const Key('forwarding_locked'),
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ),
            AbsorbPointer(
              absorbing: !on,
              child: Opacity(
                opacity: on ? 1 : 0.5,
                child: SectionCard(
                  key: const Key('policy_forwarding_card'),
                  title: l.forwardingTitle,
                  subtitle: l.forwardingHelp,
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      // The test uses the saved policy, and leaving the page drops unsaved edits.
                      Tooltip(
                        message: editor.dirty ? l.forwardingTestSaveFirst : '',
                        child: TextButton.icon(
                          key: const Key('forwarding_test'),
                          onPressed: editor.dirty ? null : () => context.go('/policy-test'),
                          icon: const Icon(Icons.fact_check_outlined),
                          label: Text(l.forwardingTestDestination),
                        ),
                      ),
                      if (editable) ...[
                        const SizedBox(width: 8),
                        FilledButton.tonalIcon(
                          key: const Key('forwarding_add'),
                          onPressed: () => _editRule(context, null, connectorGroups, egressSites, siteNames),
                          icon: const Icon(Icons.add),
                          label: Text(l.actionAdd),
                        ),
                      ],
                    ],
                  ),
                  children: [
                    if (ordered.isEmpty)
                      Text(l.forwardingEmpty)
                    else
                      SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: DataTable(
                          key: const Key('forwarding_table'),
                          columnSpacing: 20,
                          columns: [
                            DataColumn(label: Text(l.rulePriority), numeric: true),
                            DataColumn(label: Text(l.fieldId)),
                            DataColumn(label: Text(l.forwardingConditions)),
                            DataColumn(label: Text(l.forwardingExit)),
                            DataColumn(label: Text(l.forwardingFallback)),
                            if (editable) const DataColumn(label: SizedBox.shrink()),
                          ],
                          rows: [
                            for (final (origIndex, r) in ordered)
                              DataRow(
                                cells: [
                                  DataCell(Text('${r.priority}')),
                                  DataCell(Text(r.description.isEmpty ? r.id : '${r.id}\n${r.description}')),
                                  DataCell(
                                    ConstrainedBox(
                                      constraints: const BoxConstraints(maxWidth: 360),
                                      child: Text(
                                        _conditionsSummary(context, r),
                                        overflow: TextOverflow.ellipsis,
                                        maxLines: 2,
                                      ),
                                    ),
                                  ),
                                  DataCell(_exitChip(context, r.via, siteNames)),
                                  DataCell(Text(_fallbackLabel(context, r.fallback))),
                                  if (editable)
                                    DataCell(
                                      Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          IconButton(
                                            key: Key('forwarding_edit_${r.id}'),
                                            tooltip: l.actionEdit,
                                            icon: const Icon(Icons.edit),
                                            onPressed: () =>
                                                _editRule(context, origIndex, connectorGroups, egressSites, siteNames),
                                          ),
                                          IconButton(
                                            key: Key('forwarding_delete_${r.id}'),
                                            tooltip: l.actionDelete,
                                            icon: const Icon(Icons.delete_outline),
                                            onPressed: () => _set(() => _p.forwarding.removeAt(origIndex)),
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
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

/// Dialog to create or edit one forwarding rule.
class ForwardingRuleDialog extends StatefulWidget {
  const ForwardingRuleDialog({
    super.key,
    required this.rule,
    required this.isNew,
    required this.existingIds,
    required this.connectorGroups,
    this.egressSites = const [],
    this.siteNames = const {},
  });

  final ForwardingRule rule;
  final bool isNew;
  final Set<String> existingIds;
  final List<String> connectorGroups;
  final List<Site> egressSites;
  final Map<String, String> siteNames;

  @override
  State<ForwardingRuleDialog> createState() => _ForwardingRuleDialogState();
}

class _ForwardingRuleDialogState extends State<ForwardingRuleDialog> {
  final _form = GlobalKey<FormState>();
  late final ForwardingRule _r = widget.rule.copy();
  late final _id = TextEditingController(text: _r.id);
  late final _priority = TextEditingController(text: '${_r.priority}');
  late final _desc = TextEditingController(text: _r.description);
  late final _domains = TextEditingController(text: _r.match.domains.join('\n'));
  late final _cidrs = TextEditingController(text: _r.match.cidrs.join(', '));
  late final _srcCidrs = TextEditingController(text: _r.match.srcCidrs.join(', '));
  late final _countries = TextEditingController(text: _r.match.countries.join(', '));
  late final _asns = TextEditingController(text: _r.match.asns.join(', '));
  late final _ports = TextEditingController(text: formatPorts(_r.match.ports));
  late final _users = TextEditingController(text: _r.users.join('\n'));
  late final _groups = TextEditingController(text: _r.groups.join('\n'));
  late String _posture = _r.posture;
  late String _viaKind = switch (_r.via.kind) {
    ForwardingKinds.connector => ForwardingKinds.connector,
    ForwardingKinds.site => ForwardingKinds.site,
    _ => ForwardingKinds.edge,
  };
  late String _connectorGroup = _r.via.connectorGroup.isNotEmpty
      ? _r.via.connectorGroup
      : (widget.connectorGroups.isNotEmpty ? widget.connectorGroups.first : '');
  late String _siteId = _r.via.site.isNotEmpty
      ? _r.via.site
      : (widget.egressSites.isNotEmpty ? widget.egressSites.first.id : '');
  late String _fallback = _r.fallback == ForwardingFallbacks.edge
      ? ForwardingFallbacks.edge
      : ForwardingFallbacks.block;

  @override
  void dispose() {
    for (final c in [_id, _priority, _desc, _domains, _cidrs, _srcCidrs, _countries, _asns, _ports, _users, _groups]) {
      c.dispose();
    }
    super.dispose();
  }

  void _save() {
    if (!_form.currentState!.validate()) return;
    final isConnector = _viaKind == ForwardingKinds.connector;
    final protocols = isConnector
        ? _r.match.protocols.where((p) => p != 'icmp' && p != 'icmpv6').toList()
        : _r.match.protocols;
    _r
      ..id = _id.text.trim()
      ..priority = int.parse(_priority.text.trim())
      ..description = _desc.text.trim()
      ..match.domains = parseList(_domains.text)
      ..match.ports = parsePorts(_ports.text)
      ..match.protocols = protocols
      ..users = parseList(_users.text)
      ..groups = parseList(_groups.text)
      ..posture = _posture
      ..via.kind = _viaKind
      ..via.connectorGroup = isConnector ? _connectorGroup : ''
      ..via.site = _viaKind == ForwardingKinds.site ? _siteId : ''
      ..fallback = _fallback;
    if (!isConnector) {
      _r.match
        ..cidrs = parseList(_cidrs.text)
        ..srcCidrs = parseList(_srcCidrs.text)
        ..countries = parseCountries(_countries.text)
        ..asns = parseAsns(_asns.text);
    }
    Navigator.pop(context, _r);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tt = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;
    final groupOptions = [
      if (_connectorGroup.isNotEmpty && !widget.connectorGroups.contains(_connectorGroup)) _connectorGroup,
      ...widget.connectorGroups,
    ];
    final siteOptions = <(String id, String label)>[
      if (_siteId.isNotEmpty && !widget.egressSites.any((s) => s.id == _siteId))
        (_siteId, (widget.siteNames[_siteId]?.isNotEmpty ?? false) ? widget.siteNames[_siteId]! : _siteId),
      for (final s in widget.egressSites) (s.id, s.name.isEmpty ? s.id : s.name),
    ];
    final availableProtocols = _viaKind == ForwardingKinds.connector ? _connectorProtocols : Protocols.all;
    final postureOptions = const ['', 'compliant', 'noncompliant'];
    String postureLabel(String v) => switch (v) {
      'compliant' => l.postureConditionCompliant,
      'noncompliant' => l.postureConditionNoncompliant,
      _ => l.postureConditionAny,
    };

    final children = <Widget>[
      Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(
            flex: 2,
            child: TextFormField(
              key: const Key('forwarding_id'),
              controller: _id,
              decoration: _dec(l.fieldId),
              validator: (s) {
                s = s?.trim() ?? '';
                if (s.isEmpty) return l.fieldRequired;
                if ((widget.isNew || s != widget.rule.id) && widget.existingIds.contains(s)) {
                  return l.forwardingDuplicateId;
                }
                return null;
              },
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: TextFormField(
              key: const Key('forwarding_priority'),
              controller: _priority,
              decoration: _dec(l.rulePriority),
              keyboardType: TextInputType.number,
              validator: (s) => int.tryParse(s?.trim() ?? '') == null ? l.fieldRequired : null,
            ),
          ),
        ],
      ),
      TextFormField(key: const Key('forwarding_description'), controller: _desc, decoration: _dec(l.ruleDescription)),
      DropdownButtonFormField<String>(
        key: const Key('forwarding_exit'),
        isExpanded: true,
        initialValue: _viaKind,
        decoration: _dec(l.forwardingExit),
        items: [
          DropdownMenuItem(value: ForwardingKinds.edge, child: Text(l.forwardingExitEdge)),
          DropdownMenuItem(value: ForwardingKinds.connector, child: Text(l.forwardingExitConnector)),
          DropdownMenuItem(value: ForwardingKinds.site, child: Text(l.forwardingExitSite)),
        ],
        onChanged: (v) {
          if (v == null) return;
          setState(() {
            _viaKind = v;
            if (v == ForwardingKinds.connector) {
              _r.match.protocols.removeWhere((p) => p == 'icmp' || p == 'icmpv6');
              if (_connectorGroup.isEmpty && widget.connectorGroups.isNotEmpty) {
                _connectorGroup = widget.connectorGroups.first;
              }
            } else if (v == ForwardingKinds.site) {
              if (_siteId.isEmpty && widget.egressSites.isNotEmpty) {
                _siteId = widget.egressSites.first.id;
              }
            }
          });
        },
      ),
      if (_viaKind == ForwardingKinds.connector)
        DropdownButtonFormField<String>(
          key: const Key('forwarding_connector_group'),
          isExpanded: true,
          initialValue: groupOptions.contains(_connectorGroup) ? _connectorGroup : null,
          decoration: _dec(l.forwardingConnectorGroup, helper: groupOptions.isEmpty ? l.forwardingNoConnectors : null),
          items: [for (final g in groupOptions) DropdownMenuItem(value: g, child: Text(g))],
          onChanged: groupOptions.isEmpty ? null : (v) => setState(() => _connectorGroup = v ?? ''),
          validator: (v) => (v ?? '').isEmpty ? l.fieldRequired : null,
        ),
      if (_viaKind == ForwardingKinds.site)
        siteOptions.isEmpty
            ? FormField<String>(
                validator: (_) => _siteId.isEmpty ? l.forwardingNoEgressSites : null,
                builder: (state) => Text(
                  l.forwardingNoEgressSites,
                  key: const Key('fwd_no_egress_sites'),
                  style: tt.bodySmall?.copyWith(color: state.hasError ? scheme.error : scheme.onSurfaceVariant),
                ),
              )
            : DropdownButtonFormField<String>(
                key: const Key('fwd_site'),
                isExpanded: true,
                initialValue: siteOptions.any((s) => s.$1 == _siteId) ? _siteId : null,
                decoration: _dec(l.forwardingExitSite),
                items: [for (final s in siteOptions) DropdownMenuItem(value: s.$1, child: Text(s.$2))],
                onChanged: (v) => setState(() => _siteId = v ?? ''),
                validator: (v) => (v ?? '').isEmpty ? l.fieldRequired : null,
              ),
      DropdownButtonFormField<String>(
        key: const Key('forwarding_fallback'),
        isExpanded: true,
        initialValue: _fallback,
        decoration: _dec(l.forwardingFallback, helper: l.forwardingFallbackHelp),
        items: [
          DropdownMenuItem(value: ForwardingFallbacks.block, child: Text(l.forwardingFallbackBlock)),
          DropdownMenuItem(value: ForwardingFallbacks.edge, child: Text(l.forwardingFallbackEdge)),
        ],
        onChanged: (v) {
          if (v != null) setState(() => _fallback = v);
        },
      ),
      Text(l.forwardingConditions, style: tt.titleSmall),
      TextFormField(
        key: const Key('forwarding_domains'),
        controller: _domains,
        minLines: 2,
        maxLines: 6,
        decoration: _dec(l.matchDomains, helper: l.policyOnePerLine),
        validator: (s) {
          final domains = parseList(s ?? '');
          if (_viaKind == ForwardingKinds.connector && domains.isEmpty) {
            return l.forwardingConnectorNeedsDomain;
          }
          for (final d in domains) {
            final e = domainError(d);
            if (e != null) return e;
          }
          return null;
        },
      ),
      if (_viaKind != ForwardingKinds.connector) ...[
        TextFormField(
          key: const Key('forwarding_cidrs'),
          controller: _cidrs,
          decoration: _dec(l.matchCidrs, hint: '198.51.100.0/24'),
          validator: (s) {
            for (final c in parseList(s ?? '')) {
              final e = cidrError(c);
              if (e != null) return e;
            }
            return null;
          },
        ),
        TextFormField(
          key: const Key('forwarding_src_cidrs'),
          controller: _srcCidrs,
          decoration: _dec(l.matchSrcCidrs, hint: l.matchSrcCidrsHint),
          validator: (s) {
            for (final c in parseList(s ?? '')) {
              final e = cidrError(c);
              if (e != null) return e;
            }
            return null;
          },
        ),
        TextFormField(
          key: const Key('forwarding_countries'),
          controller: _countries,
          decoration: _dec(l.matchCountries, hint: l.matchCountriesHint),
          validator: (s) {
            final codes = parseCountries(s ?? '');
            if (codes.length > 300) return l.matchCountriesTooMany;
            for (final cc in codes) {
              if (countryError(cc) != null) return l.matchCountriesInvalid(cc);
            }
            return null;
          },
        ),
        TextFormField(
          key: const Key('forwarding_asns'),
          controller: _asns,
          decoration: _dec(l.matchAsns, hint: l.matchAsnsHint),
          validator: (s) {
            try {
              final asns = parseAsns(s ?? '');
              if (asns.length > 1000) return l.matchAsnsTooMany;
              return null;
            } on FormatException {
              return l.matchAsnsInvalid;
            }
          },
        ),
      ],
      TextFormField(
        key: const Key('forwarding_ports'),
        controller: _ports,
        decoration: _dec(l.matchPorts, hint: l.matchPortsHint),
        validator: (s) => _portsError(s ?? ''),
      ),
      Text(l.matchProtocols, style: tt.labelLarge),
      Wrap(
        spacing: 8,
        runSpacing: 4,
        children: [
          for (final v in availableProtocols)
            FilterChip(
              key: Key('forwarding_proto_$v'),
              label: Text(v.toUpperCase()),
              selected: _r.match.protocols.contains(v),
              onSelected: (on) => setState(() {
                if (on) {
                  if (!_r.match.protocols.contains(v)) _r.match.protocols.add(v);
                } else {
                  _r.match.protocols.remove(v);
                }
              }),
            ),
        ],
      ),
      TextFormField(
        key: const Key('forwarding_users'),
        controller: _users,
        minLines: 1,
        maxLines: 4,
        decoration: _dec(l.forwardingUsers, helper: l.forwardingUsersHelp),
      ),
      TextFormField(
        key: const Key('forwarding_groups'),
        controller: _groups,
        minLines: 1,
        maxLines: 4,
        decoration: _dec(l.forwardingGroups, helper: l.forwardingGroupsHelp),
      ),
      DropdownButtonFormField<String>(
        key: const Key('forwarding_posture'),
        isExpanded: true,
        initialValue: postureOptions.contains(_posture) ? _posture : postureOptions.first,
        decoration: _dec(l.fieldPosture),
        items: [for (final a in postureOptions) DropdownMenuItem(value: a, child: Text(postureLabel(a)))],
        onChanged: (v) => _posture = v ?? '',
      ),
    ];

    return AlertDialog(
      title: Text(widget.isNew ? l.forwardingNew : l.forwardingEdit),
      content: SizedBox(
        width: 560,
        child: Form(
          key: _form,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [for (final c in children) Padding(padding: const EdgeInsets.only(bottom: 12), child: c)],
            ),
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.actionCancel)),
        FilledButton(key: const Key('dialog_save'), onPressed: _save, child: Text(l.actionSave)),
      ],
    );
  }
}
