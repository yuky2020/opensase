import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_models.dart';
import '../data/providers.dart';
import 'common.dart';
import 'fields_dialog.dart';
import 'theme.dart';

List<String> _split(String s) => [
  for (final x in s.split(RegExp(r'[,\s]+')))
    if (x.trim().isNotEmpty) x.trim(),
];

List<String> _splitNames(String s) => [
  for (final x in s.split(','))
    if (x.trim().isNotEmpty) x.trim(),
];

String? _validateId(String s, Set<String> used, {required String requiredMsg, required String invalidMsg}) {
  if (s.isEmpty) return requiredMsg;
  if (s.length > 48 || s.contains(RegExp(r'[:\s]')) || used.contains(s)) return invalidMsg;
  return null;
}

bool _validToolName(String n) {
  if (n.isEmpty || n.length > 128) return false;
  final body = n.endsWith('*') ? n.substring(0, n.length - 1) : n;
  return !body.contains('*');
}

/// AI agent tools on remote MCP servers (ADR-0069).
class McpCard extends ConsumerWidget {
  const McpCard({super.key, required this.tenant, required this.policy, required this.onEdit});

  final String tenant;
  final WebPolicy policy;
  final void Function(void Function()) onEdit;

  Future<void> _addServer(BuildContext context) async {
    final l = context.l10n;
    final used = {for (final s in policy.mcp) s.id};
    final v = await showFieldsDialog(
      context,
      title: l.webAddMcp,
      description: l.webMcpStartsInLog,
      fields: [
        FieldSpec(
          'id',
          l.fieldId,
          validator: (s) => _validateId(s, used, requiredMsg: l.fieldRequired, invalidMsg: l.webMcpIdInvalid),
        ),
        FieldSpec(
          'domains',
          l.webDomains,
          hint: 'mcp.example.com',
          validator: (s) => _split(s).isEmpty ? l.fieldRequired : null,
        ),
        FieldSpec(
          'paths',
          l.webPaths,
          hint: '/mcp',
          validator: (s) => _split(s).any((p) => !p.startsWith('/')) ? l.webPathsInvalid : null,
        ),
        FieldSpec(
          'default',
          l.webMcpDefaultField,
          initial: 'block',
          validator: (s) => s == 'block' || s == 'allow' ? null : 'block | allow',
        ),
      ],
    );
    if (v == null) return;
    onEdit(
      () => policy.mcp.add(
        McpServer(
          id: v['id']!,
          domains: _split(v['domains']!),
          pathPrefixes: _split(v['paths']!),
          mode: 'log',
          defaultAction: v['default']!,
        ),
      ),
    );
  }

  Future<void> _addTool(BuildContext context, McpServer server) async {
    final l = context.l10n;
    final used = {for (final t in server.tools) t.id};
    final v = await showFieldsDialog(
      context,
      title: l.webMcpAddTool,
      description: l.webMcpNamesHelp,
      fields: [
        FieldSpec(
          'id',
          l.fieldId,
          validator: (s) => _validateId(s, used, requiredMsg: l.fieldRequired, invalidMsg: l.webMcpIdInvalid),
        ),
        FieldSpec(
          'names',
          l.webMcpToolNames,
          hint: 'get_*, read_file',
          validator: (s) {
            final ns = _splitNames(s);
            if (ns.isEmpty) return l.fieldRequired;
            if (ns.any((n) => !_validToolName(n))) return l.webMcpNameInvalid;
            return null;
          },
        ),
        FieldSpec(
          'action',
          l.webAction,
          initial: 'allow',
          validator: (s) => s == 'allow' || s == 'block' ? null : 'allow | block',
        ),
      ],
    );
    if (v == null) return;
    onEdit(() => server.tools.add(McpToolRule(id: v['id']!, names: _splitNames(v['names']!), action: v['action']!)));
  }

  Future<void> _toggleEnforce(BuildContext context, McpServer server, bool enforce) async {
    if (!enforce) {
      onEdit(() => server.mode = 'log');
      return;
    }
    final l = context.l10n;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.webMcpEnforceTitle),
        content: Text(server.defaultAction == 'allow' ? l.webMcpEnforceConfirmAllow : l.webMcpEnforceConfirmBlock),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('web_mcp_enforce_confirm'),
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.webMcpEnforceAction),
          ),
        ],
      ),
    );
    if (ok == true && context.mounted) onEdit(() => server.mode = 'enforce');
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final text = Theme.of(context).textTheme;
    final needsInspect = !policy.inspect && policy.mcp.isEmpty;
    final edges = policy.mcp.isEmpty ? null : ref.watch(edgeFeaturesProvider(tenant));
    final edgeList = edges != null && !edges.hasError ? edges.value : null;

    Widget notice(Key key, String msg) => Container(
      key: key,
      margin: const EdgeInsets.only(top: 8),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(color: scheme.errorContainer, borderRadius: BorderRadius.circular(12)),
      child: Text(msg, style: TextStyle(color: scheme.onErrorContainer)),
    );

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(child: Text(l.webMcp, style: text.titleMedium)),
                TextButton.icon(
                  key: const Key('web_add_mcp'),
                  onPressed: needsInspect ? null : () => _addServer(context),
                  icon: const Icon(Icons.add),
                  label: Text(l.webAddMcp),
                ),
              ],
            ),
            Text(l.webMcpHelp, style: text.bodySmall),
            if (needsInspect)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(l.webMcpNeedsInspect, style: text.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
              ),
            if (edges != null && edges.hasError) notice(const Key('web_mcp_edges_unknown'), l.webMcpEdgesUnknown),
            if (edgeList != null)
              for (final e in edgeList)
                if (e.tooOldForMcp) notice(Key('web_mcp_old_edge_${e.edgeId}'), l.webMcpOldEdge(e.edgeId)),
            for (final (i, s) in policy.mcp.indexed) ...[
              ListTile(
                key: Key('web_mcp_${s.id}'),
                contentPadding: EdgeInsets.zero,
                leading: StatusChip(
                  label: s.enforce ? l.webMcpEnforce : l.webMcpLog,
                  color: s.enforce ? context.verdicts.block : context.verdicts.allow,
                ),
                title: Text('${s.id} · ${s.domains.join(', ')}'),
                subtitle: Text(
                  [
                    s.pathPrefixes.isEmpty ? '/*' : s.pathPrefixes.join(', '),
                    s.defaultAction == 'allow' ? l.webMcpDefaultAllow : l.webMcpDefaultBlock,
                  ].join(' · '),
                ),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Tooltip(
                      message: l.webMcpEnforceTooltip,
                      child: Switch(
                        key: Key('web_mcp_enforce_${s.id}'),
                        value: s.enforce,
                        onChanged: (v) => _toggleEnforce(context, s, v),
                      ),
                    ),
                    IconButton(
                      key: Key('web_mcp_add_tool_${s.id}'),
                      tooltip: l.webMcpAddTool,
                      icon: const Icon(Icons.add),
                      onPressed: () => _addTool(context, s),
                    ),
                    IconButton(
                      key: Key('web_mcp_delete_${s.id}'),
                      tooltip: l.actionDelete,
                      icon: const Icon(Icons.delete_outline),
                      onPressed: () => onEdit(() => policy.mcp.removeAt(i)),
                    ),
                  ],
                ),
              ),
              for (final (j, t) in s.tools.indexed)
                Padding(
                  padding: const EdgeInsets.only(left: 24),
                  child: ListTile(
                    key: Key('web_mcp_tool_${s.id}_${t.id}'),
                    contentPadding: EdgeInsets.zero,
                    dense: true,
                    leading: StatusChip(
                      label: t.action == 'allow' ? l.statusAllowed : l.statusBlocked,
                      color: t.action == 'allow' ? context.verdicts.allow : context.verdicts.block,
                    ),
                    title: Text('${t.id} · ${t.names.join(', ')}'),
                    trailing: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        IconButton(
                          key: Key('web_mcp_up_${s.id}_${t.id}'),
                          tooltip: l.webMcpMoveUp,
                          icon: const Icon(Icons.arrow_upward),
                          onPressed: j == 0 ? null : () => onEdit(() => s.tools.insert(j - 1, s.tools.removeAt(j))),
                        ),
                        IconButton(
                          key: Key('web_mcp_tool_delete_${s.id}_${t.id}'),
                          tooltip: l.actionDelete,
                          icon: const Icon(Icons.delete_outline),
                          onPressed: () => onEdit(() => s.tools.removeAt(j)),
                        ),
                      ],
                    ),
                  ),
                ),
            ],
          ],
        ),
      ),
    );
  }
}
