import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/session.dart';
import 'common.dart';

/// Read-only per-tenant egress addresses card on the Settings screen (ADR-0045).
class EgressSection extends ConsumerStatefulWidget {
  const EgressSection({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<EgressSection> createState() => _EgressSectionState();
}

class _EgressSectionState extends ConsumerState<EgressSection> {
  TenantEgress? _egress;
  String? _loadError;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    Future.microtask(() => _load(initial: true));
  }

  Future<void> _load({bool initial = false}) async {
    if (!mounted) return;
    if (!initial) {
      setState(() {
        _loading = true;
        _loadError = null;
      });
    }
    try {
      final data = await ref.read(apiProvider).getTenantEgress(widget.tenant);
      if (!mounted) return;
      setState(() {
        _egress = data;
        _loading = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      setState(() {
        _loadError = errorText(e);
        _loading = false;
      });
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _loadError = errorText(e);
        _loading = false;
      });
    }
  }

  Future<void> _copy(String addr) async {
    await Clipboard.setData(ClipboardData(text: addr));
    if (mounted) {
      showSnack(context, context.l10n.msgCopied);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;

    final Widget body;
    if (_loading) {
      body = const Center(
        child: Padding(padding: EdgeInsets.all(12), child: CircularProgressIndicator()),
      );
    } else if (_loadError != null) {
      body = Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SelectableText(l.msgError(_loadError!), style: TextStyle(color: scheme.error)),
          const SizedBox(height: 8),
          FilledButton.tonalIcon(
            key: const Key('egress_retry'),
            onPressed: () => _load(),
            icon: const Icon(Icons.refresh),
            label: Text(l.actionRefresh),
          ),
        ],
      );
    } else {
      final edges = _egress!.edges;
      if (edges.isEmpty) {
        body = Text(l.egressEmpty, style: tt.bodyMedium?.copyWith(color: scheme.onSurfaceVariant));
      } else {
        body = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (var i = 0; i < edges.length; i++) ...[
              if (i > 0) const Divider(height: 16),
              _EdgeEgressRow(edge: edges[i], onCopy: _copy),
            ],
          ],
        );
      }
    }

    return SectionCard(
      key: const Key('egress_section'),
      title: l.egressTitle,
      subtitle: l.egressHelp,
      children: [body],
    );
  }
}

class _EdgeEgressRow extends StatelessWidget {
  const _EdgeEgressRow({required this.edge, required this.onCopy});

  final TenantEdgeEgress edge;
  final Future<void> Function(String addr) onCopy;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          spacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(edge.edgeId, style: tt.titleSmall),
            if (edge.region.isNotEmpty)
              Text(edge.region, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ],
        ),
        const SizedBox(height: 6),
        if (edge.addresses.isEmpty)
          Text(l.egressShared, style: tt.bodyMedium?.copyWith(color: scheme.onSurfaceVariant))
        else
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final addr in edge.addresses)
                Container(
                  padding: const EdgeInsets.fromLTRB(10, 2, 2, 2),
                  decoration: BoxDecoration(
                    color: scheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      SelectableText(addr, style: const TextStyle(fontFamily: 'monospace')),
                      IconButton(
                        key: Key('egress_copy_$addr'),
                        tooltip: l.actionCopy,
                        icon: const Icon(Icons.copy, size: 18),
                        visualDensity: VisualDensity.compact,
                        onPressed: () => onCopy(addr),
                      ),
                    ],
                  ),
                ),
            ],
          ),
      ],
    );
  }
}
