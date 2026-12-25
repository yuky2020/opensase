import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../data/providers.dart';
import '../data/session.dart';
import '../l10n/app_localizations.dart';
import 'common.dart';

/// Per-tenant return window settings card for expired certificates (ADR-0074).
class DeviceReturnSection extends ConsumerStatefulWidget {
  const DeviceReturnSection({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<DeviceReturnSection> createState() => _DeviceReturnSectionState();
}

class _DeviceReturnSectionState extends ConsumerState<DeviceReturnSection> {
  final _days = TextEditingController();
  bool _unsupported = false;
  String? _loadError;
  bool _loading = true;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    Future.microtask(() => _load(initial: true));
  }

  @override
  void dispose() {
    _days.dispose();
    super.dispose();
  }

  static int? _parseDays(String s) {
    final t = s.trim();
    if (t.isEmpty) return null;
    final n = int.tryParse(t, radix: 10);
    if (n == null || n < 0 || n > 90) return null;
    return n;
  }

  static String? _daysError(String text, AppLocalizations l) =>
      _parseDays(text) == null ? l.deviceReturnRangeError : null;

  Future<void> _load({bool initial = false}) async {
    if (!mounted) return;
    if (!initial) {
      setState(() {
        _loading = true;
        _loadError = null;
      });
    }
    try {
      final days = await ref.read(apiProvider).getDeviceReturnDays(widget.tenant);
      if (!mounted) return;
      setState(() {
        _days.text = '$days';
        _loading = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      if (e.status == 404) {
        setState(() {
          _unsupported = true;
          _loading = false;
        });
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

  Future<void> _save() async {
    final days = _parseDays(_days.text);
    if (days == null) return;
    setState(() => _saving = true);
    final saved = await runAction(context, ref, () => ref.read(apiProvider).putDeviceReturnDays(widget.tenant, days));
    if (!mounted) return;
    setState(() {
      _saving = false;
      if (saved != null) {
        _days.text = '$saved';
      }
    });
    if (saved != null) {
      showSnack(context, context.l10n.deviceReturnSaved);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_unsupported) return const SizedBox.shrink();

    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final identity = ref.watch(identityProvider).value;
    final canEdit = identity != null && (identity.isSuper || identity.tenantRole == 'admin');
    final showAdminOnly = identity != null && !canEdit;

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
            onPressed: () => _load(),
            icon: const Icon(Icons.refresh),
            label: Text(l.actionRefresh),
          ),
        ],
      );
    } else {
      final valid = _parseDays(_days.text) != null;
      body = Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          TextField(
            key: const Key('device_return_days'),
            controller: _days,
            enabled: canEdit && !_saving,
            keyboardType: TextInputType.number,
            decoration: InputDecoration(
              labelText: l.deviceReturnDays,
              helperText: l.deviceReturnDaysHelper,
              errorText: canEdit ? _daysError(_days.text, l) : null,
              border: const OutlineInputBorder(),
            ),
            onChanged: (_) => setState(() {}),
          ),
          if (showAdminOnly) ...[
            const SizedBox(height: 8),
            Text(l.deviceReturnAdminOnly, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ],
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            children: [
              FilledButton(
                key: const Key('device_return_save'),
                onPressed: canEdit && valid && !_saving ? _save : null,
                child: Text(l.actionSave),
              ),
            ],
          ),
        ],
      );
    }

    return SectionCard(title: l.deviceReturnTitle, subtitle: l.deviceReturnHelp, children: [body]);
  }
}
