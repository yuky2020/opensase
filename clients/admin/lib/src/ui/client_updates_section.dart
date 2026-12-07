import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/providers.dart';
import '../data/session.dart';
import '../l10n/app_localizations.dart';
import 'common.dart';

/// Per-tenant client update settings card (ADR-0043).
class ClientUpdatesSection extends ConsumerStatefulWidget {
  const ClientUpdatesSection({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<ClientUpdatesSection> createState() => _ClientUpdatesSectionState();
}

class _ClientUpdatesSectionState extends ConsumerState<ClientUpdatesSection> {
  static final _semVerRe = RegExp(
    r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'
    r'(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?'
    r'(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$',
  );

  static final _timeRe = RegExp(r'^([01]\d|2[0-3]):([0-5]\d)$');

  final _recommended = TextEditingController();
  final _windowStart = TextEditingController(text: '02:00');
  final _windowEnd = TextEditingController(text: '04:00');
  TenantClientUpdates? _updates;
  bool _useWindow = false;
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
    _recommended.dispose();
    _windowStart.dispose();
    _windowEnd.dispose();
    super.dispose();
  }

  static bool _isValidVersion(String s) {
    final t = s.trim();
    return t.isEmpty || _semVerRe.hasMatch(t);
  }

  static bool _isValidTime(String s) => _timeRe.hasMatch(s.trim());

  static String? _versionError(String text, AppLocalizations l) =>
      _isValidVersion(text) ? null : l.clientUpdatesErrorVersion;

  static String? _startTimeError(String text, AppLocalizations l) =>
      _isValidTime(text) ? null : l.clientUpdatesErrorTime;

  static String? _endTimeError(String start, String end, AppLocalizations l) {
    if (!_isValidTime(end)) return l.clientUpdatesErrorTime;
    if (_isValidTime(start) && start.trim() == end.trim()) {
      return l.clientUpdatesErrorWindowSame;
    }
    return null;
  }

  bool get _isValid {
    if (!_isValidVersion(_recommended.text)) return false;
    if (!_useWindow) return true;
    final start = _windowStart.text.trim();
    final end = _windowEnd.text.trim();
    return _isValidTime(start) && _isValidTime(end) && start != end;
  }

  void _apply(TenantClientUpdates u) {
    _updates = u;
    _recommended.text = u.recommendedVersion;
    final parts = u.autoUpdate.split('-');
    if (u.autoUpdate != TenantClientUpdates.autoUpdateOff &&
        parts.length == 2 &&
        _isValidTime(parts[0]) &&
        _isValidTime(parts[1])) {
      _useWindow = true;
      _windowStart.text = parts[0];
      _windowEnd.text = parts[1];
    } else {
      _useWindow = false;
      _windowStart.text = '02:00';
      _windowEnd.text = '04:00';
    }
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
      final u = await ref.read(apiProvider).getClientUpdates(widget.tenant);
      if (!mounted) return;
      setState(() {
        _apply(u);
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

  Future<void> _save() async {
    if (!_isValid) return;
    final recommended = _recommended.text.trim();
    final autoUpdate = _useWindow
        ? '${_windowStart.text.trim()}-${_windowEnd.text.trim()}'
        : TenantClientUpdates.autoUpdateOff;
    setState(() => _saving = true);
    final saved = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).putClientUpdates(widget.tenant, recommended, autoUpdate),
    );
    if (!mounted) return;
    setState(() {
      _saving = false;
      if (saved != null) {
        _apply(saved);
      }
    });
    if (saved != null) {
      showSnack(context, context.l10n.clientUpdatesSaved);
    }
  }

  @override
  Widget build(BuildContext context) {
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
            key: const Key('client_updates_retry'),
            onPressed: () => _load(),
            icon: const Icon(Icons.refresh),
            label: Text(l.actionRefresh),
          ),
        ],
      );
    } else {
      final updates = _updates!;
      final effectiveText = updates.effectiveVersion.isNotEmpty
          ? l.clientUpdatesEffective(updates.effectiveVersion)
          : l.clientUpdatesEffectiveNone;
      body = Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(effectiveText, style: tt.bodyMedium?.copyWith(fontWeight: FontWeight.w500)),
          const SizedBox(height: 12),
          TextField(
            key: const Key('client_updates_recommended_version'),
            controller: _recommended,
            enabled: canEdit && !_saving,
            decoration: InputDecoration(
              labelText: l.clientUpdatesRecommendedVersion,
              hintText: l.clientUpdatesRecommendedVersionHint,
              helperText: l.clientUpdatesRecommendedVersionHelp,
              errorText: canEdit ? _versionError(_recommended.text, l) : null,
              border: const OutlineInputBorder(),
            ),
            onChanged: (_) => setState(() {}),
          ),
          const SizedBox(height: 16),
          Text(l.clientUpdatesAutoUpdate, style: tt.labelLarge),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              ChoiceChip(
                key: const Key('client_updates_auto_off'),
                label: Text(l.clientUpdatesAutoOff),
                selected: !_useWindow,
                onSelected: canEdit && !_saving ? (_) => setState(() => _useWindow = false) : null,
              ),
              ChoiceChip(
                key: const Key('client_updates_auto_window'),
                label: Text(l.clientUpdatesAutoWindow),
                selected: _useWindow,
                onSelected: canEdit && !_saving ? (_) => setState(() => _useWindow = true) : null,
              ),
            ],
          ),
          if (_useWindow) ...[
            const SizedBox(height: 12),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('client_updates_window_start'),
                    controller: _windowStart,
                    enabled: canEdit && !_saving,
                    decoration: InputDecoration(
                      labelText: l.clientUpdatesWindowStart,
                      hintText: '02:00',
                      errorText: canEdit ? _startTimeError(_windowStart.text, l) : null,
                      border: const OutlineInputBorder(),
                    ),
                    onChanged: (_) => setState(() {}),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: TextField(
                    key: const Key('client_updates_window_end'),
                    controller: _windowEnd,
                    enabled: canEdit && !_saving,
                    decoration: InputDecoration(
                      labelText: l.clientUpdatesWindowEnd,
                      hintText: '04:00',
                      errorText: canEdit ? _endTimeError(_windowStart.text, _windowEnd.text, l) : null,
                      border: const OutlineInputBorder(),
                    ),
                    onChanged: (_) => setState(() {}),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(l.clientUpdatesWindowHelp, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ],
          if (showAdminOnly) ...[
            const SizedBox(height: 8),
            Text(l.clientUpdatesAdminOnly, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ],
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            children: [
              FilledButton(
                key: const Key('client_updates_save'),
                onPressed: canEdit && _isValid && !_saving ? _save : null,
                child: Text(l.actionSave),
              ),
            ],
          ),
        ],
      );
    }

    return SectionCard(title: l.clientUpdatesTitle, subtitle: l.clientUpdatesHelp, children: [body]);
  }
}
