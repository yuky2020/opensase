import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/enroll_link.dart';
import '../data/providers.dart';
import '../data/session.dart';
import '../l10n/app_localizations.dart';
import 'client_updates_section.dart';
import 'common.dart';
import 'device_return_section.dart';
import 'egress_section.dart';
import 'log_export_section.dart';

class SettingsScreen extends ConsumerStatefulWidget {
  const SettingsScreen({super.key});

  @override
  ConsumerState<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends ConsumerState<SettingsScreen> {
  late final TextEditingController _url = TextEditingController(
    text: ref.read(controlUrlProvider).isEmpty ? defaultControlUrl(Uri.base) : ref.read(controlUrlProvider),
  );
  String? _error;

  @override
  void initState() {
    super.initState();
    _error = _validate(_url.text);
  }

  String? _validate(String s) => s.trim().isEmpty ? null : controlUrlError(s.trim());

  @override
  void dispose() {
    _url.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tenant = ref.watch(currentTenantProvider);
    return PageFrame(
      title: l.navSettings,
      child: ListView(
        children: [
          SectionCard(
            title: l.settingsControlUrl,
            subtitle: l.settingsControlUrlHelp,
            children: [
              TextField(
                key: const Key('settings_control_url'),
                controller: _url,
                decoration: InputDecoration(
                  hintText: l.settingsControlUrlHint,
                  errorText: _error,
                  border: const OutlineInputBorder(),
                ),
                onChanged: (s) => setState(() => _error = _validate(s)),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                children: [
                  OutlinedButton(
                    onPressed: () => setState(() {
                      final pin = _url.text.contains('#') ? _url.text.substring(_url.text.indexOf('#')) : '';
                      _url.text = defaultControlUrl(Uri.base) + pin;
                      _error = _validate(_url.text);
                    }),
                    child: Text(l.settingsUseOrigin),
                  ),
                  FilledButton(
                    onPressed: _error != null
                        ? null
                        : () {
                            ref.read(controlUrlProvider.notifier).set(_url.text);
                            showSnack(context, l.msgSettingsSaved);
                          },
                    child: Text(l.actionSave),
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(height: 16),
          SectionCard(title: l.loginToken, children: [Text(l.settingsTokenInfo)]),
          if (tenant != null) ...[
            const SizedBox(height: 16),
            _RetentionSection(key: ValueKey('retention-$tenant'), tenant: tenant),
            const SizedBox(height: 16),
            LogExportSection(key: ValueKey('log-export-$tenant'), tenant: tenant),
            const SizedBox(height: 16),
            ClientUpdatesSection(key: ValueKey('client-updates-$tenant'), tenant: tenant),
            const SizedBox(height: 16),
            DeviceReturnSection(key: ValueKey('device-return-$tenant'), tenant: tenant),
            const SizedBox(height: 16),
            EgressSection(key: ValueKey('egress-$tenant'), tenant: tenant),
          ],
          const SizedBox(height: 16),
        ],
      ),
    );
  }
}

/// Per-tenant data retention settings card (ADR-0039).
class _RetentionSection extends ConsumerStatefulWidget {
  const _RetentionSection({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<_RetentionSection> createState() => _RetentionSectionState();
}

class _RetentionSectionState extends ConsumerState<_RetentionSection> {
  final _flow = TextEditingController();
  final _experience = TextEditingController();
  TenantRetention? _retention;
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
    _flow.dispose();
    _experience.dispose();
    super.dispose();
  }

  static int? _parseDays(String s) {
    final t = s.trim();
    if (t.isEmpty) return null;
    final n = int.tryParse(t, radix: 10);
    if (n == null || n < 0 || n > 365) return null;
    return n;
  }

  static String? _daysError(String text, AppLocalizations l) =>
      _parseDays(text) == null ? l.retentionDaysRangeError : null;

  Future<void> _load({bool initial = false}) async {
    if (!mounted) return;
    if (!initial) {
      setState(() {
        _loading = true;
        _loadError = null;
      });
    }
    try {
      final r = await ref.read(apiProvider).getTenantRetention(widget.tenant);
      if (!mounted) return;
      setState(() {
        _retention = r;
        _flow.text = '${r.flowDays}';
        _experience.text = '${r.experienceDays}';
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
    final flowDays = _parseDays(_flow.text);
    final experienceDays = _parseDays(_experience.text);
    if (flowDays == null || experienceDays == null) return;
    setState(() => _saving = true);
    final saved = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).putTenantRetention(widget.tenant, flowDays, experienceDays),
    );
    if (!mounted) return;
    setState(() {
      _saving = false;
      if (saved != null) {
        _retention = saved;
        _flow.text = '${saved.flowDays}';
        _experience.text = '${saved.experienceDays}';
      }
    });
    if (saved != null) {
      showSnack(context, context.l10n.retentionSaved);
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
            onPressed: () => _load(),
            icon: const Icon(Icons.refresh),
            label: Text(l.actionRefresh),
          ),
        ],
      );
    } else {
      final retention = _retention!;
      final valid = _parseDays(_flow.text) != null && _parseDays(_experience.text) != null;
      final helper = l.retentionDefaultHelper(retention.defaultFlowDays);
      body = Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          TextField(
            key: const Key('retention_flow_days'),
            controller: _flow,
            enabled: canEdit && !_saving,
            keyboardType: TextInputType.number,
            decoration: InputDecoration(
              labelText: l.retentionFlowDays,
              helperText: helper,
              errorText: canEdit ? _daysError(_flow.text, l) : null,
              border: const OutlineInputBorder(),
            ),
            onChanged: (_) => setState(() {}),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('retention_experience_days'),
            controller: _experience,
            enabled: canEdit && !_saving,
            keyboardType: TextInputType.number,
            decoration: InputDecoration(
              labelText: l.retentionExperienceDays,
              helperText: helper,
              errorText: canEdit ? _daysError(_experience.text, l) : null,
              border: const OutlineInputBorder(),
            ),
            onChanged: (_) => setState(() {}),
          ),
          const SizedBox(height: 12),
          Text(
            l.retentionAuditInfo(retention.auditDays),
            style: tt.bodyMedium?.copyWith(color: scheme.onSurfaceVariant),
          ),
          if (showAdminOnly) ...[
            const SizedBox(height: 8),
            Text(l.retentionAdminOnly, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          ],
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            children: [
              FilledButton(
                key: const Key('retention_save'),
                onPressed: canEdit && valid && !_saving ? _save : null,
                child: Text(l.actionSave),
              ),
            ],
          ),
        ],
      );
    }

    return SectionCard(title: l.retentionTitle, subtitle: l.retentionHelp, children: [body]);
  }
}
