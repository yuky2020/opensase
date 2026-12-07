import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/providers.dart';
import '../data/session.dart';
import '../l10n/app_localizations.dart';
import 'common.dart';

enum _ExportAction { edit, test, delete }

/// Per-tenant log export settings card (ADR-0042).
class LogExportSection extends ConsumerStatefulWidget {
  const LogExportSection({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<LogExportSection> createState() => _LogExportSectionState();
}

class _LogExportSectionState extends ConsumerState<LogExportSection> {
  List<ExportDestination> _destinations = const [];
  String? _loadError;
  bool _loading = true;
  final Set<String> _busyIds = <String>{};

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
      final list = await ref.read(apiProvider).listExports(widget.tenant);
      if (!mounted) return;
      setState(() {
        _destinations = list;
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

  Future<void> _toggleEnabled(ExportDestination d, bool enabled) async {
    setState(() => _busyIds.add(d.id));
    final updated = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).updateExport(widget.tenant, d.withEnabled(enabled)),
    );
    if (!mounted) return;
    setState(() {
      _busyIds.remove(d.id);
      if (updated != null) {
        _destinations = [for (final item in _destinations) item.id == updated.id ? updated : item];
      }
    });
  }

  Future<void> _openDialog({ExportDestination? existing}) async {
    final saved = await showDialog<ExportDestination>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _ExportDestinationDialog(tenant: widget.tenant, existing: existing),
    );
    if (saved == null || !mounted) return;
    setState(() {
      if (existing == null) {
        _destinations = [..._destinations, saved];
      } else {
        _destinations = [for (final item in _destinations) item.id == saved.id ? saved : item];
      }
    });
    showSnack(context, context.l10n.logExportSaved);
  }

  Future<void> _test(ExportDestination d) async {
    setState(() => _busyIds.add(d.id));
    final res = await runAction(context, ref, () => ref.read(apiProvider).testExport(widget.tenant, d.id));
    if (!mounted) return;
    setState(() => _busyIds.remove(d.id));
    if (res == null) return;
    final l = context.l10n;
    showSnack(context, res.ok ? l.logExportTestOk : l.logExportTestFailed(res.error));
  }

  Future<void> _delete(ExportDestination d) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.logExportDeleteConfirmTitle(d.name)),
        content: Text(l.logExportDeleteConfirmBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_delete_export'),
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
    if (confirmed != true || !mounted) return;
    setState(() => _busyIds.add(d.id));
    final deleted = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).deleteExport(widget.tenant, d.id);
      return true;
    });
    if (!mounted) return;
    setState(() {
      _busyIds.remove(d.id);
      if (deleted == true) {
        _destinations = [
          for (final item in _destinations)
            if (item.id != d.id) item,
        ];
      }
    });
    if (deleted == true) {
      showSnack(context, context.l10n.logExportDeleted);
    }
  }

  static String _formatRelativeTime(DateTime t, DateTime now, AppLocalizations l) {
    final diff = now.difference(t);
    if (diff.isNegative || diff.inSeconds < 60) {
      return l.logExportTimeJustNow;
    }
    if (diff.inMinutes < 60) {
      return l.logExportTimeMinutesAgo(diff.inMinutes);
    }
    if (diff.inHours < 24) {
      return l.logExportTimeHoursAgo(diff.inHours);
    }
    return l.logExportTimeDaysAgo(diff.inDays);
  }

  Widget _buildTile(BuildContext context, ExportDestination d, DateTime now, bool canEdit) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final kindLabel = d.kind == ExportDestination.kindSyslog ? l.logExportKindSyslog : l.logExportKindWebhook;
    final streamsLabel = [
      for (final s in d.streams)
        if (s == ExportDestination.streamFlows)
          l.logExportStreamFlows
        else if (s == ExportDestination.streamAudit)
          l.logExportStreamAudit
        else
          s,
    ].join(', ');

    final st = d.status;
    final deliveryText = st?.lastSuccess != null
        ? l.logExportLastDelivery(_formatRelativeTime(st!.lastSuccess!, now, l))
        : l.logExportNeverDelivered;
    final statusParts = <String>[
      deliveryText,
      if ((st?.lag ?? 0) > 0) l.logExportLag(st!.lag),
      if ((st?.dropped ?? 0) > 0) l.logExportDropped(st!.dropped),
    ];
    final busy = _busyIds.contains(d.id);

    return ListTile(
      key: Key('log_export_tile_${d.id}'),
      contentPadding: EdgeInsets.zero,
      title: Text(d.name),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('$kindLabel · $streamsLabel'),
          Text(statusParts.join(' · '), style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
          if (st != null && st.lastError.isNotEmpty)
            Text(st.lastError, style: tt.bodySmall?.copyWith(color: scheme.error)),
        ],
      ),
      trailing: canEdit
          ? Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Switch(
                  key: Key('log_export_enabled_${d.id}'),
                  value: d.enabled,
                  onChanged: busy ? null : (v) => _toggleEnabled(d, v),
                ),
                PopupMenuButton<_ExportAction>(
                  key: Key('log_export_menu_${d.id}'),
                  enabled: !busy,
                  onSelected: (action) => switch (action) {
                    _ExportAction.edit => _openDialog(existing: d),
                    _ExportAction.test => _test(d),
                    _ExportAction.delete => _delete(d),
                  },
                  itemBuilder: (_) => [
                    PopupMenuItem(
                      key: Key('log_export_edit_${d.id}'),
                      value: _ExportAction.edit,
                      child: Text(l.actionEdit),
                    ),
                    PopupMenuItem(
                      key: Key('log_export_test_${d.id}'),
                      value: _ExportAction.test,
                      child: Text(l.logExportSendTest),
                    ),
                    PopupMenuItem(
                      key: Key('log_export_delete_${d.id}'),
                      value: _ExportAction.delete,
                      child: Text(l.actionDelete),
                    ),
                  ],
                ),
              ],
            )
          : StatusChip(
              label: d.enabled ? l.logExportEnabled : l.logExportDisabled,
              color: d.enabled ? scheme.primary : scheme.outline,
            ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final now = ref.watch(clockProvider)();
    final identity = ref.watch(identityProvider).value;
    final canEdit = identity != null && (identity.isSuper || identity.tenantRole == 'admin');
    final showAdd =
        !_loading && _loadError == null && canEdit && _destinations.length < ExportDestination.maxDestinations;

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
            key: const Key('log_export_retry'),
            onPressed: () => _load(),
            icon: const Icon(Icons.refresh),
            label: Text(l.actionRefresh),
          ),
        ],
      );
    } else if (_destinations.isEmpty) {
      body = Text(l.logExportEmpty, style: tt.bodyMedium?.copyWith(color: scheme.onSurfaceVariant));
    } else {
      body = Column(
        children: [
          for (var i = 0; i < _destinations.length; i++) ...[
            if (i > 0) const Divider(height: 1),
            _buildTile(context, _destinations[i], now, canEdit),
          ],
        ],
      );
    }

    return SectionCard(
      title: l.logExportTitle,
      subtitle: l.logExportHelp,
      trailing: showAdd
          ? FilledButton.icon(
              key: const Key('log_export_add'),
              onPressed: () => _openDialog(),
              icon: const Icon(Icons.add),
              label: Text(l.logExportAdd),
            )
          : null,
      children: [body],
    );
  }
}

class _ExportDestinationDialog extends ConsumerStatefulWidget {
  const _ExportDestinationDialog({required this.tenant, this.existing});

  final String tenant;
  final ExportDestination? existing;

  @override
  ConsumerState<_ExportDestinationDialog> createState() => _ExportDestinationDialogState();
}

class _ExportDestinationDialogState extends ConsumerState<_ExportDestinationDialog> {
  static const _maxNameLen = 64;
  static const _maxCaPemBytes = 65536;
  static const _maxUrlBytes = 2048;
  static const _maxAuthBytes = 4096;
  static const _minSecretBytes = 16;
  static const _maxSecretBytes = 256;

  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _name = TextEditingController(text: widget.existing?.name ?? '');
  late String _kind = widget.existing?.kind ?? ExportDestination.kindSyslog;
  late bool _flows = widget.existing?.streams.contains(ExportDestination.streamFlows) ?? true;
  late bool _audit = widget.existing?.streams.contains(ExportDestination.streamAudit) ?? false;
  late bool _enabled = widget.existing?.enabled ?? true;
  late final TextEditingController _address = TextEditingController(text: widget.existing?.address ?? '');
  late final TextEditingController _caPem = TextEditingController(text: widget.existing?.caPem ?? '');
  late final TextEditingController _url = TextEditingController(text: widget.existing?.url ?? '');
  final _authorization = TextEditingController();
  final _signingSecret = TextEditingController();

  bool _clearAuthorization = false;
  bool _clearSigningSecret = false;
  bool _streamsError = false;
  String? _serverError;
  bool _busy = false;

  bool get _isEdit => widget.existing != null;

  @override
  void dispose() {
    _name.dispose();
    _address.dispose();
    _caPem.dispose();
    _url.dispose();
    _authorization.dispose();
    _signingSecret.dispose();
    super.dispose();
  }

  static String? _validateName(String? value, AppLocalizations l) {
    final trimmed = (value ?? '').trim();
    final len = trimmed.runes.length;
    if (len < 1 || len > _maxNameLen) return l.logExportErrorName;
    return null;
  }

  static String? _validateAddress(String? value, AppLocalizations l) {
    final s = (value ?? '').trim();
    if (s.isEmpty) return l.logExportErrorAddress;
    String host;
    String portStr;
    if (s.startsWith('[')) {
      final close = s.indexOf(']');
      if (close <= 1 || close + 1 >= s.length || s[close + 1] != ':') {
        return l.logExportErrorAddress;
      }
      host = s.substring(1, close);
      portStr = s.substring(close + 2);
      if (host.contains('[') || host.contains(']')) {
        return l.logExportErrorAddress;
      }
    } else {
      final colon = s.lastIndexOf(':');
      if (colon <= 0) return l.logExportErrorAddress;
      host = s.substring(0, colon);
      portStr = s.substring(colon + 1);
      if (host.contains(':') || host.contains('[') || host.contains(']')) {
        return l.logExportErrorAddress;
      }
    }
    if (host.isEmpty || RegExp(r'[ \t\r\n]').hasMatch(host)) {
      return l.logExportErrorAddress;
    }
    final port = int.tryParse(portStr, radix: 10);
    if (port == null || port < 1 || port > 65535 || '$port' != portStr) {
      return l.logExportErrorPort;
    }
    return null;
  }

  static String? _validateCaPem(String? value, AppLocalizations l) {
    final s = (value ?? '').trim();
    if (s.isEmpty) return null;
    if (utf8.encode(s).length > _maxCaPemBytes) return l.logExportErrorCaPemTooLarge;
    final begin = s.indexOf('-----BEGIN CERTIFICATE-----');
    final end = s.indexOf('-----END CERTIFICATE-----');
    if (begin < 0 || end < 0 || end <= begin) return l.logExportErrorCaPemInvalid;
    return null;
  }

  static String? _validateUrl(String? value, AppLocalizations l) {
    final s = (value ?? '').trim();
    if (s.isEmpty || utf8.encode(s).length > _maxUrlBytes || !s.startsWith('https://')) {
      return l.logExportErrorUrl;
    }
    if (RegExp(r'[\r\n]').hasMatch(s)) return l.logExportErrorUrl;
    final u = Uri.tryParse(s);
    if (u == null ||
        u.scheme != 'https' ||
        !u.hasAuthority ||
        u.host.isEmpty ||
        u.userInfo.isNotEmpty ||
        RegExp(r'[ \t\r\n]').hasMatch(u.host)) {
      return l.logExportErrorUrl;
    }
    if (u.hasPort && (u.port < 1 || u.port > 65535)) {
      return l.logExportErrorPort;
    }
    return null;
  }

  String? _validateAuthorization(String? value, AppLocalizations l) {
    if (_clearAuthorization) return null;
    final s = value ?? '';
    if (s.isEmpty) return null;
    if (s.contains('\r') || s.contains('\n')) return l.logExportErrorAuthNewline;
    if (utf8.encode(s).length > _maxAuthBytes) return l.logExportErrorAuthTooLong;
    return null;
  }

  String? _validateSigningSecret(String? value, AppLocalizations l) {
    if (_clearSigningSecret) return null;
    final s = value ?? '';
    if (s.isEmpty) return null;
    final len = utf8.encode(s).length;
    if (len < _minSecretBytes || len > _maxSecretBytes) return l.logExportErrorSigningSecret;
    return null;
  }

  Future<void> _save() async {
    final formValid = _formKey.currentState!.validate();
    final hasStreams = _flows || _audit;
    setState(() {
      _streamsError = !hasStreams;
      _serverError = null;
    });
    if (!formValid || !hasStreams) return;

    final isSyslog = _kind == ExportDestination.kindSyslog;
    final dest = ExportDestination(
      id: widget.existing?.id ?? '',
      name: _name.text.trim(),
      kind: _kind,
      streams: [if (_flows) ExportDestination.streamFlows, if (_audit) ExportDestination.streamAudit],
      enabled: _enabled,
      address: isSyslog ? _address.text.trim() : '',
      caPem: isSyslog ? _caPem.text.trim() : '',
      url: isSyslog ? '' : _url.text.trim(),
      authorization: isSyslog || _clearAuthorization ? '' : _authorization.text,
      signingSecret: isSyslog || _clearSigningSecret ? '' : _signingSecret.text,
      clearAuthorization: !isSyslog && _clearAuthorization,
      clearSigningSecret: !isSyslog && _clearSigningSecret,
    );

    setState(() => _busy = true);
    try {
      final api = ref.read(apiProvider);
      final saved = _isEdit ? await api.updateExport(widget.tenant, dest) : await api.createExport(widget.tenant, dest);
      if (mounted) Navigator.pop(context, saved);
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        ref.read(sessionProvider.notifier).logout();
        Navigator.pop(context);
        return;
      }
      setState(() {
        _serverError = errorText(e);
        _busy = false;
      });
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _serverError = errorText(e);
        _busy = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final isSyslog = _kind == ExportDestination.kindSyslog;

    return AlertDialog(
      title: Text(_isEdit ? l.logExportEditTitle : l.logExportAddTitle),
      content: SizedBox(
        width: 520,
        child: Form(
          key: _formKey,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextFormField(
                  key: const Key('log_export_field_name'),
                  controller: _name,
                  enabled: !_busy,
                  decoration: InputDecoration(labelText: l.fieldName, border: const OutlineInputBorder()),
                  validator: (v) => _validateName(v, l),
                ),
                if (!_isEdit) ...[
                  const SizedBox(height: 12),
                  Text(l.logExportKind, style: tt.labelLarge),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 8,
                    children: [
                      ChoiceChip(
                        key: const Key('log_export_kind_syslog'),
                        label: Text(l.logExportKindSyslog),
                        selected: isSyslog,
                        onSelected: _busy
                            ? null
                            : (_) => setState(() {
                                _kind = ExportDestination.kindSyslog;
                                _serverError = null;
                              }),
                      ),
                      ChoiceChip(
                        key: const Key('log_export_kind_webhook'),
                        label: Text(l.logExportKindWebhook),
                        selected: !isSyslog,
                        onSelected: _busy
                            ? null
                            : (_) => setState(() {
                                _kind = ExportDestination.kindWebhook;
                                _serverError = null;
                              }),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 12),
                Text(l.logExportStreams, style: tt.labelLarge),
                CheckboxListTile(
                  key: const Key('log_export_stream_flows'),
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  controlAffinity: ListTileControlAffinity.leading,
                  value: _flows,
                  title: Text(l.logExportStreamFlows),
                  onChanged: _busy
                      ? null
                      : (v) => setState(() {
                          _flows = v ?? false;
                          if (_flows || _audit) _streamsError = false;
                        }),
                ),
                CheckboxListTile(
                  key: const Key('log_export_stream_audit'),
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  controlAffinity: ListTileControlAffinity.leading,
                  value: _audit,
                  title: Text(l.logExportStreamAudit),
                  onChanged: _busy
                      ? null
                      : (v) => setState(() {
                          _audit = v ?? false;
                          if (_flows || _audit) _streamsError = false;
                        }),
                ),
                if (_streamsError)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Text(l.logExportErrorStreams, style: tt.bodySmall?.copyWith(color: scheme.error)),
                  ),
                const SizedBox(height: 8),
                if (isSyslog) ...[
                  TextFormField(
                    key: const Key('log_export_field_address'),
                    controller: _address,
                    enabled: !_busy,
                    decoration: InputDecoration(
                      labelText: l.logExportAddress,
                      hintText: l.logExportAddressHint,
                      border: const OutlineInputBorder(),
                    ),
                    validator: (v) => _validateAddress(v, l),
                  ),
                  const SizedBox(height: 12),
                  TextFormField(
                    key: const Key('log_export_field_ca_pem'),
                    controller: _caPem,
                    enabled: !_busy,
                    minLines: 4,
                    maxLines: 8,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                    decoration: InputDecoration(
                      labelText: l.logExportCaPem,
                      helperText: l.logExportCaPemHelp,
                      helperMaxLines: 2,
                      alignLabelWithHint: true,
                      border: const OutlineInputBorder(),
                    ),
                    validator: (v) => _validateCaPem(v, l),
                  ),
                ] else ...[
                  TextFormField(
                    key: const Key('log_export_field_url'),
                    controller: _url,
                    enabled: !_busy,
                    decoration: InputDecoration(
                      labelText: l.logExportUrl,
                      hintText: l.logExportUrlHint,
                      border: const OutlineInputBorder(),
                    ),
                    validator: (v) => _validateUrl(v, l),
                  ),
                  const SizedBox(height: 12),
                  TextFormField(
                    key: const Key('log_export_field_authorization'),
                    controller: _authorization,
                    enabled: !_busy && !_clearAuthorization,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: l.logExportAuthorization,
                      helperText: _isEdit && widget.existing!.hasAuthorization
                          ? l.logExportAuthorizationKeepHelp
                          : null,
                      helperMaxLines: 2,
                      border: const OutlineInputBorder(),
                    ),
                    validator: (v) => _validateAuthorization(v, l),
                  ),
                  if (_isEdit && widget.existing!.hasAuthorization)
                    CheckboxListTile(
                      key: const Key('log_export_clear_authorization'),
                      contentPadding: EdgeInsets.zero,
                      dense: true,
                      controlAffinity: ListTileControlAffinity.leading,
                      value: _clearAuthorization,
                      title: Text(l.logExportAuthorizationRemove),
                      onChanged: _busy
                          ? null
                          : (v) => setState(() {
                              _clearAuthorization = v ?? false;
                              if (_clearAuthorization) _authorization.clear();
                            }),
                    ),
                  const SizedBox(height: 12),
                  TextFormField(
                    key: const Key('log_export_field_signing_secret'),
                    controller: _signingSecret,
                    enabled: !_busy && !_clearSigningSecret,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: l.logExportSigningSecret,
                      helperText: _isEdit && widget.existing!.hasSigningSecret
                          ? l.logExportSigningSecretKeepHelp
                          : l.logExportSigningSecretHelp,
                      helperMaxLines: 2,
                      border: const OutlineInputBorder(),
                    ),
                    validator: (v) => _validateSigningSecret(v, l),
                  ),
                  if (_isEdit && widget.existing!.hasSigningSecret)
                    CheckboxListTile(
                      key: const Key('log_export_clear_signing_secret'),
                      contentPadding: EdgeInsets.zero,
                      dense: true,
                      controlAffinity: ListTileControlAffinity.leading,
                      value: _clearSigningSecret,
                      title: Text(l.logExportSigningSecretRemove),
                      onChanged: _busy
                          ? null
                          : (v) => setState(() {
                              _clearSigningSecret = v ?? false;
                              if (_clearSigningSecret) _signingSecret.clear();
                            }),
                    ),
                ],
                const SizedBox(height: 8),
                SwitchListTile(
                  key: const Key('log_export_field_enabled'),
                  contentPadding: EdgeInsets.zero,
                  title: Text(l.logExportEnabled),
                  value: _enabled,
                  onChanged: _busy ? null : (v) => setState(() => _enabled = v),
                ),
                if (_serverError != null) ...[
                  const SizedBox(height: 8),
                  SelectableText(l.msgError(_serverError!), style: TextStyle(color: scheme.error)),
                ],
              ],
            ),
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: _busy ? null : () => Navigator.pop(context), child: Text(l.actionCancel)),
        FilledButton(
          key: const Key('log_export_dialog_submit'),
          onPressed: _busy ? null : _save,
          child: _busy
              ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
              : Text(_isEdit ? l.actionSave : l.actionCreate),
        ),
      ],
    );
  }
}
