import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/browser_nav.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';
import 'theme.dart';

/// Single sign-on configuration screen for tenant administrators (OIDC ADR-0031, SAML ADR-0047).
class SsoScreen extends ConsumerStatefulWidget {
  const SsoScreen({super.key});

  @override
  ConsumerState<SsoScreen> createState() => _SsoScreenState();
}

class _SsoScreenState extends ConsumerState<SsoScreen> with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this)..addListener(_onTabChange);

  void _onTabChange() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _tabs
      ..removeListener(_onTabChange)
      ..dispose();
    super.dispose();
  }

  Future<void> _editOidc(BuildContext context, String tenant, TenantOidc? existing) async {
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _SsoEditDialog(tenant: tenant, existing: existing),
    );
  }

  Future<void> _deleteOidc(BuildContext context, String tenant, TenantOidc existing) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.ssoDeleteConfirmTitle),
        content: Text(l.ssoDeleteConfirmBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_delete'),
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
    if (confirmed != true || !context.mounted) return;
    final ok = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).deleteTenantOidc(tenant, etag: existing.etag);
      return true;
    });
    if (ok != true && context.mounted) ref.invalidate(tenantOidcProvider(tenant));
    if (ok == true && context.mounted) {
      showSnack(context, l.ssoDeleted);
      ref.invalidate(tenantOidcProvider(tenant));
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    return TenantScoped(
      builder: (tenant) {
        final oidcAsync = ref.watch(tenantOidcProvider(tenant));
        final oidc = oidcAsync.value;
        final onOidcTab = _tabs.index == 0;
        return PageFrame(
          title: l.navSso,
          subtitle: l.ssoSubtitle,
          actions: [
            IconButton(
              tooltip: l.actionRefresh,
              onPressed: () {
                ref.invalidate(tenantOidcProvider(tenant));
                ref.invalidate(tenantSamlProvider(tenant));
              },
              icon: const Icon(Icons.refresh),
            ),
            if (onOidcTab && oidc != null) ...[
              OutlinedButton.icon(
                key: const Key('sso_delete'),
                onPressed: () => _deleteOidc(context, tenant, oidc),
                icon: const Icon(Icons.delete_outline),
                label: Text(l.actionDelete),
              ),
              FilledButton.icon(
                key: const Key('sso_edit'),
                onPressed: () => _editOidc(context, tenant, oidc),
                icon: const Icon(Icons.edit),
                label: Text(l.actionEdit),
              ),
            ] else if (onOidcTab && oidcAsync.hasValue) ...[
              FilledButton.icon(
                key: const Key('sso_configure'),
                onPressed: () => _editOidc(context, tenant, null),
                icon: const Icon(Icons.add),
                label: Text(l.ssoConfigure),
              ),
            ],
          ],
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TabBar(
                controller: _tabs,
                tabs: [
                  Tab(key: const Key('sso_tab_oidc'), text: l.ssoTabOidc),
                  Tab(key: const Key('sso_tab_saml'), text: l.ssoTabSaml),
                ],
              ),
              const SizedBox(height: 12),
              Expanded(
                child: TabBarView(
                  controller: _tabs,
                  children: [
                    _OidcTab(tenant: tenant, oidcAsync: oidcAsync, onConfigure: () => _editOidc(context, tenant, null)),
                    _SamlTab(key: ValueKey('saml-tab-$tenant'), tenant: tenant),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

class _OidcTab extends ConsumerWidget {
  const _OidcTab({required this.tenant, required this.oidcAsync, required this.onConfigure});

  final String tenant;
  final AsyncValue<TenantOidc?> oidcAsync;
  final VoidCallback onConfigure;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    return AsyncBody(
      value: oidcAsync,
      onRetry: () => ref.invalidate(tenantOidcProvider(tenant)),
      builder: (data) {
        if (data == null) {
          return Center(
            child: Padding(
              padding: const EdgeInsets.all(32),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(Icons.badge_outlined, size: 48, color: Theme.of(context).colorScheme.outline),
                  const SizedBox(height: 12),
                  Text(l.ssoNotConfigured, textAlign: TextAlign.center),
                  const SizedBox(height: 16),
                  FilledButton.icon(
                    key: const Key('sso_configure_empty'),
                    onPressed: onConfigure,
                    icon: const Icon(Icons.add),
                    label: Text(l.ssoConfigure),
                  ),
                ],
              ),
            ),
          );
        }

        final sortedGroups = data.groupRoles.keys.toList()..sort();
        return SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(l.ssoIssuer, style: Theme.of(context).textTheme.labelLarge),
                      const SizedBox(height: 4),
                      SelectableText(data.issuer, key: const Key('sso_view_issuer')),
                      const Divider(height: 24),
                      Text(l.ssoClientId, style: Theme.of(context).textTheme.labelLarge),
                      const SizedBox(height: 4),
                      SelectableText(data.clientId, key: const Key('sso_view_client_id')),
                      const Divider(height: 24),
                      Text(l.ssoSecretSet, style: Theme.of(context).textTheme.labelLarge),
                      const SizedBox(height: 4),
                      Row(
                        children: [
                          StatusChip(
                            label: data.hasSecret ? l.yes : l.no,
                            color: data.hasSecret ? context.verdicts.allow : Theme.of(context).colorScheme.outline,
                          ),
                        ],
                      ),
                      const Divider(height: 24),
                      Text(l.ssoRedirectUrl, style: Theme.of(context).textTheme.labelLarge),
                      const SizedBox(height: 4),
                      Text(
                        l.ssoRedirectUrlHelp,
                        style: Theme.of(context).textTheme.bodySmall
                            ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
                      ),
                      const SizedBox(height: 8),
                      _CopyableValueBox(valueKey: const Key('sso_view_redirect_url'), value: data.redirectUrl),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Text(l.ssoGroupRoles, style: Theme.of(context).textTheme.titleMedium),
              const SizedBox(height: 8),
              ScrollTable(
                columns: [
                  DataColumn(label: Text(l.ssoGroup)),
                  DataColumn(label: Text(l.ssoRole)),
                ],
                rows: [
                  for (final grp in sortedGroups)
                    DataRow(cells: [DataCell(SelectableText(grp)), DataCell(Text(data.groupRoles[grp] ?? ''))]),
                ],
              ),
            ],
          ),
        );
      },
    );
  }
}

class _CopyableValueBox extends StatelessWidget {
  const _CopyableValueBox({required this.value, this.valueKey, this.copyKey});

  final String value;
  final Key? valueKey;
  final Key? copyKey;

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 4, 4, 4),
      decoration: BoxDecoration(
        color: Theme.of(context).colorScheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          Expanded(
            child: SelectableText(
              value,
              key: valueKey,
              style: const TextStyle(fontFamily: 'monospace'),
            ),
          ),
          IconButton(
            key: copyKey,
            tooltip: l.actionCopy,
            icon: const Icon(Icons.copy),
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: value));
              if (context.mounted) showSnack(context, l.msgCopied);
            },
          ),
        ],
      ),
    );
  }
}

class _SamlTab extends ConsumerWidget {
  const _SamlTab({super.key, required this.tenant});

  final String tenant;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final samlAsync = ref.watch(tenantSamlProvider(tenant));
    return AsyncBody(
      value: samlAsync,
      onRetry: () => ref.invalidate(tenantSamlProvider(tenant)),
      builder: (existing) {
        final base = ref.watch(apiBaseProvider) ?? Uri.base;
        final seg = Uri.encodeComponent(tenant);
        final defaultMetadataUrl = base.resolve('/v1/auth/saml/$seg/metadata').toString();
        final defaultAcsUrl = base.resolve('/v1/auth/saml/$seg/acs').toString();
        final entityId = (existing?.entityId.isNotEmpty ?? false) ? existing!.entityId : defaultMetadataUrl;
        final acsUrl = (existing?.acsUrl.isNotEmpty ?? false) ? existing!.acsUrl : defaultAcsUrl;
        final metadataUrl = (existing?.metadataUrl.isNotEmpty ?? false) ? existing!.metadataUrl : defaultMetadataUrl;
        return _SamlTabBody(
          // A new version fills the form again: otherwise it would keep sending the old ETag.
          key: ValueKey('saml-body-$tenant-${existing?.etag}'),
          tenant: tenant,
          existing: existing,
          entityId: entityId,
          acsUrl: acsUrl,
          metadataUrl: metadataUrl,
        );
      },
    );
  }
}

class _SamlTabBody extends ConsumerStatefulWidget {
  const _SamlTabBody({
    super.key,
    required this.tenant,
    required this.existing,
    required this.entityId,
    required this.acsUrl,
    required this.metadataUrl,
  });

  final String tenant;
  final TenantSaml? existing;
  final String entityId;
  final String acsUrl;
  final String metadataUrl;

  @override
  ConsumerState<_SamlTabBody> createState() => _SamlTabBodyState();
}

class _SamlTabBodyState extends ConsumerState<_SamlTabBody> {
  final _formKey = GlobalKey<FormState>();
  late String _source; // 'url' | 'xml'
  late final TextEditingController _metadataUrl;
  late final TextEditingController _metadataXml;
  late final TextEditingController _groupAttribute;
  final _rows = <_GroupRoleRow>[];
  late String _etag;
  bool _busy = false;
  String? _errorBanner;

  @override
  void initState() {
    super.initState();
    final ex = widget.existing;
    _etag = ex?.etag ?? '';
    _source = (ex != null && ex.idpMetadataUrl.isEmpty && ex.idpMetadataXml.isNotEmpty) ? 'xml' : 'url';
    _metadataUrl = TextEditingController(text: ex?.idpMetadataUrl ?? '');
    _metadataXml = TextEditingController(text: ex?.idpMetadataXml ?? '');
    _groupAttribute = TextEditingController(
      text: (ex?.groupAttribute.isNotEmpty ?? false) ? ex!.groupAttribute : 'groups',
    );
    if (ex != null && ex.groupRoles.isNotEmpty) {
      final sorted = ex.groupRoles.keys.toList()..sort();
      for (final g in sorted) {
        _rows.add(
          _GroupRoleRow(
            group: TextEditingController(text: g),
            role: ex.groupRoles[g] ?? 'viewer',
          ),
        );
      }
    } else {
      _rows.add(_GroupRoleRow(group: TextEditingController(), role: 'admin'));
    }
  }

  @override
  void dispose() {
    _metadataUrl.dispose();
    _metadataXml.dispose();
    _groupAttribute.dispose();
    for (final r in _rows) {
      r.group.dispose();
    }
    super.dispose();
  }

  void _addRow() {
    setState(() {
      _rows.add(_GroupRoleRow(group: TextEditingController(), role: 'viewer'));
    });
  }

  void _removeRow(int index) {
    if (_rows.length <= 1) return;
    setState(() {
      final r = _rows.removeAt(index);
      r.group.dispose();
    });
  }

  /// Reads the provider's metadata and shows what it says, without saving.
  Future<void> _test() async {
    final l = context.l10n;
    setState(() {
      _errorBanner = null;
      _busy = true;
    });
    try {
      final r = await ref
          .read(apiProvider)
          .testTenantSaml(
            widget.tenant,
            metadataUrl: _source == 'url' ? _metadataUrl.text.trim() : '',
            metadataXml: _source == 'xml' ? _metadataXml.text.trim() : '',
          );
      if (!mounted) return;
      setState(() => _busy = false);
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(l.samlTestOk),
          content: SelectionArea(
            child: Column(
              key: const Key('saml_test_result'),
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('${l.samlIdpEntityId}: ${r.entityId}'),
                Text('${l.samlTestSsoUrl}: ${r.ssoUrl}'),
                for (final c in r.certificates)
                  Text(
                    c.expired
                        ? l.samlTestCertExpired(c.subject, _day(c.notAfter))
                        : l.samlTestCert(c.subject, _day(c.notAfter)),
                    style: c.expired ? TextStyle(color: Theme.of(ctx).colorScheme.error) : null,
                  ),
                const SizedBox(height: 12),
                Text(l.samlTestNote),
              ],
            ),
          ),
          actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: Text(l.actionClose))],
        ),
      );
    } on Object catch (e) {
      if (!mounted) return;
      if (e is ApiException && e.status == 401) {
        showSnack(context, l.msgSessionExpired);
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      setState(() => _errorBanner = errorText(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  static String _day(DateTime? t) => t == null ? '—' : t.toIso8601String().substring(0, 10);

  Future<void> _save() async {
    final l = context.l10n;
    setState(() => _errorBanner = null);
    if (!_formKey.currentState!.validate()) return;

    final groupRoles = <String, String>{};
    for (final r in _rows) {
      final g = r.group.text.trim();
      if (g.isNotEmpty) {
        groupRoles[g] = r.role;
      }
    }
    if (groupRoles.isEmpty) {
      showSnack(context, l.ssoErrorGroups);
      return;
    }

    final req = TenantSaml(
      idpMetadataUrl: _source == 'url' ? _metadataUrl.text.trim() : '',
      idpMetadataXml: _source == 'xml' ? _metadataXml.text.trim() : '',
      groupAttribute: _groupAttribute.text.trim(),
      groupRoles: groupRoles,
    )..etag = _etag;

    setState(() => _busy = true);
    try {
      final saved = await ref.read(apiProvider).putTenantSaml(widget.tenant, req);
      if (mounted) {
        _etag = saved.etag;
        showSnack(context, l.samlSaved);
        ref.invalidate(tenantSamlProvider(widget.tenant));
      }
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        showSnack(context, l.msgSessionExpired);
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      final msg = e.status == 409 ? l.ssoConflictRemoveOidc : errorText(e);
      setState(() => _errorBanner = msg);
      showSnack(context, msg);
    } on Object catch (e) {
      if (!mounted) return;
      final msg = errorText(e);
      setState(() => _errorBanner = msg);
      showSnack(context, msg);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _delete() async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.samlDeleteConfirmTitle),
        content: Text(l.samlDeleteConfirmBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_delete_saml'),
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
    setState(() => _busy = true);
    try {
      await ref.read(apiProvider).deleteTenantSaml(widget.tenant, etag: _etag);
      if (mounted) {
        showSnack(context, l.samlDeleted);
        ref.invalidate(tenantSamlProvider(widget.tenant));
      }
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        showSnack(context, l.msgSessionExpired);
        ref.read(sessionProvider.notifier).logout();
        return;
      }
      showSnack(context, errorText(e));
    } on Object catch (e) {
      if (mounted) showSnack(context, errorText(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;

    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(l.samlSpSection, style: tt.titleMedium),
                  const SizedBox(height: 4),
                  Text(l.samlSpHelp, style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant)),
                  const SizedBox(height: 16),
                  Text(l.samlEntityId, style: tt.labelLarge),
                  const SizedBox(height: 6),
                  _CopyableValueBox(
                    valueKey: const Key('saml_view_entity_id'),
                    copyKey: const Key('saml_copy_entity_id'),
                    value: widget.entityId,
                  ),
                  const SizedBox(height: 12),
                  Text(l.samlAcsUrl, style: tt.labelLarge),
                  const SizedBox(height: 6),
                  _CopyableValueBox(
                    valueKey: const Key('saml_view_acs_url'),
                    copyKey: const Key('saml_copy_acs_url'),
                    value: widget.acsUrl,
                  ),
                  const SizedBox(height: 12),
                  Text(l.samlMetadataUrl, style: tt.labelLarge),
                  const SizedBox(height: 6),
                  _CopyableValueBox(
                    valueKey: const Key('saml_view_metadata_url'),
                    copyKey: const Key('saml_copy_metadata_url'),
                    value: widget.metadataUrl,
                  ),
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    key: const Key('saml_download_metadata'),
                    onPressed: () => ref.read(browserTabNavProvider)(widget.metadataUrl),
                    icon: const Icon(Icons.download),
                    label: Text(l.samlDownloadMetadata),
                  ),
                  if (widget.existing != null && widget.existing!.idpEntityId.isNotEmpty) ...[
                    const Divider(height: 24),
                    Text(l.samlIdpEntityId, style: tt.labelLarge),
                    const SizedBox(height: 4),
                    SelectableText(widget.existing!.idpEntityId, key: const Key('saml_view_idp_entity_id')),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Form(
                key: _formKey,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(l.samlIdpSection, style: tt.titleMedium),
                    const SizedBox(height: 8),
                    if (_errorBanner != null) ...[
                      Container(
                        key: const Key('saml_error_banner'),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(color: scheme.errorContainer, borderRadius: BorderRadius.circular(8)),
                        child: Text(_errorBanner!, style: TextStyle(color: scheme.onErrorContainer)),
                      ),
                      const SizedBox(height: 12),
                    ],
                    RadioGroup<String>(
                      groupValue: _source,
                      onChanged: (v) {
                        if (!_busy && v != null) {
                          setState(() {
                            _source = v;
                            _errorBanner = null;
                          });
                        }
                      },
                      child: Row(
                        children: [
                          Expanded(
                            child: RadioListTile<String>(
                              key: const Key('saml_source_url'),
                              contentPadding: EdgeInsets.zero,
                              title: Text(l.samlMetadataSourceUrl),
                              value: 'url',
                            ),
                          ),
                          Expanded(
                            child: RadioListTile<String>(
                              key: const Key('saml_source_xml'),
                              contentPadding: EdgeInsets.zero,
                              title: Text(l.samlMetadataSourceXml),
                              value: 'xml',
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 8),
                    if (_source == 'url')
                      TextFormField(
                        key: const Key('saml_field_metadata_url'),
                        controller: _metadataUrl,
                        enabled: !_busy,
                        decoration: InputDecoration(
                          labelText: l.samlIdpMetadataUrl,
                          hintText: l.samlIdpMetadataUrlHint,
                          border: const OutlineInputBorder(),
                        ),
                        validator: (v) {
                          final s = v?.trim() ?? '';
                          final u = Uri.tryParse(s);
                          if (s.isEmpty ||
                              u == null ||
                              u.scheme != 'https' ||
                              u.host.isEmpty ||
                              u.userInfo.isNotEmpty) {
                            return l.samlErrorMetadataUrl;
                          }
                          return null;
                        },
                      )
                    else
                      TextFormField(
                        key: const Key('saml_field_metadata_xml'),
                        controller: _metadataXml,
                        enabled: !_busy,
                        minLines: 5,
                        maxLines: 10,
                        style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                        decoration: InputDecoration(
                          labelText: l.samlIdpMetadataXml,
                          hintText: l.samlIdpMetadataXmlHint,
                          border: const OutlineInputBorder(),
                        ),
                        validator: (v) => (v?.trim().isEmpty ?? true) ? l.samlErrorMetadataXml : null,
                      ),
                    const SizedBox(height: 12),
                    TextFormField(
                      key: const Key('saml_field_group_attribute'),
                      controller: _groupAttribute,
                      enabled: !_busy,
                      decoration: InputDecoration(
                        labelText: l.samlGroupAttribute,
                        hintText: l.samlGroupAttributeHint,
                        border: const OutlineInputBorder(),
                      ),
                      validator: (v) => (v?.trim().isEmpty ?? true) ? l.samlErrorGroupAttribute : null,
                    ),
                    const SizedBox(height: 16),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Text(l.ssoGroupRoles, style: tt.titleSmall),
                        TextButton.icon(
                          key: const Key('saml_add_group'),
                          onPressed: _busy ? null : _addRow,
                          icon: const Icon(Icons.add, size: 18),
                          label: Text(l.ssoAddGroupMapping),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    for (var i = 0; i < _rows.length; i++) ...[
                      Padding(
                        padding: const EdgeInsets.only(bottom: 8),
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Expanded(
                              flex: 3,
                              child: TextFormField(
                                key: Key('saml_group_$i'),
                                controller: _rows[i].group,
                                enabled: !_busy,
                                decoration: InputDecoration(
                                  labelText: l.ssoGroup,
                                  border: const OutlineInputBorder(),
                                  contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                                ),
                                validator: (v) => (v?.trim().isEmpty ?? true) ? l.fieldRequired : null,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              flex: 2,
                              child: DropdownButtonFormField<String>(
                                key: Key('saml_role_$i'),
                                isExpanded: true,
                                initialValue: _rows[i].role,
                                decoration: const InputDecoration(
                                  border: OutlineInputBorder(),
                                  contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                                ),
                                items: const [
                                  DropdownMenuItem(value: 'admin', child: Text('admin')),
                                  DropdownMenuItem(value: 'policy-editor', child: Text('policy-editor')),
                                  DropdownMenuItem(value: 'viewer', child: Text('viewer')),
                                ],
                                onChanged: _busy
                                    ? null
                                    : (v) {
                                        if (v != null) setState(() => _rows[i].role = v);
                                      },
                              ),
                            ),
                            if (_rows.length > 1) ...[
                              const SizedBox(width: 4),
                              IconButton(
                                key: Key('saml_remove_$i'),
                                icon: const Icon(Icons.remove_circle_outline),
                                tooltip: l.actionDelete,
                                onPressed: _busy ? null : () => _removeRow(i),
                              ),
                            ],
                          ],
                        ),
                      ),
                    ],
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        FilledButton(
                          key: const Key('saml_save'),
                          onPressed: _busy ? null : _save,
                          child: _busy
                              ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                              : Text(l.actionSave),
                        ),
                        OutlinedButton(
                          key: const Key('saml_test'),
                          onPressed: _busy ? null : _test,
                          child: Text(l.samlTest),
                        ),
                        if (widget.existing != null)
                          OutlinedButton.icon(
                            key: const Key('saml_delete'),
                            onPressed: _busy ? null : _delete,
                            icon: const Icon(Icons.delete_outline),
                            label: Text(l.actionDelete),
                          ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(height: 16),
        ],
      ),
    );
  }
}

class _GroupRoleRow {
  _GroupRoleRow({required this.group, required this.role});

  final TextEditingController group;
  String role;
}

class _SsoEditDialog extends ConsumerStatefulWidget {
  const _SsoEditDialog({required this.tenant, this.existing});

  final String tenant;
  final TenantOidc? existing;

  @override
  ConsumerState<_SsoEditDialog> createState() => _SsoEditDialogState();
}

class _SsoEditDialogState extends ConsumerState<_SsoEditDialog> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _issuer;
  late final TextEditingController _clientId;
  final _clientSecret = TextEditingController();
  bool _obscureSecret = true;
  bool _busy = false;
  final _rows = <_GroupRoleRow>[];
  late final String _etag;

  @override
  void initState() {
    super.initState();
    _etag = widget.existing?.etag ?? '';
    _issuer = TextEditingController(text: widget.existing?.issuer ?? '');
    _clientId = TextEditingController(text: widget.existing?.clientId ?? '');
    if (widget.existing != null && widget.existing!.groupRoles.isNotEmpty) {
      final sorted = widget.existing!.groupRoles.keys.toList()..sort();
      for (final g in sorted) {
        _rows.add(
          _GroupRoleRow(
            group: TextEditingController(text: g),
            role: widget.existing!.groupRoles[g] ?? 'viewer',
          ),
        );
      }
    } else {
      _rows.add(_GroupRoleRow(group: TextEditingController(), role: 'admin'));
    }
  }

  @override
  void dispose() {
    _issuer.dispose();
    _clientId.dispose();
    _clientSecret.dispose();
    for (final r in _rows) {
      r.group.dispose();
    }
    super.dispose();
  }

  void _addRow() {
    setState(() {
      _rows.add(_GroupRoleRow(group: TextEditingController(), role: 'viewer'));
    });
  }

  void _removeRow(int index) {
    if (_rows.length <= 1) return;
    setState(() {
      final r = _rows.removeAt(index);
      r.group.dispose();
    });
  }

  Future<void> _save() async {
    final l = context.l10n;
    if (!_formKey.currentState!.validate()) return;
    if (_rows.isEmpty || _rows.every((r) => r.group.text.trim().isEmpty)) {
      showSnack(context, l.ssoErrorGroups);
      return;
    }

    final groupRoles = <String, String>{};
    for (final r in _rows) {
      final g = r.group.text.trim();
      if (g.isNotEmpty) {
        groupRoles[g] = r.role;
      }
    }
    if (groupRoles.isEmpty) {
      showSnack(context, l.ssoErrorGroups);
      return;
    }

    setState(() => _busy = true);
    try {
      final oidc = TenantOidc(
        issuer: _issuer.text.trim(),
        clientId: _clientId.text.trim(),
        groupRoles: groupRoles,
      )..etag = _etag;
      final secret = _clientSecret.text.trim();
      await ref.read(apiProvider).putTenantOidc(widget.tenant, oidc, clientSecret: secret.isEmpty ? null : secret);
      if (mounted) {
        showSnack(context, l.ssoSaved);
        ref.invalidate(tenantOidcProvider(widget.tenant));
        Navigator.pop(context);
      }
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.status == 401) {
        showSnack(context, l.msgSessionExpired);
        ref.read(sessionProvider.notifier).logout();
      } else {
        showSnack(context, e.status == 409 ? l.ssoConflictRemoveSaml : errorText(e));
        // The next edit starts from the current configuration; this form keeps its text and ETag.
        if (e.status == 412) ref.invalidate(tenantOidcProvider(widget.tenant));
      }
    } on Object catch (e) {
      if (mounted) showSnack(context, errorText(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    return AlertDialog(
      title: Text(l.ssoEditTitle),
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
                  key: const Key('sso_field_issuer'),
                  controller: _issuer,
                  decoration: InputDecoration(
                    labelText: l.ssoIssuer,
                    hintText: 'https://idp.example.com',
                    border: const OutlineInputBorder(),
                  ),
                  validator: (v) {
                    final s = v?.trim() ?? '';
                    if (s.isEmpty) return l.fieldRequired;
                    final u = Uri.tryParse(s);
                    final local = u != null && (u.host == 'localhost' || u.host == '127.0.0.1' || u.host == '::1');
                    if (u == null || (u.scheme != 'https' && (u.scheme != 'http' || !local))) {
                      return l.ssoErrorIssuer;
                    }
                    return null;
                  },
                ),
                const SizedBox(height: 12),
                TextFormField(
                  key: const Key('sso_field_client_id'),
                  controller: _clientId,
                  decoration: InputDecoration(labelText: l.ssoClientId, border: const OutlineInputBorder()),
                  validator: (v) => (v?.trim().isEmpty ?? true) ? l.ssoErrorClientId : null,
                ),
                const SizedBox(height: 12),
                TextFormField(
                  key: const Key('sso_field_client_secret'),
                  controller: _clientSecret,
                  obscureText: _obscureSecret,
                  decoration: InputDecoration(
                    labelText: l.ssoClientSecret,
                    helperText: l.ssoClientSecretHelp,
                    helperMaxLines: 2,
                    border: const OutlineInputBorder(),
                    suffixIcon: IconButton(
                      tooltip: _obscureSecret ? l.actionShowSecret : l.actionHideSecret,
                      icon: Icon(_obscureSecret ? Icons.visibility : Icons.visibility_off),
                      onPressed: () => setState(() => _obscureSecret = !_obscureSecret),
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(child: Text(l.ssoGroupRoles, style: Theme.of(context).textTheme.titleSmall)),
                    TextButton.icon(
                      key: const Key('sso_add_group'),
                      onPressed: _addRow,
                      icon: const Icon(Icons.add, size: 18),
                      label: Text(l.ssoAddGroupMapping),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                for (var i = 0; i < _rows.length; i++) ...[
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Expanded(
                          flex: 3,
                          child: TextFormField(
                            key: Key('sso_group_$i'),
                            controller: _rows[i].group,
                            decoration: InputDecoration(
                              labelText: l.ssoGroup,
                              border: const OutlineInputBorder(),
                              contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                            ),
                            validator: (v) => (v?.trim().isEmpty ?? true) ? l.fieldRequired : null,
                          ),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          flex: 2,
                          child: DropdownButtonFormField<String>(
                            key: Key('sso_role_$i'),
                            isExpanded: true,
                            initialValue: _rows[i].role,
                            decoration: const InputDecoration(
                              border: OutlineInputBorder(),
                              contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                            ),
                            items: const [
                              DropdownMenuItem(value: 'admin', child: Text('admin')),
                              DropdownMenuItem(value: 'policy-editor', child: Text('policy-editor')),
                              DropdownMenuItem(value: 'viewer', child: Text('viewer')),
                            ],
                            onChanged: (v) {
                              if (v != null) {
                                setState(() => _rows[i].role = v);
                              }
                            },
                          ),
                        ),
                        if (_rows.length > 1) ...[
                          const SizedBox(width: 4),
                          IconButton(
                            key: Key('sso_remove_$i'),
                            icon: const Icon(Icons.remove_circle_outline),
                            tooltip: l.actionDelete,
                            onPressed: () => _removeRow(i),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: _busy ? null : () => Navigator.pop(context), child: Text(l.actionCancel)),
        FilledButton(
          key: const Key('sso_save'),
          onPressed: _busy ? null : _save,
          child: _busy
              ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
              : Text(l.actionSave),
        ),
      ],
    );
  }
}
