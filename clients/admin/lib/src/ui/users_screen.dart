import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../api/admin_models.dart';
import '../data/browser_nav.dart';
import '../data/enroll_link.dart';
import '../data/parsers.dart';
import '../data/providers.dart';
import '../data/session.dart';
import '../l10n/app_localizations.dart';
import 'common.dart';
import 'fields_dialog.dart';
import 'theme.dart';

final localUsersProvider = FutureProvider.family<List<LocalUser>, String>(
  (ref, t) => ref.watch(apiProvider).listLocalUsers(t),
);

class UsersScreen extends ConsumerWidget {
  const UsersScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) => TenantScoped(
    builder: (tenant) => _UsersView(key: ValueKey('users-$tenant'), tenant: tenant),
  );
}

class _UsersView extends ConsumerStatefulWidget {
  const _UsersView({super.key, required this.tenant});

  final String tenant;

  @override
  ConsumerState<_UsersView> createState() => _UsersViewState();
}

class _UsersViewState extends ConsumerState<_UsersView> {
  final _search = TextEditingController();

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  static String _exportFileName(String userId, DateTime now) {
    final y = now.year.toString().padLeft(4, '0');
    final m = now.month.toString().padLeft(2, '0');
    final d = now.day.toString().padLeft(2, '0');
    return 'opensase-user-$userId-$y$m$d.json';
  }

  Future<void> _create(BuildContext context) async {
    final l = context.l10n;
    final v = await showFieldsDialog(
      context,
      title: l.usersCreate,
      fields: [
        FieldSpec('email', l.fieldEmail, validator: (s) => s.contains('@') ? null : l.fieldRequired),
        FieldSpec('name', l.fieldName, validator: (s) => s.isEmpty ? l.fieldRequired : null),
      ],
    );
    if (v == null || !context.mounted) return;
    final u = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).createUser(widget.tenant, AdminUser(email: v['email']!, name: v['name']!)),
    );
    if (u != null) ref.invalidate(usersProvider(widget.tenant));
  }

  Future<void> _export(BuildContext context, AdminUser u) async {
    final l = context.l10n;
    final json = await runAction(context, ref, () => ref.read(apiProvider).exportUser(widget.tenant, u.id));
    if (json == null || !context.mounted) return;
    final name = _exportFileName(u.id, ref.read(clockProvider)());
    ref.read(browserDownloadProvider)(name, json);
    showSnack(context, l.usersExportSuccess(name));
  }

  Future<void> _erase(BuildContext context, AdminUser u) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _EraseUserDialog(user: u),
    );
    if (confirmed != true || !context.mounted) return;
    final erased = await runAction(context, ref, () => ref.read(apiProvider).eraseUser(widget.tenant, u.id));
    if (erased == null || !context.mounted) return;
    final label = u.email.isEmpty ? u.id : u.email;
    showSnack(context, l.usersEraseSuccess(label, erased.devices.length, erased.flows, erased.experience));
    ref.invalidate(usersProvider(widget.tenant));
    ref.invalidate(localUsersProvider(widget.tenant));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tenant = widget.tenant;
    final identity = ref.watch(identityProvider).value;
    final isAdmin = identity != null && (identity.isSuper || identity.tenantRole == 'admin');
    final users = ref.watch(usersProvider(tenant));
    final usersBody = AsyncBody(
      value: users,
      onRetry: () => ref.invalidate(usersProvider(tenant)),
      builder: (list) => list.isEmpty
          ? EmptyState(text: l.emptyNothingHere)
          : PagedTable<AdminUser>(
              keyPrefix: 'users',
              searchController: _search,
              items: list,
              matches: (u, q) =>
                  u.id.toLowerCase().contains(q) ||
                  u.email.toLowerCase().contains(q) ||
                  u.name.toLowerCase().contains(q),
              columns: [
                DataColumn(label: Text(l.fieldId)),
                DataColumn(label: Text(l.fieldEmail)),
                DataColumn(label: Text(l.fieldName)),
                const DataColumn(label: SizedBox.shrink()),
              ],
              buildRow: (u) => DataRow(
                cells: [
                  DataCell(SelectableText(u.id)),
                  DataCell(Text(u.email)),
                  DataCell(Text(u.name)),
                  DataCell(
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        TextButton.icon(
                          key: Key('provision_${u.id}'),
                          onPressed: () => showDialog<void>(
                            context: context,
                            barrierDismissible: false,
                            builder: (_) => ProvisioningKeyDialog(tenant: tenant, user: u),
                          ),
                          icon: const Icon(Icons.qr_code_2),
                          label: Text(l.usersProvisioningKey),
                        ),
                        IconButton(
                          key: Key('export_${u.id}'),
                          tooltip: l.usersExportData,
                          onPressed: () => _export(context, u),
                          icon: const Icon(Icons.download),
                        ),
                        IconButton(
                          key: Key('erase_${u.id}'),
                          tooltip: l.usersEraseData,
                          onPressed: () => _erase(context, u),
                          icon: Icon(Icons.delete_outline, color: Theme.of(context).colorScheme.error),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
    );
    return PageFrame(
      title: l.navUsers,
      actions: [
        IconButton(
          tooltip: l.actionRefresh,
          onPressed: () {
            ref.invalidate(usersProvider(tenant));
            if (isAdmin) ref.invalidate(localUsersProvider(tenant));
          },
          icon: const Icon(Icons.refresh),
        ),
        FilledButton.icon(
          onPressed: () => _create(context),
          icon: const Icon(Icons.person_add),
          label: Text(l.usersCreate),
        ),
      ],
      child: isAdmin
          ? SingleChildScrollView(
              padding: const EdgeInsets.only(bottom: 16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  usersBody,
                  const SizedBox(height: 24),
                  _LocalAccountsSection(tenant: tenant),
                ],
              ),
            )
          : usersBody,
    );
  }
}

class _LocalAccountsSection extends ConsumerStatefulWidget {
  const _LocalAccountsSection({required this.tenant});

  final String tenant;

  @override
  ConsumerState<_LocalAccountsSection> createState() => _LocalAccountsSectionState();
}

class _LocalAccountsSectionState extends ConsumerState<_LocalAccountsSection> {
  final _search = TextEditingController();

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  static String _portalRoleLabel(AppLocalizations l, String role) => switch (role) {
    'viewer' => l.localUserRoleViewer,
    'policy-editor' => l.localUserRolePolicyEditor,
    'admin' => l.localUserRoleAdmin,
    _ => l.localUserRoleNone,
  };

  static Widget _stateChip(BuildContext context, LocalUser u) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    if (u.disabled || u.state == LocalUser.stateDisabled) {
      return StatusChip(key: Key('local_user_state_${u.id}'), label: l.localUserStateDisabled, color: scheme.outline);
    }
    return switch (u.state) {
      LocalUser.stateLocked => StatusChip(
        key: Key('local_user_state_${u.id}'),
        label: l.localUserStateLocked,
        color: context.verdicts.block,
      ),
      LocalUser.stateSetupPending => StatusChip(
        key: Key('local_user_state_${u.id}'),
        label: l.localUserStateSetupPending,
        color: context.verdicts.ask,
      ),
      _ => StatusChip(
        key: Key('local_user_state_${u.id}'),
        label: l.localUserStateActive,
        color: context.verdicts.allow,
      ),
    };
  }

  Future<void> _showSetupLinkDialog(BuildContext context, LocalUserSetup setup) async {
    final l = context.l10n;
    final base = ref.read(apiBaseProvider) ?? Uri.base;
    final fullUrl = setup.setupUrl.isEmpty ? '' : base.resolve(setup.setupUrl).toString();
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        key: const Key('local_setup_link_dialog'),
        title: Text(l.localUserSetupLinkTitle(setup.user.email)),
        content: SizedBox(
          width: 480,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(l.localUserSetupLinkHelp),
              const SizedBox(height: 12),
              OneTimeSecret(secret: fullUrl),
            ],
          ),
        ),
        actions: [
          FilledButton(
            key: const Key('local_setup_link_close'),
            onPressed: () => Navigator.pop(ctx),
            child: Text(l.actionClose),
          ),
        ],
      ),
    );
  }

  Future<void> _add(BuildContext context) async {
    final setup = await showDialog<LocalUserSetup>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _LocalUserDialog(tenant: widget.tenant),
    );
    if (setup == null || !context.mounted) return;
    ref.invalidate(localUsersProvider(widget.tenant));
    ref.invalidate(usersProvider(widget.tenant));
    await _showSetupLinkDialog(context, setup);
  }

  Future<void> _edit(BuildContext context, LocalUser u) async {
    final updated = await showDialog<LocalUser>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _LocalUserDialog(tenant: widget.tenant, existing: u),
    );
    if (updated == null || !context.mounted) return;
    ref.invalidate(localUsersProvider(widget.tenant));
  }

  Future<void> _toggleDisabled(BuildContext context, LocalUser u) async {
    if (!u.disabled) {
      final l = context.l10n;
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(l.localUserDisableTitle(u.email)),
          content: Text(l.localUserDisableBody),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
            FilledButton(
              key: const Key('confirm_disable_local_user'),
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(ctx).colorScheme.error,
                foregroundColor: Theme.of(ctx).colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(l.localUserDisable),
            ),
          ],
        ),
      );
      if (confirmed != true || !context.mounted) return;
    }
    final req = LocalUserRequest(
      portalRole: u.portalRole,
      devices: u.devices,
      allowedCidrs: u.allowedCidrs,
      allowedCountries: u.allowedCountries,
      disabled: !u.disabled,
    );
    final updated = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).updateLocalUser(widget.tenant, u.id, req),
    );
    if (updated != null) ref.invalidate(localUsersProvider(widget.tenant));
  }

  Future<void> _signOut(BuildContext context, LocalUser u) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.localUserSignOutTitle(u.email)),
        content: Text(l.localUserSignOutBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_sign_out_local_user'),
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.localUserSignOut),
          ),
        ],
      ),
    );
    if (confirmed != true || !context.mounted) return;
    final ok = await runAction<bool>(context, ref, () async {
      await ref.read(apiProvider).signOutLocalUser(widget.tenant, u.id);
      return true;
    });
    if (ok == true && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.localUserSignedOut(u.email))));
    }
  }

  Future<void> _reset(BuildContext context, LocalUser u) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.localUserResetTitle(u.email)),
        content: Text(l.localUserResetBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_reset_local_user'),
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.localUserReset),
          ),
        ],
      ),
    );
    if (confirmed != true || !context.mounted) return;
    final setup = await runAction(context, ref, () => ref.read(apiProvider).resetLocalUser(widget.tenant, u.id));
    if (setup == null || !context.mounted) return;
    ref.invalidate(localUsersProvider(widget.tenant));
    await _showSetupLinkDialog(context, setup);
  }

  Future<void> _delete(BuildContext context, LocalUser u) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.localUserDeleteTitle(u.email)),
        content: Text(l.localUserDeleteBody),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(l.actionCancel)),
          FilledButton(
            key: const Key('confirm_delete_local_user'),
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
      await ref.read(apiProvider).deleteLocalUser(widget.tenant, u.id);
      return true;
    });
    if (ok == true) ref.invalidate(localUsersProvider(widget.tenant));
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tenant = widget.tenant;
    final localUsers = ref.watch(localUsersProvider(tenant));
    return SectionCard(
      key: const Key('local_accounts_section'),
      title: l.localAccountsTitle,
      trailing: FilledButton.icon(
        key: const Key('local_user_add'),
        onPressed: () => _add(context),
        icon: const Icon(Icons.add),
        label: Text(l.localUserAdd),
      ),
      children: [
        AsyncBody(
          value: localUsers,
          onRetry: () => ref.invalidate(localUsersProvider(tenant)),
          builder: (list) => list.isEmpty
              ? EmptyState(text: l.localAccountsEmpty, icon: Icons.person_outline)
              : PagedTable<LocalUser>(
                  keyPrefix: 'local_users',
                  searchController: _search,
                  items: list,
                  matches: (u, q) =>
                      u.email.toLowerCase().contains(q) ||
                      u.name.toLowerCase().contains(q) ||
                      u.portalRole.toLowerCase().contains(q) ||
                      u.state.toLowerCase().contains(q) ||
                      u.id.toLowerCase().contains(q),
                  columns: [
                    DataColumn(label: Text(l.fieldEmail)),
                    DataColumn(label: Text(l.fieldName)),
                    DataColumn(label: Text(l.localUserColRole)),
                    DataColumn(label: Text(l.localUserColDevices)),
                    DataColumn(label: Text(l.fieldStatus)),
                    DataColumn(label: Text(l.localUserColNetworks)),
                    DataColumn(label: Text(l.localUserColCountries)),
                    const DataColumn(label: SizedBox.shrink()),
                  ],
                  buildRow: (u) => DataRow(
                    cells: [
                      DataCell(SelectableText(u.email)),
                      DataCell(Text(u.name.isEmpty ? '—' : u.name)),
                      DataCell(Text(_portalRoleLabel(l, u.portalRole))),
                      DataCell(
                        u.devices
                            ? StatusChip(
                                key: Key('local_user_devices_${u.id}'),
                                label: l.localUserDevicesChip,
                                color: scheme.primary,
                              )
                            : const Text('—'),
                      ),
                      DataCell(_stateChip(context, u)),
                      DataCell(
                        u.allowedCidrs.isEmpty
                            ? Text(l.localUserAny)
                            : SelectableText(
                                u.allowedCidrs.join(', '),
                                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                              ),
                      ),
                      DataCell(Text(u.allowedCountries.isEmpty ? l.localUserAny : u.allowedCountries.join(', '))),
                      DataCell(
                        Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            IconButton(
                              key: Key('local_user_edit_${u.id}'),
                              tooltip: l.actionEdit,
                              onPressed: () => _edit(context, u),
                              icon: const Icon(Icons.edit),
                            ),
                            IconButton(
                              key: Key('local_user_toggle_${u.id}'),
                              tooltip: u.disabled ? l.localUserEnable : l.localUserDisable,
                              onPressed: () => _toggleDisabled(context, u),
                              icon: Icon(u.disabled ? Icons.play_circle_outline : Icons.block),
                            ),
                            IconButton(
                              key: Key('local_user_sign_out_${u.id}'),
                              tooltip: l.localUserSignOut,
                              onPressed: () => _signOut(context, u),
                              icon: const Icon(Icons.logout),
                            ),
                            IconButton(
                              key: Key('local_user_reset_${u.id}'),
                              tooltip: l.localUserReset,
                              onPressed: () => _reset(context, u),
                              icon: const Icon(Icons.lock_reset),
                            ),
                            IconButton(
                              key: Key('local_user_delete_${u.id}'),
                              tooltip: l.actionDelete,
                              onPressed: () => _delete(context, u),
                              icon: Icon(Icons.delete_outline, color: scheme.error),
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
  }
}

class _LocalUserDialog extends ConsumerStatefulWidget {
  const _LocalUserDialog({required this.tenant, this.existing});

  final String tenant;
  final LocalUser? existing;

  @override
  ConsumerState<_LocalUserDialog> createState() => _LocalUserDialogState();
}

class _LocalUserDialogState extends ConsumerState<_LocalUserDialog> {
  static const _validRoles = ['', 'viewer', 'policy-editor', 'admin'];

  final _form = GlobalKey<FormState>();
  late final _email = TextEditingController(text: widget.existing?.email ?? '');
  late final _name = TextEditingController(text: widget.existing?.name ?? '');
  late final _networks = TextEditingController(text: widget.existing?.allowedCidrs.join(', ') ?? '');
  late final _countries = TextEditingController(text: widget.existing?.allowedCountries.join(', ') ?? '');
  late String _portalRole = _validRoles.contains(widget.existing?.portalRole) ? widget.existing!.portalRole : '';
  late bool _devices = widget.existing?.devices ?? false;
  bool _saving = false;

  @override
  void dispose() {
    _email.dispose();
    _name.dispose();
    _networks.dispose();
    _countries.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    if (!_form.currentState!.validate()) return;
    setState(() => _saving = true);
    final req = LocalUserRequest(
      email: widget.existing == null ? _email.text.trim() : '',
      name: _name.text.trim(),
      portalRole: _portalRole,
      devices: _devices,
      allowedCidrs: parseList(_networks.text),
      allowedCountries: parseCountries(_countries.text),
      disabled: widget.existing?.disabled ?? false,
    );
    if (widget.existing == null) {
      final setup = await runAction(context, ref, () => ref.read(apiProvider).createLocalUser(widget.tenant, req));
      if (!mounted) return;
      setState(() => _saving = false);
      if (setup != null) Navigator.pop(context, setup);
    } else {
      final updated = await runAction(
        context,
        ref,
        () => ref.read(apiProvider).updateLocalUser(widget.tenant, widget.existing!.id, req),
      );
      if (!mounted) return;
      setState(() => _saving = false);
      if (updated != null) Navigator.pop(context, updated);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tt = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;
    final isEdit = widget.existing != null;
    final hasCountries = parseCountries(_countries.text).isNotEmpty;

    return AlertDialog(
      title: Text(isEdit ? l.localUserEdit : l.localUserAdd),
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
                  key: const Key('local_user_email'),
                  controller: _email,
                  enabled: !_saving && !isEdit,
                  readOnly: isEdit,
                  keyboardType: TextInputType.emailAddress,
                  decoration: InputDecoration(labelText: l.fieldEmail, border: const OutlineInputBorder()),
                  validator: isEdit ? null : (s) => (s?.trim().contains('@') ?? false) ? null : l.fieldRequired,
                ),
                const SizedBox(height: 12),
                TextFormField(
                  key: const Key('local_user_name'),
                  controller: _name,
                  enabled: !_saving,
                  decoration: InputDecoration(labelText: l.fieldName, border: const OutlineInputBorder()),
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<String>(
                  key: const Key('local_user_role'),
                  isExpanded: true,
                  initialValue: _portalRole,
                  decoration: InputDecoration(labelText: l.localUserColRole, border: const OutlineInputBorder()),
                  items: [
                    DropdownMenuItem(value: '', child: Text(l.localUserRoleNone)),
                    DropdownMenuItem(value: 'viewer', child: Text(l.localUserRoleViewer)),
                    DropdownMenuItem(value: 'policy-editor', child: Text(l.localUserRolePolicyEditor)),
                    DropdownMenuItem(value: 'admin', child: Text(l.localUserRoleAdmin)),
                  ],
                  onChanged: _saving ? null : (v) => setState(() => _portalRole = v ?? ''),
                ),
                const SizedBox(height: 8),
                SwitchListTile(
                  key: const Key('local_user_devices'),
                  contentPadding: EdgeInsets.zero,
                  title: Text(l.localUserCanEnrolDevices),
                  value: _devices,
                  onChanged: _saving ? null : (v) => setState(() => _devices = v),
                ),
                const SizedBox(height: 8),
                TextFormField(
                  key: const Key('local_user_networks'),
                  controller: _networks,
                  enabled: !_saving,
                  minLines: 1,
                  maxLines: 4,
                  decoration: InputDecoration(
                    labelText: l.localUserColNetworks,
                    hintText: l.localUserNetworksHint,
                    helperText: l.localUserNetworksHelp,
                    helperMaxLines: 2,
                    border: const OutlineInputBorder(),
                  ),
                  validator: (s) {
                    for (final c in parseList(s ?? '')) {
                      final err = cidrError(c);
                      if (err != null) return err;
                    }
                    return null;
                  },
                ),
                const SizedBox(height: 12),
                TextFormField(
                  key: const Key('local_user_countries'),
                  controller: _countries,
                  enabled: !_saving,
                  decoration: InputDecoration(
                    labelText: l.localUserColCountries,
                    hintText: l.matchCountriesHint,
                    helperText: l.localUserCountriesHelp,
                    helperMaxLines: 2,
                    border: const OutlineInputBorder(),
                  ),
                  onChanged: (_) => setState(() {}),
                  validator: (s) {
                    for (final cc in parseCountries(s ?? '')) {
                      if (countryError(cc) != null) return l.matchCountriesInvalid(cc);
                    }
                    return null;
                  },
                ),
                if (hasCountries) ...[
                  const SizedBox(height: 6),
                  Text(
                    l.localUserCountriesGeoWarning,
                    key: const Key('local_user_countries_warning'),
                    style: tt.bodySmall?.copyWith(color: scheme.tertiary),
                  ),
                ],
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

/// Requests a provisioning key for a user and shows it once, with the enrollment QR code.
class ProvisioningKeyDialog extends ConsumerStatefulWidget {
  const ProvisioningKeyDialog({super.key, required this.tenant, required this.user});

  final String tenant;
  final AdminUser user;

  @override
  ConsumerState<ProvisioningKeyDialog> createState() => _ProvisioningKeyDialogState();
}

class _ProvisioningKeyDialogState extends ConsumerState<ProvisioningKeyDialog> {
  final _uses = TextEditingController(text: '1');
  final _hours = TextEditingController(text: '24');
  ProvisioningKey? _key;
  bool _busy = false;

  @override
  void dispose() {
    _uses.dispose();
    _hours.dispose();
    super.dispose();
  }

  Future<void> _generate() async {
    final uses = int.tryParse(_uses.text.trim()) ?? 1;
    final hours = int.tryParse(_hours.text.trim()) ?? 24;
    setState(() => _busy = true);
    final k = await runAction(
      context,
      ref,
      () => ref
          .read(apiProvider)
          .createProvisioningKey(
            widget.tenant,
            ProvisioningKeyRequest(userId: widget.user.id, maxUses: uses < 1 ? 1 : uses, validFor: hours * 3600),
          ),
    );
    if (mounted) {
      setState(() {
        _busy = false;
        _key = k;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final key = _key;
    return AlertDialog(
      title: Text(l.provTitle(widget.user.email.isEmpty ? widget.user.id : widget.user.email)),
      content: SizedBox(
        width: 440,
        child: SingleChildScrollView(child: key == null ? _request(context) : _result(context, key)),
      ),
      actions: [
        if (key == null) ...[
          TextButton(onPressed: () => Navigator.pop(context), child: Text(l.actionCancel)),
          FilledButton(onPressed: _busy ? null : _generate, child: Text(l.provGenerate)),
        ] else
          FilledButton(onPressed: () => Navigator.pop(context), child: Text(l.actionClose)),
      ],
    );
  }

  Widget _request(BuildContext context) {
    final l = context.l10n;
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        TextField(
          controller: _uses,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(labelText: l.provMaxUses, border: const OutlineInputBorder()),
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _hours,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(labelText: l.provValidHours, border: const OutlineInputBorder()),
        ),
      ],
    );
  }

  Widget _result(BuildContext context, ProvisioningKey key) {
    final l = context.l10n;
    final control = ref.watch(effectiveControlUrlProvider);
    final controlOk = controlUrlError(control) == null;
    final link = controlOk ? enrollLink(controlUrl: control, key: key.key) : null;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.provShownOnce, style: TextStyle(color: Theme.of(context).colorScheme.error)),
        const SizedBox(height: 12),
        OneTimeSecret(secret: key.key),
        const SizedBox(height: 4),
        Text(l.provExpires(formatTime(context, key.expiresAt)), style: Theme.of(context).textTheme.bodySmall),
        const SizedBox(height: 16),
        if (link != null) ...[
          Center(
            child: Container(
              color: Colors.white,
              padding: const EdgeInsets.all(12),
              child: QrImageView(key: const Key('enroll_qr'), data: link, size: 240),
            ),
          ),
          const SizedBox(height: 8),
          Text(l.provScan, textAlign: TextAlign.center),
          const SizedBox(height: 12),
          Text(l.provLink, style: Theme.of(context).textTheme.labelMedium),
          OneTimeSecret(secret: link),
        ] else
          Text(l.provNoControlUrl),
      ],
    );
  }
}

/// Confirms irreversible erasure of a user and all their data (ADR-0036).
class _EraseUserDialog extends StatefulWidget {
  const _EraseUserDialog({required this.user});

  final AdminUser user;

  @override
  State<_EraseUserDialog> createState() => _EraseUserDialogState();
}

class _EraseUserDialogState extends State<_EraseUserDialog> {
  final _controller = TextEditingController();

  String get _expected => widget.user.email.isNotEmpty ? widget.user.email : widget.user.id;

  bool get _matches => _controller.text == _expected;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final small = Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurfaceVariant);
    return AlertDialog(
      title: Text(l.usersEraseTitle(_expected)),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(l.usersEraseBody),
              const SizedBox(height: 12),
              Text(l.usersEraseAuditNote, style: small),
              const SizedBox(height: 8),
              Text(l.usersEraseIdpNote, style: small),
              const SizedBox(height: 16),
              TextField(
                key: const Key('erase_confirm_email'),
                controller: _controller,
                autofocus: true,
                decoration: InputDecoration(
                  labelText: l.usersEraseConfirmLabel(_expected),
                  border: const OutlineInputBorder(),
                ),
                onChanged: (_) => setState(() {}),
                onSubmitted: (_) {
                  if (_matches) Navigator.pop(context, true);
                },
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: Text(l.actionCancel)),
        FilledButton(
          key: const Key('confirm_erase_user'),
          style: FilledButton.styleFrom(backgroundColor: scheme.error, foregroundColor: scheme.onError),
          onPressed: _matches ? () => Navigator.pop(context, true) : null,
          child: Text(l.usersEraseData),
        ),
      ],
    );
  }
}
