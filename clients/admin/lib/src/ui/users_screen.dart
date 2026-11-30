import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../api/admin_models.dart';
import '../data/browser_nav.dart';
import '../data/enroll_link.dart';
import '../data/providers.dart';
import '../data/session.dart';
import 'common.dart';
import 'fields_dialog.dart';

class UsersScreen extends ConsumerWidget {
  const UsersScreen({super.key});

  static String _exportFileName(String userId, DateTime now) {
    final y = now.year.toString().padLeft(4, '0');
    final m = now.month.toString().padLeft(2, '0');
    final d = now.day.toString().padLeft(2, '0');
    return 'opensase-user-$userId-$y$m$d.json';
  }

  Future<void> _create(BuildContext context, WidgetRef ref, String tenant) async {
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
      () => ref.read(apiProvider).createUser(tenant, AdminUser(email: v['email']!, name: v['name']!)),
    );
    if (u != null) ref.invalidate(usersProvider(tenant));
  }

  Future<void> _export(BuildContext context, WidgetRef ref, String tenant, AdminUser u) async {
    final l = context.l10n;
    final json = await runAction(context, ref, () => ref.read(apiProvider).exportUser(tenant, u.id));
    if (json == null || !context.mounted) return;
    final name = _exportFileName(u.id, ref.read(clockProvider)());
    ref.read(browserDownloadProvider)(name, json);
    showSnack(context, l.usersExportSuccess(name));
  }

  Future<void> _erase(BuildContext context, WidgetRef ref, String tenant, AdminUser u) async {
    final l = context.l10n;
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _EraseUserDialog(user: u),
    );
    if (confirmed != true || !context.mounted) return;
    final erased = await runAction(context, ref, () => ref.read(apiProvider).eraseUser(tenant, u.id));
    if (erased == null || !context.mounted) return;
    final label = u.email.isEmpty ? u.id : u.email;
    showSnack(context, l.usersEraseSuccess(label, erased.devices.length, erased.flows, erased.experience));
    ref.invalidate(usersProvider(tenant));
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.l10n;
    return TenantScoped(
      builder: (tenant) {
        final users = ref.watch(usersProvider(tenant));
        return PageFrame(
          title: l.navUsers,
          actions: [
            IconButton(
              tooltip: l.actionRefresh,
              onPressed: () => ref.invalidate(usersProvider(tenant)),
              icon: const Icon(Icons.refresh),
            ),
            FilledButton.icon(
              onPressed: () => _create(context, ref, tenant),
              icon: const Icon(Icons.person_add),
              label: Text(l.usersCreate),
            ),
          ],
          child: AsyncBody(
            value: users,
            onRetry: () => ref.invalidate(usersProvider(tenant)),
            builder: (list) => list.isEmpty
                ? EmptyState(text: l.emptyNothingHere)
                : ScrollTable(
                    columns: [
                      DataColumn(label: Text(l.fieldId)),
                      DataColumn(label: Text(l.fieldEmail)),
                      DataColumn(label: Text(l.fieldName)),
                      const DataColumn(label: SizedBox.shrink()),
                    ],
                    rows: [
                      for (final u in list)
                        DataRow(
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
                                    onPressed: () => _export(context, ref, tenant, u),
                                    icon: const Icon(Icons.download),
                                  ),
                                  IconButton(
                                    key: Key('erase_${u.id}'),
                                    tooltip: l.usersEraseData,
                                    onPressed: () => _erase(context, ref, tenant, u),
                                    icon: Icon(Icons.delete_outline, color: Theme.of(context).colorScheme.error),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                    ],
                  ),
          ),
        );
      },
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
