import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../api/admin_models.dart';
import '../data/session.dart';
import '../l10n/app_localizations.dart';
import 'common.dart';
import 'theme.dart';

final _semVerRe = RegExp(
  r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)'
  r'(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?'
  r'(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$',
);

/// Reports whether [s] is empty or a valid semver without a leading "v".
bool isValidClientVersion(String s) {
  final t = s.trim();
  return t.isEmpty || _semVerRe.hasMatch(t);
}

final _domainLabelRe = RegExp(r'^[a-z0-9_-]+$');

bool _validDomainName(String s) {
  if (s.isEmpty || s.length > 253) return false;
  for (final label in s.split('.')) {
    if (label.isEmpty || label.length > 63) return false;
    if (!_domainLabelRe.hasMatch(label)) return false;
    if (label.startsWith('-') || label.endsWith('-')) return false;
  }
  return true;
}

/// Reports whether [pattern] matches [host] with the same rules as pkg/policy:
/// exact ("example.com") or suffix including the apex ("*.example.com"),
/// case-insensitive, stripping at most one trailing dot.
bool domainPatternMatches(String pattern, String host) {
  var p = pattern.toLowerCase();
  if (p.endsWith('.')) p = p.substring(0, p.length - 1);
  final wildcard = p.startsWith('*.');
  if (wildcard) p = p.substring(2);
  if (!_validDomainName(p)) return false;

  var h = host.toLowerCase();
  if (h.endsWith('.')) h = h.substring(0, h.length - 1);
  if (h.isEmpty || h.length > 253) return false;

  if (!wildcard) return h == p;
  return h == p || h.endsWith('.$p');
}

/// Reports whether any domain pattern in [patterns] matches [host].
bool domainsCoverHost(List<String> patterns, String host) => patterns.any((p) => domainPatternMatches(p, host));

/// Whether the policy screen should warn that restricted devices below the minimum client
/// version may not be able to reach the update hosts.
bool showMinClientVersionRemediationWarning(TenantPosturePolicy posture) =>
    posture.minClientVersion.trim().isNotEmpty && !domainsCoverHost(posture.remediationDomains, 'github.com');

/// Visual tone of the Update column cell.
enum DeviceUpdateTone { neutral, ok, progress, warning, error }

/// Computed label, tone and optional tooltip for one device's Update column cell.
class DeviceUpdateDisplay {
  const DeviceUpdateDisplay({
    required this.text,
    required this.tone,
    this.tooltip,
    this.isDash = false,
    this.isError = false,
  });

  final String text;
  final DeviceUpdateTone tone;
  final String? tooltip;
  final bool isDash;
  final bool isError;
}

/// Formats an update deadline in the local time zone as short date and 24-hour time.
String formatInstallBy(BuildContext context, DateTime t) {
  final tag = Localizations.localeOf(context).toLanguageTag();
  final local = t.toLocal();
  return '${DateFormat.MMMd(tag).format(local)}, ${DateFormat.Hm(tag).format(local)}';
}

/// Computes the Update column text for one device in the exact priority order required:
/// revoked/no data -> open request -> up to date -> no client version -> update by hand -> update available.
DeviceUpdateDisplay describeDeviceUpdate({
  required bool revoked,
  required ClientUpdateDevice? update,
  required AppLocalizations l10n,
  required String Function(DateTime) formatDeadline,
}) {
  if (revoked || update == null) {
    return const DeviceUpdateDisplay(text: '—', tone: DeviceUpdateTone.neutral, isDash: true);
  }

  final req = update.request;
  final status = update.status;

  if (req != null) {
    final matchesRequest = status != null && req.id.isNotEmpty && status.requestId == req.id;
    if (matchesRequest) {
      switch (status.phase) {
        case ClientUpdateStatus.phaseWaiting:
          final deadline = status.installBy;
          if (deadline != null) {
            return DeviceUpdateDisplay(
              text: l10n.deviceUpdateInstallsBy(formatDeadline(deadline)),
              tone: DeviceUpdateTone.progress,
            );
          }
          return DeviceUpdateDisplay(text: l10n.deviceUpdateWaitingForUser, tone: DeviceUpdateTone.progress);
        case ClientUpdateStatus.phaseDownloading:
        case ClientUpdateStatus.phaseVerifying:
        case ClientUpdateStatus.phaseInstalling:
          return DeviceUpdateDisplay(text: l10n.deviceUpdateUpdating, tone: DeviceUpdateTone.progress);
        case ClientUpdateStatus.phaseFailed:
          final err = status.error.trim();
          final text = err.isEmpty ? l10n.deviceUpdateFailed : l10n.deviceUpdateFailedWithError(err);
          return DeviceUpdateDisplay(text: text, tone: DeviceUpdateTone.error, tooltip: text, isError: true);
      }
    }
    if (status != null) {
      if (!status.canInstall) {
        return DeviceUpdateDisplay(text: l10n.deviceUpdateByHand, tone: DeviceUpdateTone.warning);
      }
      return DeviceUpdateDisplay(text: l10n.deviceUpdateRequested, tone: DeviceUpdateTone.progress);
    }
    if (update.clientVersion.isNotEmpty) {
      return DeviceUpdateDisplay(text: l10n.deviceUpdateByHand, tone: DeviceUpdateTone.warning);
    }
    return DeviceUpdateDisplay(text: l10n.deviceUpdateRequested, tone: DeviceUpdateTone.progress);
  }

  if (update.upToDate) {
    return DeviceUpdateDisplay(text: l10n.deviceUpdateUpToDate, tone: DeviceUpdateTone.ok);
  }
  if (update.clientVersion.isEmpty) {
    return DeviceUpdateDisplay(text: l10n.deviceUpdateUnknown, tone: DeviceUpdateTone.neutral);
  }
  if (status == null || !status.canInstall) {
    return DeviceUpdateDisplay(text: l10n.deviceUpdateByHand, tone: DeviceUpdateTone.warning);
  }
  return DeviceUpdateDisplay(text: l10n.deviceUpdateAvailable, tone: DeviceUpdateTone.progress);
}

/// Whether [device] can be selected for a client update request (not revoked and not up to date).
bool isDeviceSelectable(AdminDevice device, Map<String, ClientUpdateDevice>? updatesById) {
  if (device.revoked || updatesById == null) return false;
  final update = updatesById[device.id];
  if (update == null) return false;
  return !update.upToDate;
}

/// Drops any selected device IDs that disappeared, were revoked, or became up to date.
Set<String> pruneSelectedDeviceIds(
  Set<String> selected,
  List<AdminDevice> devices,
  Map<String, ClientUpdateDevice>? updatesById,
) {
  if (selected.isEmpty || updatesById == null) return const <String>{};
  final selectable = <String>{
    for (final d in devices)
      if (isDeviceSelectable(d, updatesById)) d.id,
  };
  return selected.intersection(selectable);
}

/// Whether [update] cannot self-install and must be updated by hand.
bool mustUpdateByHand(ClientUpdateDevice? update) {
  if (update == null) return false;
  final status = update.status;
  if (status != null) return !status.canInstall;
  return update.clientVersion.isNotEmpty;
}

/// Counts how many of [deviceIds] must be updated by hand.
int countUpdatesByHand(Iterable<String> deviceIds, Map<String, ClientUpdateDevice> updatesById) {
  var count = 0;
  for (final id in deviceIds) {
    if (mustUpdateByHand(updatesById[id])) count++;
  }
  return count;
}

/// Reports whether any device in [updatesById] has an open update request.
bool hasOpenClientUpdateRequest(Map<String, ClientUpdateDevice>? updatesById) {
  if (updatesById == null) return false;
  return updatesById.values.any((u) => u.request != null && u.request!.id.isNotEmpty);
}

/// Displays the update state of one device in the Devices table.
class DeviceUpdateChip extends StatelessWidget {
  const DeviceUpdateChip({super.key, required this.deviceId, required this.revoked, required this.update});

  final String deviceId;
  final bool revoked;
  final ClientUpdateDevice? update;

  static Color _colorFor(BuildContext context, DeviceUpdateTone tone) => switch (tone) {
    DeviceUpdateTone.ok => context.verdicts.allow,
    DeviceUpdateTone.progress => Theme.of(context).colorScheme.primary,
    DeviceUpdateTone.warning => context.verdicts.ask,
    DeviceUpdateTone.error => context.verdicts.block,
    DeviceUpdateTone.neutral => Theme.of(context).colorScheme.outline,
  };

  @override
  Widget build(BuildContext context) {
    final display = describeDeviceUpdate(
      revoked: revoked,
      update: update,
      l10n: context.l10n,
      formatDeadline: (t) => formatInstallBy(context, t),
    );
    if (display.isDash) {
      return Text(display.text, key: Key('device_update_$deviceId'));
    }
    if (display.isError) {
      return ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 260),
        child: Tooltip(
          key: Key('device_update_tooltip_$deviceId'),
          message: display.tooltip ?? display.text,
          child: Text(
            display.text,
            key: Key('device_update_$deviceId'),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(color: _colorFor(context, display.tone), fontWeight: FontWeight.w600),
          ),
        ),
      );
    }
    return StatusChip(
      key: Key('device_update_$deviceId'),
      label: display.text,
      color: _colorFor(context, display.tone),
    );
  }
}

/// Confirmation dialog for requesting a client update on selected devices.
class RequestClientUpdatesDialog extends ConsumerStatefulWidget {
  const RequestClientUpdatesDialog({
    super.key,
    required this.tenant,
    required this.deviceIds,
    required this.byHandCount,
    required this.effectiveVersion,
  });

  final String tenant;
  final List<String> deviceIds;
  final int byHandCount;
  final String effectiveVersion;

  @override
  ConsumerState<RequestClientUpdatesDialog> createState() => _RequestClientUpdatesDialogState();
}

class _RequestClientUpdatesDialogState extends ConsumerState<RequestClientUpdatesDialog> {
  late final TextEditingController _version = TextEditingController(text: widget.effectiveVersion);
  bool _sending = false;

  @override
  void dispose() {
    _version.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_sending || !isValidClientVersion(_version.text)) return;
    setState(() => _sending = true);
    final result = await runAction(
      context,
      ref,
      () => ref.read(apiProvider).requestClientUpdates(widget.tenant, widget.deviceIds, _version.text.trim()),
    );
    if (!mounted) return;
    if (result != null) {
      Navigator.pop(context, result);
    } else {
      setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final tt = Theme.of(context).textTheme;
    final valid = isValidClientVersion(_version.text);
    final helper = widget.effectiveVersion.isNotEmpty
        ? l.deviceUpdateDialogVersionHelp(widget.effectiveVersion)
        : l.deviceUpdateDialogVersionHelpEmpty;

    return AlertDialog(
      key: const Key('update_dialog'),
      title: Text(l.deviceUpdateDialogTitle),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const Key('update_dialog_version'),
                controller: _version,
                enabled: !_sending,
                decoration: InputDecoration(
                  labelText: l.deviceUpdateDialogVersion,
                  hintText: widget.effectiveVersion.isNotEmpty
                      ? widget.effectiveVersion
                      : l.clientUpdatesRecommendedVersionHint,
                  helperText: helper,
                  helperMaxLines: 2,
                  errorText: valid ? null : l.clientUpdatesErrorVersion,
                  border: const OutlineInputBorder(),
                ),
                onChanged: (_) => setState(() {}),
              ),
              const SizedBox(height: 12),
              Text(
                l.deviceUpdateDialogDeviceCount(widget.deviceIds.length),
                key: const Key('update_dialog_count'),
                style: tt.bodyMedium?.copyWith(fontWeight: FontWeight.w600),
              ),
              if (widget.byHandCount > 0) ...[
                const SizedBox(height: 8),
                Container(
                  key: const Key('update_dialog_by_hand'),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(color: scheme.tertiaryContainer, borderRadius: BorderRadius.circular(8)),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.info_outline, size: 18, color: scheme.onTertiaryContainer),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          l.deviceUpdateDialogByHandCount(widget.byHandCount),
                          style: tt.bodySmall?.copyWith(color: scheme.onTertiaryContainer),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              const SizedBox(height: 12),
              Text(
                l.deviceUpdateDialogUserImpact,
                key: const Key('update_dialog_user_impact'),
                style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('update_dialog_cancel'),
          onPressed: _sending ? null : () => Navigator.pop(context),
          child: Text(l.actionCancel),
        ),
        FilledButton(
          key: const Key('update_dialog_confirm'),
          onPressed: !_sending && valid ? _submit : null,
          child: Text(l.deviceUpdateDialogConfirm),
        ),
      ],
    );
  }
}

/// Asks for confirmation before cancelling an open client update request.
Future<bool> confirmCancelClientUpdate(BuildContext context, {required String deviceName}) async {
  final l = context.l10n;
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      key: const Key('cancel_update_dialog'),
      title: Text(l.deviceUpdateCancelTitle(deviceName)),
      content: Text(l.deviceUpdateCancelBody),
      actions: [
        TextButton(
          key: const Key('cancel_update_dismiss'),
          onPressed: () => Navigator.pop(ctx, false),
          child: Text(l.actionCancel),
        ),
        FilledButton(
          key: const Key('cancel_update_confirm'),
          onPressed: () => Navigator.pop(ctx, true),
          child: Text(l.deviceUpdateCancel),
        ),
      ],
    ),
  );
  return ok ?? false;
}
