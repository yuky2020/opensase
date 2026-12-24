import 'dart:convert';

import '../api/admin_models.dart';
import '../l10n/app_localizations.dart';

/// Maximum length of a policy save or restore note (matches internal/controlplane/policyhistory.go).
const maxPolicyNoteLength = 500;

/// What a selected policy version is compared against in the history screen.
enum PolicyCompareTarget { previous, current }

/// A group of diff entries that share the same policy section path.
class PolicyDiffGroup {
  const PolicyDiffGroup({required this.section, required this.entries});

  final String section;
  final List<PolicyDiffEntry> entries;
}

/// Groups [changes] by [PolicyDiffEntry.section], keeping the order of first appearance.
List<PolicyDiffGroup> groupPolicyDiffEntries(List<PolicyDiffEntry> changes) {
  final bySection = <String, List<PolicyDiffEntry>>{};
  final order = <String>[];
  for (final entry in changes) {
    final list = bySection[entry.section];
    if (list == null) {
      order.add(entry.section);
      bySection[entry.section] = [entry];
    } else {
      list.add(entry);
    }
  }
  return [for (final s in order) PolicyDiffGroup(section: s, entries: bySection[s]!)];
}

/// Formats a policy version actor the same way AuditScreen does, with a fallback for empty actors.
String formatPolicyActor(String actor, Map<String, String> tokenNames, AppLocalizations l) {
  if (actor.isEmpty) return l.policyHistoryUnknownAuthor;
  if (actor == 'super') return l.auditActorSuper;
  final id = actor.startsWith('token:') ? actor.substring(6) : actor;
  return tokenNames[id] ?? actor;
}

/// Returns a readable localized title for a policy diff [section] path, or [section] itself if unknown.
String policySectionTitle(String section, AppLocalizations l) {
  if (section.startsWith('posture.minOsVersion.')) {
    final os = section.substring('posture.minOsVersion.'.length);
    if (os.isNotEmpty) {
      return '${l.policyPosture} · ${l.postureMinOsVersion} ($os)';
    }
  }
  return switch (section) {
    'defaultAction' => l.policyDefaultAction,
    'allowUserRules' => l.policyAllowUserRules,
    'lockdown' => l.policyLockdown,
    'disableKillSwitch' => l.policySectionDisableKillSwitch,
    'excludedNetworks' => l.policyLocalNetworks,
    'localDomains' => l.policyLocalNames,
    'localMdns' => l.policyLocalNamesMdns,
    'enforceFullTunnel' => l.policyLocalNetworksEnforceFullTunnel,
    'rules' => l.policyRules,
    'apps' => l.policyApps,
    'privateApps' => l.navPrivateApps,
    'forwarding' => l.forwardingTitle,
    'categories' => l.navCategories,
    'safeSearch' => l.safeSearch,
    'customLists' => l.dnsCustomLists,
    'builtinLists' => l.dnsBuiltinLists,
    'decideDefault' => '${l.policyDecide} · ${l.policyDecideDefault}',
    'decideBlockDomains' => l.policyDecideBlockDomains,
    'decideBlockCidrs' => l.policyDecideBlockCidrs,
    'dns' => l.navDns,
    'dns.blockResponse' => '${l.navDns} · ${l.dnsBlockResponse}',
    'dns.blocklists' => '${l.navDns} · ${l.policyBlocklists}',
    'dns.allowDomains' => '${l.navDns} · ${l.dnsAllowDomains}',
    'dns.blockDomains' => '${l.navDns} · ${l.dnsBlockDomains}',
    'dns.redirectQueries' => '${l.navDns} · ${l.dnsRedirectQueries}',
    'dns.zone' => '${l.navDns} · ${l.dnsInternalZone}',
    'dns.records' => '${l.navDns} · ${l.dnsRecords}',
    'dns.forwarders' => '${l.navDns} · ${l.dnsForwarders}',
    'dns.logQueries' => '${l.navDns} · ${l.dnsLogQueries}',
    'saas' => l.navSaas,
    'saas.blockApps' => '${l.navSaas} · ${l.policySectionSaasBlockApps}',
    'saas.blockCategories' => '${l.navSaas} · ${l.policySectionSaasBlockCategories}',
    'saas.allowApps' => '${l.navSaas} · ${l.policySectionSaasAllowApps}',
    'web' => l.navWeb,
    'web.inspect' => '${l.navWeb} · ${l.webInspect}',
    'web.blockECH' => '${l.navWeb} · ${l.webBlockEch}',
    'web.bypass' => '${l.navWeb} · ${l.webBypass}',
    'web.rules' => '${l.navWeb} · ${l.webRules}',
    'web.headers' => '${l.navWeb} · ${l.webHeaders}',
    'web.dlp' => '${l.navWeb} · ${l.webDlp}',
    'web.malware' => '${l.navWeb} · ${l.secKindMalware}',
    'web.malware.uploads' => '${l.navWeb} · ${l.webAvUploads}',
    'web.malware.downloads' => '${l.navWeb} · ${l.webAvDownloads}',
    'web.malware.blockUnscanned' => '${l.navWeb} · ${l.webAvBlockUnscanned}',
    'web.categoryRules' => '${l.navWeb} · ${l.policySectionWebCategoryRules}',
    'web.failOpenUninspected' => '${l.navWeb} · ${l.webReadOnlyFailOpen}',
    'web.mcp' => '${l.navWeb} · ${l.policySectionWebMcp}',
    'mesh' => l.policySectionMesh,
    'mesh.rules' => l.policySectionMeshRules,
    'mesh.directLinks' => '${l.policySectionMesh} · ${l.policySectionMeshDirectLinks}',
    'ips' || 'ips.mode' => l.policyIps,
    'posture' => l.policyPosture,
    'posture.minOsVersion' => '${l.policyPosture} · ${l.postureMinOsVersion}',
    'posture.minClientVersion' => '${l.policyPosture} · ${l.postureMinClientVersion}',
    'posture.require' => '${l.policyPosture} · ${l.postureRequire}',
    'posture.restrict' => '${l.policyPosture} · ${l.postureRestrict}',
    'posture.remediationDomains' => '${l.policyPosture} · ${l.postureRemediationDomains}',
    _ => section,
  };
}

/// Reports whether a changed entry represents a boolean toggle.
bool isBooleanDiffChange(PolicyDiffEntry entry) => entry.oldValue is bool || entry.newValue is bool;

/// Reports whether [entry] carries plain-list additions or removals.
bool hasListDiffChanges(PolicyDiffEntry entry) =>
    entry.added.isNotEmpty || entry.removed.isNotEmpty || entry.addedCount > 0 || entry.removedCount > 0;

/// Reports whether [value] is a JSON object or array (worth expanding to formatted JSON).
bool isStructuredDiffValue(Object? value) => value is Map || value is List;

/// Formats one side (old or new) of a "changed" entry.
String formatChangedDiffSide(Object? value, {required bool isBool, required bool hidden, required AppLocalizations l}) {
  if (value == null) {
    return isBool ? l.policyDiffOff : l.policyDiffNotSet;
  }
  if (value is bool) {
    return value ? l.policyDiffOn : l.policyDiffOff;
  }
  return formatCompactDiffValue(value, hidden: hidden, l: l);
}

/// Renders a JSON value from a diff entry as compact readable plain text.
String formatCompactDiffValue(Object? value, {required bool hidden, required AppLocalizations l}) {
  if (value == null) return hidden ? l.policyDiffHiddenValue : l.policyDiffNotSet;
  if (value is bool) return value ? l.policyDiffOn : l.policyDiffOff;
  if (value is String) return value.isEmpty ? l.policyDiffNotSet : value;
  if (value is num) return '$value';
  if (value is List) {
    if (value.isEmpty) return l.policyDiffNotSet;
    final parts = <String>[
      for (final item in value)
        if (item is Map)
          '{${_formatMapEntries(item, hidden: hidden, l: l).join(', ')}}'
        else
          formatCompactDiffValue(item, hidden: hidden, l: l),
    ];
    return parts.join(', ');
  }
  if (value is Map) {
    final parts = _formatMapEntries(value, hidden: hidden, l: l);
    return parts.isEmpty ? '{}' : parts.join(' · ');
  }
  return '$value';
}

List<String> _formatMapEntries(
  Map<dynamic, dynamic> map, {
  required bool hidden,
  required AppLocalizations l,
  String prefix = '',
}) {
  final keys = [for (final k in map.keys) '$k']..sort();
  final parts = <String>[];
  for (final key in keys) {
    final v = map[key];
    final label = prefix.isEmpty ? key : '$prefix.$key';
    if (v == null) {
      if (hidden) parts.add('$label: ${l.policyDiffHiddenValue}');
      continue;
    }
    if (v is String) {
      if (v.isNotEmpty) parts.add('$label: $v');
      continue;
    }
    if (v is bool) {
      parts.add('$label: ${v ? l.policyDiffOn : l.policyDiffOff}');
      continue;
    }
    if (v is num) {
      parts.add('$label: $v');
      continue;
    }
    if (v is List) {
      if (v.isNotEmpty) {
        parts.add('$label: ${formatCompactDiffValue(v, hidden: hidden, l: l)}');
      }
      continue;
    }
    if (v is Map) {
      if (v.isNotEmpty) {
        parts.addAll(_formatMapEntries(v, hidden: hidden, l: l, prefix: label));
      }
      continue;
    }
    parts.add('$label: $v');
  }
  return parts;
}

/// Replaces null values in [value] with [hiddenLabel] when [hidden] is true, for JSON display.
Object? sanitizeHiddenForJson(Object? value, {required bool hidden, required String hiddenLabel}) {
  if (!hidden) return value;
  if (value == null) return hiddenLabel;
  if (value is List) {
    return [for (final item in value) sanitizeHiddenForJson(item, hidden: true, hiddenLabel: hiddenLabel)];
  }
  if (value is Map) {
    return <String, dynamic>{
      for (final e in value.entries) '${e.key}': sanitizeHiddenForJson(e.value, hidden: true, hiddenLabel: hiddenLabel),
    };
  }
  return value;
}

const _prettyJson = JsonEncoder.withIndent('  ');

/// Formats [value] as indented JSON, substituting hidden nulls with [hiddenLabel] when [hidden] is true.
String formatDiffJson(Object? value, {required bool hidden, required String hiddenLabel}) =>
    _prettyJson.convert(sanitizeHiddenForJson(value, hidden: hidden, hiddenLabel: hiddenLabel));

/// Returns the version marked as currently in force, or null if none is loaded.
PolicyVersion? findCurrentPolicyVersion(List<PolicyVersion> versions) {
  for (final v in versions) {
    if (v.current) return v;
  }
  return null;
}

/// Returns the next older version after [versionNumber] in a newest-first [versions] list, or null.
PolicyVersion? findNextOlderVersion(List<PolicyVersion> versions, int versionNumber) {
  final idx = versions.indexWhere((v) => v.version == versionNumber);
  if (idx < 0 || idx + 1 >= versions.length) return null;
  return versions[idx + 1];
}

/// Trims a policy note and strips line breaks so it stays a single line.
String cleanPolicyNote(String raw) => raw.replaceAll(RegExp(r'[\r\n]+'), ' ').trim();
