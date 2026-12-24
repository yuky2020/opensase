import '../api/admin_models.dart';

/// Kinds of security events derived from flow records (issue #26).
enum SecurityKind {
  dlp(FlowKinds.dlp),
  malware(FlowKinds.malware),
  url(FlowKinds.url),
  category(FlowKinds.category),
  safeSearch(FlowKinds.safeSearch),
  saas(FlowKinds.saas),
  inspection(FlowKinds.inspection);

  const SecurityKind(this.wire);

  /// Kind name used on the server in `/flows/search` and `/flows/counts`.
  final String wire;

  static SecurityKind? fromWire(String s) {
    for (final k in values) {
      if (k.wire == s) return k;
    }
    return null;
  }
}

/// The security event kind of a flow record, or null for an ordinary flow. Records never hold
/// the matched content (ADR-0019), only the rule, the host and the device.
SecurityKind? securityKind(FlowRecord r) {
  final rule = r.decision.ruleId;
  if (rule.startsWith('dlp:')) return SecurityKind.dlp;
  if (rule.startsWith('malware:')) return SecurityKind.malware;
  if (rule.startsWith('url:')) return SecurityKind.url;
  if (rule.startsWith('cat:')) return SecurityKind.category;
  if (rule.startsWith('safesearch:')) return SecurityKind.safeSearch;
  if (rule.startsWith('saas:') || rule.startsWith('dns:saas:')) return SecurityKind.saas;
  if (rule.startsWith('web:')) return SecurityKind.inspection;
  return null;
}
