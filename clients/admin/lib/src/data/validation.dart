import '../api/admin_models.dart';
import '../api/policy_models.dart';
import 'parsers.dart';

/// One problem in a TenantPolicy. [field] uses the server's path syntax, e.g. "rules[2].match.cidrs[0]".
class PolicyIssue {
  const PolicyIssue(this.field, this.message);

  final String field;
  final String message;

  @override
  String toString() => '$field: $message';
}

/// Bounds of Match.authMaxAge in seconds (ADR-0048): 5 minutes to 30 days.
const minAuthMaxAge = 300;
const maxAuthMaxAge = 30 * 24 * 3600;

/// Default excluded networks when TenantPolicy.excludedNetworks is empty (ADR-0054).
const defaultExcludedNetworks = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fe80::/10'];

/// Maximum entries in TenantPolicy.excludedNetworks (ADR-0054).
const maxExcludedNetworks = 64;

/// Default local DNS suffixes when TenantPolicy.localDomains is empty (ADR-0058).
const defaultLocalDomains = ['lan', 'home', 'home.arpa', 'localdomain'];

/// Maximum entries in TenantPolicy.localDomains (ADR-0058).
const maxLocalDomains = 16;

/// The single localDomains entry that turns local names off (ADR-0058).
const noLocalDomains = '-';

final _dnsLabel = RegExp(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');

/// Checks one TenantPolicy.localDomains entry for syntax, mirroring the Control Plane
/// (ADR-0058). The public suffix and company domain checks stay on the server.
String? localDomainError(String entry) {
  const msg = 'is not a DNS name in lower case without leading or trailing dots';
  if (entry.isEmpty || entry.length > 253) return '"$entry" is not a DNS name';
  for (final label in entry.split('.')) {
    if (!_dnsLabel.hasMatch(label)) return '"$entry" $msg';
  }
  return null;
}

final _tunnelPrefixes = [parseCidr('100.64.0.0/10')!, parseCidr('fd7a:5a5e::/32')!];

final _privateAndLinkLocalPrefixes = [
  parseCidr('10.0.0.0/8')!,
  parseCidr('172.16.0.0/12')!,
  parseCidr('192.168.0.0/16')!,
  parseCidr('169.254.0.0/16')!,
  parseCidr('fc00::/7')!,
  parseCidr('fe80::/10')!,
];

/// Checks one TenantPolicy.excludedNetworks entry, mirroring the Control Plane (ADR-0054).
String? excludedNetworkError(String entry) {
  final p = parseCidr(entry);
  if (p == null) {
    if (entry.contains('%')) return 'zone not allowed in "$entry"';
    return 'invalid CIDR "$entry"';
  }
  if (p.is4In6) return 'IPv4-mapped IPv6 prefix "$entry" not allowed';
  final masked = p.masked();
  if (masked.canonical != entry) return '"$entry" is not in canonical form (want ${masked.canonical})';
  if (!p.isV6 && p.bits < 8) return 'IPv4 prefix "$entry" must be at least /8';
  if (p.isV6 && p.bits < 7) return 'IPv6 prefix "$entry" must be at least /7';
  for (final tp in _tunnelPrefixes) {
    if (tp.contains(masked)) return '"$entry" is inside the tunnel prefix ${tp.canonical}';
  }
  return null;
}

/// True when any valid entry in [cidrs] reaches outside private and link-local ranges (ADR-0054).
bool hasPublicExcludedNetwork(List<String> cidrs) {
  for (final entry in cidrs) {
    final p = parseCidr(entry);
    if (p == null || p.is4In6) continue;
    final masked = p.masked();
    if (!_privateAndLinkLocalPrefixes.any((r) => r.contains(masked))) return true;
  }
  return false;
}

/// Client-side mirror of the Control Plane's validateTenantPolicy plus the PrivateApp rules of
/// ADR-0013. The server stays authoritative; this only catches mistakes before the PUT.
List<PolicyIssue> validateTenantPolicy(TenantPolicy p) {
  final out = <PolicyIssue>[];
  void add(String f, String m) => out.add(PolicyIssue(f, m));

  if (p.defaultAction.isNotEmpty && !Verdicts.all.contains(p.defaultAction)) {
    add('defaultAction', 'invalid action "${p.defaultAction}"');
  }
  if (!['', Verdicts.allow, Verdicts.block].contains(p.decideDefault)) {
    add('decideDefault', 'must be allow or block, got "${p.decideDefault}"');
  }
  if (p.ips.mode.isNotEmpty && !IpsModes.all.contains(p.ips.mode)) {
    add('ips.mode', 'invalid mode "${p.ips.mode}" (off, detect, prevent)');
  }
  if (p.excludedNetworks.length > maxExcludedNetworks) {
    add('excludedNetworks', 'at most $maxExcludedNetworks entries');
  }
  for (var i = 0; i < p.excludedNetworks.length; i++) {
    final e = excludedNetworkError(p.excludedNetworks[i]);
    if (e != null) add('excludedNetworks[$i]', e);
  }
  final ld = p.localDomains;
  if (!(ld.length == 1 && ld.first == noLocalDomains)) {
    if (ld.length > maxLocalDomains) add('localDomains', 'at most $maxLocalDomains suffixes');
    for (var i = 0; i < ld.length; i++) {
      if (ld[i] == noLocalDomains) {
        add('localDomains[$i]', '"-" must be the only entry');
        continue;
      }
      final e = localDomainError(ld[i]);
      if (e != null) {
        add('localDomains[$i]', e);
      } else if (ld.sublist(0, i).contains(ld[i])) {
        add('localDomains[$i]', '"${ld[i]}" is listed twice');
      }
    }
  }

  final ruleIds = <String>{};
  for (var i = 0; i < p.rules.length; i++) {
    final r = p.rules[i];
    final f = 'rules[$i]';
    if (r.id.isEmpty) {
      add('$f.id', 'empty');
    } else if (!ruleIds.add(r.id)) {
      add('$f.id', 'duplicate rule id "${r.id}"');
    }
    if (r.source.isNotEmpty && r.source != 'tenant') add('$f.source', 'must be "tenant"');
    if (!Verdicts.all.contains(r.action)) add('$f.action', 'invalid action "${r.action}"');
    if (!['', 'compliant', 'noncompliant'].contains(r.posture)) {
      add('$f.posture', 'must be "compliant", "noncompliant" or empty');
    }
    final m = r.match;
    for (var j = 0; j < m.apps.length; j++) {
      if (m.apps[j].isEmpty) add('$f.match.apps[$j]', 'empty');
    }
    for (var j = 0; j < m.networks.length; j++) {
      if (!Networks.all.contains(m.networks[j])) add('$f.match.networks[$j]', 'invalid network "${m.networks[j]}"');
    }
    for (var j = 0; j < m.protocols.length; j++) {
      if (!Protocols.all.contains(m.protocols[j].toLowerCase())) {
        add('$f.match.protocols[$j]', 'invalid protocol "${m.protocols[j]}"');
      }
    }
    for (var j = 0; j < m.cidrs.length; j++) {
      final e = cidrError(m.cidrs[j]);
      if (e != null) add('$f.match.cidrs[$j]', e);
    }
    for (var j = 0; j < m.srcCidrs.length; j++) {
      final e = cidrError(m.srcCidrs[j]);
      if (e != null) add('$f.match.srcCidrs[$j]', e);
    }
    _ports(m.ports, '$f.match.ports', add);
    _domains(m.domains, '$f.match.domains', add);
    if (m.countries.length > 300) {
      add('$f.match.countries', 'more than 300 countries');
    }
    for (var j = 0; j < m.countries.length; j++) {
      final e = countryError(m.countries[j]);
      if (e != null) add('$f.match.countries[$j]', e);
    }
    if (m.asns.length > 1000) {
      add('$f.match.asns', 'more than 1000 ASNs');
    }
    for (var j = 0; j < m.asns.length; j++) {
      final e = asnError(m.asns[j]);
      if (e != null) add('$f.match.asns[$j]', e);
    }
    if (m.authMaxAge != 0) {
      if (m.authMaxAge < minAuthMaxAge || m.authMaxAge > maxAuthMaxAge) {
        add('$f.match.authMaxAge', 'must be between $minAuthMaxAge and $maxAuthMaxAge seconds');
      }
      if (r.action != Verdicts.allow) {
        add('$f.match.authMaxAge', 'only allowed on allow rules');
      }
    }
  }

  for (final e in p.apps.entries) {
    final f = 'apps[${e.key}]';
    if (e.key.isEmpty) add(f, 'empty package name');
    for (final a in [e.value.wifi, e.value.cellular, e.value.roaming]) {
      if (a.isNotEmpty && !Verdicts.all.contains(a)) add(f, 'invalid action "$a"');
    }
  }

  final dns = p.dns;
  if (!['', 'nxdomain', 'zero'].contains(dns.blockResponse)) {
    add('dns.blockResponse', 'invalid value "${dns.blockResponse}"');
  }
  _domains(dns.allowDomains, 'dns.allowDomains', add);
  _domains(dns.blockDomains, 'dns.blockDomains', add);
  final listIds = <String>{};
  for (var i = 0; i < dns.blocklists.length; i++) {
    final b = dns.blocklists[i];
    final f = 'dns.blocklists[$i]';
    if (b.id.isEmpty) {
      add('$f.id', 'empty');
    } else if (!listIds.add(b.id)) {
      add('$f.id', 'duplicate blocklist id "${b.id}"');
    }
    _domains(b.domains, '$f.domains', add);
  }

  _domains(p.decideBlockDomains, 'decideBlockDomains', add);
  for (var i = 0; i < p.decideBlockCidrs.length; i++) {
    final e = cidrError(p.decideBlockCidrs[i]);
    if (e != null) add('decideBlockCidrs[$i]', e);
  }
  _domains(p.posture.remediationDomains, 'posture.remediationDomains', add);

  out.addAll(validatePrivateApps(p.privateApps));
  return out;
}

/// Checks the ZTNA apps of a tenant (ADR-0013).
List<PolicyIssue> validatePrivateApps(List<TenantPrivateApp> apps) {
  final out = <PolicyIssue>[];
  void add(String f, String m) => out.add(PolicyIssue(f, m));
  final ids = <String>{};
  for (var i = 0; i < apps.length; i++) {
    final a = apps[i];
    final f = 'privateApps[$i]';
    if (!validId(a.id)) {
      add('$f.id', a.id.isEmpty ? 'empty' : 'invalid identifier "${a.id}"');
    } else if (!ids.add(a.id)) {
      add('$f.id', 'duplicate app id "${a.id}"');
    }
    if (!['', 'compliant', 'noncompliant'].contains(a.posture)) {
      add('$f.posture', 'must be "compliant", "noncompliant" or empty');
    }
    if (a.domains.isEmpty) add('$f.domains', 'at least one domain is required');
    _domains(a.domains, '$f.domains', add);
    if (a.ports.isEmpty && a.udpPorts.isEmpty) {
      add('$f.ports', 'at least one TCP or UDP port is required (empty means no access)');
    }
    _ports(a.ports, '$f.ports', add);
    _ports(a.udpPorts, '$f.udpPorts', add);
    // An empty connectorGroup means "default" on the server.
    for (var j = 0; j < a.users.length; j++) {
      if (a.users[j].trim().isEmpty) add('$f.users[$j]', 'empty');
    }
  }
  return out;
}

void _domains(List<String> ds, String field, void Function(String, String) add) {
  for (var i = 0; i < ds.length; i++) {
    final e = domainError(ds[i]);
    if (e != null) add('$field[$i]', e);
  }
}

void _ports(List<PortRange> ps, String field, void Function(String, String) add) {
  for (var i = 0; i < ps.length; i++) {
    final p = ps[i];
    if (p.from < 0 || p.from > 65535 || p.to < 0 || p.to > 65535) {
      add('$field[$i]', 'port out of range');
    } else if (p.effectiveTo < p.from) {
      add('$field[$i]', 'to ${p.to} < from ${p.from}');
    }
  }
}
