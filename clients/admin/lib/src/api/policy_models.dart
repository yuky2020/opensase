/// Dart mirror of pkg/policy/types.go (only the types the admin API carries).
/// Field names and omitempty behaviour match the Go struct tags exactly.
library;

import 'json.dart';

/// policy.Action values.
abstract final class Verdicts {
  static const allow = 'allow';
  static const block = 'block';
  static const ask = 'ask';
  static const all = [allow, block, ask];
}

/// policy.NetworkType values.
abstract final class Networks {
  static const all = ['wifi', 'cellular', 'roaming', 'ethernet', 'unknown'];
}

/// Protocols accepted in Match.Protocols by the evaluator.
abstract final class Protocols {
  static const all = ['tcp', 'udp', 'icmp', 'icmpv6'];
}

/// Decision layers, see pkg/api/types.go.
abstract final class Layers {
  static const all = ['tenant', 'user', 'app', 'lockdown', 'ztna', 'default', 'cloud', 'dns', 'ips'];
}

/// policy.IPSPolicy modes (ADR-0046).
abstract final class IpsModes {
  static const off = 'off';
  static const detect = 'detect';
  static const prevent = 'prevent';
  static const all = [off, detect, prevent];
}

/// policy.ForwardingTarget kinds (ADR-0060).
abstract final class ForwardingKinds {
  static const edge = 'edge';
  static const connector = 'connector';
  static const site = 'site';
  static const all = [edge, connector, site];
}

/// policy.ForwardingRule fallback values (ADR-0060).
abstract final class ForwardingFallbacks {
  static const block = 'block';
  static const edge = 'edge';
  static const all = [block, edge];
}

/// policy.IPSPolicy (ADR-0046).
class IpsPolicy {
  IpsPolicy({this.mode = ''});

  /// "off" | "detect" | "prevent" ("" means detect).
  String mode;

  String get effectiveMode => mode.isEmpty ? IpsModes.detect : mode;

  bool get isEmpty => mode.isEmpty;

  factory IpsPolicy.fromJson(Json j) => IpsPolicy(mode: str(j, 'mode'));

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'mode', mode);
    return j;
  }

  IpsPolicy copy() => IpsPolicy(mode: mode);
}

class PortRange {
  PortRange({required this.from, this.to = 0});

  int from;

  /// Inclusive; 0 means the same as [from].
  int to;

  int get effectiveTo => to == 0 ? from : to;

  factory PortRange.fromJson(Json j) => PortRange(from: integer(j, 'from'), to: integer(j, 'to'));

  Json toJson() => {'from': from, 'to': to};

  @override
  String toString() => effectiveTo == from ? '$from' : '$from-$effectiveTo';

  @override
  bool operator ==(Object other) => other is PortRange && other.from == from && other.to == to;

  @override
  int get hashCode => Object.hash(from, to);
}

class Match {
  Match({
    List<String>? apps,
    List<String>? networks,
    List<String>? protocols,
    List<String>? cidrs,
    List<PortRange>? ports,
    List<String>? domains,
    List<String>? countries,
    List<int>? asns,
    this.authMaxAge = 0,
    List<String>? srcCidrs,
    Map<String, dynamic>? extra,
  }) : apps = apps ?? [],
       networks = networks ?? [],
       protocols = protocols ?? [],
       cidrs = cidrs ?? [],
       ports = ports ?? [],
       domains = domains ?? [],
       countries = countries ?? [],
       asns = asns ?? [],
       srcCidrs = srcCidrs ?? [],
       extra = extra ?? {};

  List<String> apps;
  List<String> networks;
  List<String> protocols;
  List<String> cidrs;
  List<PortRange> ports;
  List<String> domains;
  List<String> countries;
  List<int> asns;

  /// Seconds (min 300, max 30 days; 0 = unset). Only valid on allow rules (ADR-0048).
  int authMaxAge;

  /// Source prefixes evaluated at the Edge only (routed sites and Workload Gateways, ADR-0041).
  List<String> srcCidrs;
  Map<String, dynamic> extra;

  bool get isEmpty =>
      apps.isEmpty &&
      networks.isEmpty &&
      protocols.isEmpty &&
      cidrs.isEmpty &&
      ports.isEmpty &&
      domains.isEmpty &&
      countries.isEmpty &&
      asns.isEmpty &&
      authMaxAge == 0 &&
      srcCidrs.isEmpty &&
      extra.isEmpty;

  factory Match.fromJson(Json j) {
    const known = {
      'apps',
      'networks',
      'protocols',
      'cidrs',
      'ports',
      'domains',
      'countries',
      'asns',
      'authMaxAge',
      'srcCidrs',
    };
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    return Match(
      apps: strList(j, 'apps'),
      networks: strList(j, 'networks'),
      protocols: strList(j, 'protocols'),
      cidrs: strList(j, 'cidrs'),
      ports: objList(j, 'ports', PortRange.fromJson),
      domains: strList(j, 'domains'),
      countries: strList(j, 'countries'),
      asns: intList(j, 'asns'),
      authMaxAge: integer(j, 'authMaxAge'),
      srcCidrs: strList(j, 'srcCidrs'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    putOmit(j, 'apps', apps);
    putOmit(j, 'networks', networks);
    putOmit(j, 'protocols', protocols);
    putOmit(j, 'cidrs', cidrs);
    putOmit(j, 'ports', [for (final p in ports) p.toJson()]);
    putOmit(j, 'domains', domains);
    putOmit(j, 'countries', countries);
    putOmit(j, 'asns', asns);
    putOmit(j, 'authMaxAge', authMaxAge);
    putOmit(j, 'srcCidrs', srcCidrs);
    return j;
  }
}

class Rule {
  Rule({
    this.id = '',
    this.source = 'tenant',
    this.priority = 0,
    this.action = Verdicts.block,
    Match? match,
    this.log = false,
    this.description = '',
    this.posture = '',
    Map<String, dynamic>? extra,
  }) : match = match ?? Match(),
       extra = extra ?? {};

  String id;
  String source;
  int priority;
  String action;
  Match match;
  bool log;
  String description;
  String posture;
  Map<String, dynamic> extra;

  factory Rule.fromJson(Json j) {
    const known = {'id', 'source', 'priority', 'action', 'match', 'log', 'description', 'posture'};
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    return Rule(
      id: str(j, 'id'),
      source: str(j, 'source'),
      priority: integer(j, 'priority'),
      action: str(j, 'action'),
      match: Match.fromJson(objOrEmpty(j, 'match')),
      log: boolean(j, 'log'),
      description: str(j, 'description'),
      posture: str(j, 'posture'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    j['id'] = id;
    j['source'] = source;
    j['priority'] = priority;
    j['action'] = action;
    j['match'] = match.toJson();
    j['log'] = log;
    putOmit(j, 'description', description);
    putOmit(j, 'posture', posture);
    return j;
  }

  Rule copy() => Rule.fromJson(toJson());
}

/// policy.ForwardingTarget (ADR-0060).
class ForwardingTarget {
  ForwardingTarget({
    this.kind = ForwardingKinds.edge,
    this.connectorGroup = '',
    this.site = '',
    Map<String, dynamic>? extra,
  }) : extra = extra ?? {};

  String kind;
  String connectorGroup;
  String site;
  Map<String, dynamic> extra;

  factory ForwardingTarget.fromJson(Json j) {
    const known = {'kind', 'connectorGroup', 'site'};
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    return ForwardingTarget(
      kind: str(j, 'kind'),
      connectorGroup: str(j, 'connectorGroup'),
      site: str(j, 'site'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    j['kind'] = kind;
    putOmit(j, 'connectorGroup', connectorGroup);
    putOmit(j, 'site', site);
    return j;
  }

  ForwardingTarget copy() => ForwardingTarget.fromJson(toJson());
}

/// policy.ForwardingRule (ADR-0060).
class ForwardingRule {
  ForwardingRule({
    this.id = '',
    this.priority = 0,
    this.description = '',
    Match? match,
    List<String>? users,
    List<String>? groups,
    this.posture = '',
    ForwardingTarget? via,
    this.fallback = '',
    Map<String, dynamic>? extra,
  }) : match = match ?? Match(),
       users = users ?? [],
       groups = groups ?? [],
       via = via ?? ForwardingTarget(),
       extra = extra ?? {};

  String id;
  int priority;
  String description;
  Match match;
  List<String> users;
  List<String> groups;
  String posture;
  ForwardingTarget via;
  String fallback;
  Map<String, dynamic> extra;

  factory ForwardingRule.fromJson(Json j) {
    const known = {'id', 'priority', 'description', 'match', 'users', 'groups', 'posture', 'via', 'fallback'};
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    return ForwardingRule(
      id: str(j, 'id'),
      priority: integer(j, 'priority'),
      description: str(j, 'description'),
      match: Match.fromJson(objOrEmpty(j, 'match')),
      users: strList(j, 'users'),
      groups: strList(j, 'groups'),
      posture: str(j, 'posture'),
      via: ForwardingTarget.fromJson(objOrEmpty(j, 'via')),
      fallback: str(j, 'fallback'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    j['id'] = id;
    j['priority'] = priority;
    putOmit(j, 'description', description);
    j['match'] = match.toJson();
    putOmit(j, 'users', users);
    putOmit(j, 'groups', groups);
    putOmit(j, 'posture', posture);
    j['via'] = via.toJson();
    putOmit(j, 'fallback', fallback);
    return j;
  }

  ForwardingRule copy() => ForwardingRule.fromJson(toJson());
}

class AppPolicy {
  AppPolicy({this.wifi = '', this.cellular = '', this.roaming = ''});

  String wifi;
  String cellular;
  String roaming;

  factory AppPolicy.fromJson(Json j) =>
      AppPolicy(wifi: str(j, 'wifi'), cellular: str(j, 'cellular'), roaming: str(j, 'roaming'));

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'wifi', wifi);
    putOmit(j, 'cellular', cellular);
    putOmit(j, 'roaming', roaming);
    return j;
  }
}

class Blocklist {
  Blocklist({this.id = '', this.name = '', this.category = '', List<String>? domains}) : domains = domains ?? [];

  String id;
  String name;
  String category;
  List<String> domains;

  factory Blocklist.fromJson(Json j) =>
      Blocklist(id: str(j, 'id'), name: str(j, 'name'), category: str(j, 'category'), domains: strList(j, 'domains'));

  Json toJson() => {'id': id, 'name': name, 'category': category, 'domains': domains};
}

class DnsRecord {
  DnsRecord({required this.name, required this.type, required this.value, this.ttl = 0});

  String name;

  /// A, AAAA, CNAME, TXT
  String type;
  String value;

  /// Seconds, default 300 (0 in JSON when omitted), at most 86400.
  int ttl;

  factory DnsRecord.fromJson(Json j) =>
      DnsRecord(name: str(j, 'name'), type: str(j, 'type'), value: str(j, 'value'), ttl: integer(j, 'ttl'));

  Json toJson() {
    final j = <String, dynamic>{'name': name, 'type': type, 'value': value};
    putOmit(j, 'ttl', ttl);
    return j;
  }

  DnsRecord copy() => DnsRecord(name: name, type: type, value: value, ttl: ttl);
}

class DnsForwarder {
  DnsForwarder({required this.zone, List<String>? servers, this.connectorGroup = ''}) : servers = servers ?? [];

  String zone;
  List<String> servers;
  String connectorGroup;

  factory DnsForwarder.fromJson(Json j) =>
      DnsForwarder(zone: str(j, 'zone'), servers: strList(j, 'servers'), connectorGroup: str(j, 'connectorGroup'));

  Json toJson() {
    final j = <String, dynamic>{'zone': zone, 'servers': servers};
    putOmit(j, 'connectorGroup', connectorGroup);
    return j;
  }

  DnsForwarder copy() => DnsForwarder(zone: zone, servers: [...servers], connectorGroup: connectorGroup);
}

class DnsPolicy {
  DnsPolicy({
    this.blockResponse = '',
    List<Blocklist>? blocklists,
    List<String>? allowDomains,
    List<String>? blockDomains,
    this.redirectQueries = false,
    this.zone = '',
    List<DnsRecord>? records,
    List<DnsForwarder>? forwarders,
    this.logQueries = false,
  }) : blocklists = blocklists ?? [],
       allowDomains = allowDomains ?? [],
       blockDomains = blockDomains ?? [],
       records = records ?? [],
       forwarders = forwarders ?? [];

  /// "nxdomain" | "zero" ("" means nxdomain).
  String blockResponse;
  List<Blocklist> blocklists;
  List<String> allowDomains;
  List<String> blockDomains;
  bool redirectQueries;
  String zone;
  List<DnsRecord> records;
  List<DnsForwarder> forwarders;
  bool logQueries;

  factory DnsPolicy.fromJson(Json j) => DnsPolicy(
    blockResponse: str(j, 'blockResponse'),
    blocklists: objList(j, 'blocklists', Blocklist.fromJson),
    allowDomains: strList(j, 'allowDomains'),
    blockDomains: strList(j, 'blockDomains'),
    redirectQueries: boolean(j, 'redirectQueries'),
    zone: str(j, 'zone'),
    records: objList(j, 'records', DnsRecord.fromJson),
    forwarders: objList(j, 'forwarders', DnsForwarder.fromJson),
    logQueries: boolean(j, 'logQueries'),
  );

  Json toJson() {
    final j = <String, dynamic>{
      'blockResponse': blockResponse,
      'blocklists': [for (final b in blocklists) b.toJson()],
    };
    putOmit(j, 'allowDomains', allowDomains);
    putOmit(j, 'blockDomains', blockDomains);
    if (redirectQueries) j['redirectQueries'] = true;
    putOmit(j, 'zone', zone);
    putOmit(j, 'records', [for (final r in records) r.toJson()]);
    putOmit(j, 'forwarders', [for (final f in forwarders) f.toJson()]);
    if (logQueries) j['logQueries'] = true;
    return j;
  }

  DnsPolicy copy() => DnsPolicy.fromJson(toJson());
}

/// policy.PrivateApp (ADR-0013, ADR-0049).
class PrivateApp {
  PrivateApp({
    this.id = '',
    this.name = '',
    List<String>? domains,
    List<PortRange>? ports,
    List<PortRange>? udpPorts,
    this.connectorGroup = '',
    this.posture = '',
    Map<String, dynamic>? extra,
  }) : domains = domains ?? [],
       ports = ports ?? [],
       udpPorts = udpPorts ?? [],
       extra = extra ?? {};

  String id;
  String name;
  List<String> domains;
  List<PortRange> ports;
  List<PortRange> udpPorts;
  String connectorGroup;
  String posture;
  Map<String, dynamic> extra;

  factory PrivateApp.fromJson(Json j) {
    const known = {'id', 'name', 'domains', 'ports', 'udpPorts', 'connectorGroup', 'posture'};
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    return PrivateApp(
      id: str(j, 'id'),
      name: str(j, 'name'),
      domains: strList(j, 'domains'),
      ports: objList(j, 'ports', PortRange.fromJson),
      udpPorts: objList(j, 'udpPorts', PortRange.fromJson),
      connectorGroup: str(j, 'connectorGroup'),
      posture: str(j, 'posture'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    j['id'] = id;
    j['name'] = name;
    j['domains'] = domains;
    j['ports'] = [for (final p in ports) p.toJson()];
    putOmit(j, 'udpPorts', [for (final p in udpPorts) p.toJson()]);
    j['connectorGroup'] = connectorGroup;
    putOmit(j, 'posture', posture);
    return j;
  }
}

class Flow {
  Flow({
    this.app = '',
    this.uid = 0,
    this.network = '',
    this.protocol = '',
    this.srcIp = '',
    this.dstIp = '',
    this.dstPort = 0,
    this.domain = '',
  });

  String app;
  int uid;
  String network;
  String protocol;
  String srcIp;
  String dstIp;
  int dstPort;
  String domain;

  factory Flow.fromJson(Json j) => Flow(
    app: str(j, 'app'),
    uid: integer(j, 'uid'),
    network: str(j, 'network'),
    protocol: str(j, 'protocol'),
    srcIp: str(j, 'srcIp'),
    dstIp: str(j, 'dstIp'),
    dstPort: integer(j, 'dstPort'),
    domain: str(j, 'domain'),
  );

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'app', app);
    putOmit(j, 'uid', uid);
    putOmit(j, 'network', network);
    j['protocol'] = protocol;
    putOmit(j, 'srcIp', srcIp);
    j['dstIp'] = dstIp;
    j['dstPort'] = dstPort;
    putOmit(j, 'domain', domain);
    return j;
  }
}

class Decision {
  Decision({this.action = '', this.ruleId = '', this.layer = '', this.log = false, this.reason = ''});

  String action;
  String ruleId;
  String layer;
  bool log;
  String reason;

  factory Decision.fromJson(Json j) => Decision(
    action: str(j, 'action'),
    ruleId: str(j, 'ruleId'),
    layer: str(j, 'layer'),
    log: boolean(j, 'log'),
    reason: str(j, 'reason'),
  );

  Json toJson() {
    final j = <String, dynamic>{'action': action};
    putOmit(j, 'ruleId', ruleId);
    j['layer'] = layer;
    j['log'] = log;
    putOmit(j, 'reason', reason);
    return j;
  }
}
