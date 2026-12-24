/// Dart mirror of the admin wire types in pkg/api/types.go (plus AdminDevice from
/// internal/controlplane). Field names and omitempty behaviour match the Go struct tags.
library;

import 'json.dart';
import 'policy_models.dart';

class AdminTenant {
  AdminTenant({this.id = '', required this.name});

  String id;
  String name;

  factory AdminTenant.fromJson(Json j) => AdminTenant(id: str(j, 'id'), name: str(j, 'name'));

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'id', id);
    j['name'] = name;
    return j;
  }
}

class AdminUser {
  AdminUser({this.id = '', required this.email, required this.name});

  String id;
  String email;
  String name;

  factory AdminUser.fromJson(Json j) => AdminUser(id: str(j, 'id'), email: str(j, 'email'), name: str(j, 'name'));

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'id', id);
    j['email'] = email;
    j['name'] = name;
    return j;
  }
}

/// api.UserErased: reply to deleting a user (ADR-0036).
class UserErased {
  UserErased({List<String>? devices, this.flows = 0, this.experience = 0}) : devices = devices ?? [];

  List<String> devices;
  int flows;
  int experience;

  factory UserErased.fromJson(Json j) =>
      UserErased(devices: strList(j, 'devices'), flows: integer(j, 'flows'), experience: integer(j, 'experience'));

  Json toJson() => {'devices': devices, 'flows': flows, 'experience': experience};
}

class ProvisioningKeyRequest {
  ProvisioningKeyRequest({required this.userId, this.maxUses = 1, this.validFor = 86400});

  String userId;
  int maxUses;

  /// Seconds.
  int validFor;

  factory ProvisioningKeyRequest.fromJson(Json j) => ProvisioningKeyRequest(
    userId: str(j, 'userId'),
    maxUses: integer(j, 'maxUses'),
    validFor: integer(j, 'validForSeconds'),
  );

  Json toJson() => {'userId': userId, 'maxUses': maxUses, 'validForSeconds': validFor};
}

class ProvisioningKey {
  ProvisioningKey({required this.key, required this.userId, this.expiresAt});

  String key;
  String userId;
  DateTime? expiresAt;

  factory ProvisioningKey.fromJson(Json j) =>
      ProvisioningKey(key: str(j, 'key'), userId: str(j, 'userId'), expiresAt: time(j, 'expiresAt'));

  Json toJson() => {'key': key, 'userId': userId, 'expiresAt': goTime(expiresAt)};
}

/// api.TenantPrivateApp: an embedded policy.PrivateApp (fields flattened) plus Users.
class TenantPrivateApp extends PrivateApp {
  TenantPrivateApp({
    super.id,
    super.name,
    super.domains,
    super.ports,
    super.udpPorts,
    super.connectorGroup,
    super.posture,
    super.extra,
    List<String>? users,
  }) : users = users ?? [];

  /// User IDs or emails; empty means every user of the tenant.
  List<String> users;

  factory TenantPrivateApp.fromJson(Json j) {
    final p = PrivateApp.fromJson(j);
    p.extra.remove('users');
    return TenantPrivateApp(
      id: p.id,
      name: p.name,
      domains: p.domains,
      ports: p.ports,
      udpPorts: p.udpPorts,
      connectorGroup: p.connectorGroup,
      posture: p.posture,
      extra: p.extra,
      users: strList(j, 'users'),
    );
  }

  @override
  Json toJson() {
    final j = super.toJson();
    putOmit(j, 'users', users);
    return j;
  }

  TenantPrivateApp copy() => TenantPrivateApp.fromJson(toJson());
}

/// api.CustomList: domain blocklist downloaded from URL (issue #63).
class CustomList {
  CustomList({required this.id, this.title = '', required this.url});

  /// [a-z0-9-], unique in the tenant.
  String id;

  /// Display name.
  String title;

  /// https URL.
  String url;

  factory CustomList.fromJson(Json j) => CustomList(id: str(j, 'id'), title: str(j, 'title'), url: str(j, 'url'));

  Json toJson() {
    final j = <String, dynamic>{'id': id};
    putOmit(j, 'title', title);
    j['url'] = url;
    return j;
  }

  CustomList copy() => CustomList(id: id, title: title, url: url);
}

/// api.BuiltinBlocklist (GET /v1/admin/blocklists, issue #63).
class BuiltinBlocklist {
  BuiltinBlocklist({required this.id, required this.title, required this.url, required this.licence});

  String id;
  String title;
  String url;
  String licence;

  factory BuiltinBlocklist.fromJson(Json j) =>
      BuiltinBlocklist(id: str(j, 'id'), title: str(j, 'title'), url: str(j, 'url'), licence: str(j, 'licence'));

  Json toJson() => {'id': id, 'title': title, 'url': url, 'licence': licence};
}

/// api.TenantPolicy: the tenant layer.
class TenantPolicy {
  TenantPolicy({
    this.defaultAction = '',
    this.allowUserRules = false,
    this.lockdown = false,
    List<String>? excludedNetworks,
    this.enforceFullTunnel = false,
    List<String>? localDomains,
    this.localMdns = false,
    List<Rule>? rules,
    Map<String, AppPolicy>? apps,
    DnsPolicy? dns,
    List<TenantPrivateApp>? privateApps,
    List<String>? decideBlockDomains,
    List<String>? decideBlockCidrs,
    this.decideDefault = '',
    SaasPolicy? saas,
    WebPolicy? web,
    IpsPolicy? ips,
    TenantPosturePolicy? posture,
    List<String>? categories,
    this.safeSearch = false,
    List<CustomList>? customLists,
    List<String>? builtinLists,
    List<ForwardingRule>? forwarding,
    Map<String, dynamic>? extra,
  }) : saas = saas ?? SaasPolicy(),
       excludedNetworks = excludedNetworks ?? [],
       localDomains = localDomains ?? [],
       categories = categories ?? [],
       web = web ?? WebPolicy(),
       ips = ips ?? IpsPolicy(),
       posture = posture ?? TenantPosturePolicy(),
       rules = rules ?? [],
       apps = apps ?? {},
       dns = dns ?? DnsPolicy(),
       privateApps = privateApps ?? [],
       decideBlockDomains = decideBlockDomains ?? [],
       decideBlockCidrs = decideBlockCidrs ?? [],
       customLists = customLists ?? [],
       builtinLists = builtinLists ?? [],
       forwarding = forwarding ?? [],
       extra = extra ?? {};

  String defaultAction;
  bool allowUserRules;
  bool lockdown;

  /// CIDRs left outside the tunnel (ADR-0054); empty uses the default list.
  List<String> excludedNetworks;

  /// Send everything into the tunnel, local networks included (ADR-0054).
  bool enforceFullTunnel;

  /// DNS suffixes resolved by the device's own network while connected (ADR-0058). Empty: the
  /// default list; ['-']: none.
  List<String> localDomains;

  /// Permit mDNS (.local) on the physical interfaces while connected (ADR-0058).
  bool localMdns;
  List<Rule> rules;

  /// Key: Android package name.
  Map<String, AppPolicy> apps;
  DnsPolicy dns;
  List<TenantPrivateApp> privateApps;
  List<String> decideBlockDomains;
  List<String> decideBlockCidrs;

  /// allow | block ("" means the server default).
  String decideDefault;

  /// SaaS app control (ADR-0017).
  SaasPolicy saas;

  /// TLS inspection and web rules, enforced by the Edge (ADR-0018).
  WebPolicy web;

  /// Intrusion prevention mode on the Edge (ADR-0046).
  IpsPolicy ips;

  /// Posture policy (ADR-0035).
  TenantPosturePolicy posture;

  /// Web categories to block (ADR-0022), names from the loaded category list.
  List<String> categories;

  /// Force safe search and restricted video modes (ADR-0025).
  bool safeSearch;

  /// Domain blocklists downloaded by the Control Plane from URL (issue #63).
  List<CustomList> customLists;

  /// Built-in lists enabled by ID from the built-in catalog (issue #63).
  List<String> builtinLists;

  /// Forwarding rules choosing where flows to public destinations leave (ADR-0060).
  List<ForwardingRule> forwarding;

  /// Unknown JSON fields preserved across edits.
  Map<String, dynamic> extra;

  /// The ETag the policy was read at; sent as If-Match when saving. Not part of the JSON.
  String etag = '';

  factory TenantPolicy.fromJson(Json j) {
    const known = {
      'defaultAction',
      'allowUserRules',
      'lockdown',
      'excludedNetworks',
      'enforceFullTunnel',
      'localDomains',
      'localMdns',
      'rules',
      'apps',
      'dns',
      'privateApps',
      'decideBlockDomains',
      'decideBlockCidrs',
      'decideDefault',
      'saas',
      'web',
      'ips',
      'posture',
      'categories',
      'safeSearch',
      'customLists',
      'builtinLists',
      'forwarding',
    };
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    final apps = objOrEmpty(j, 'apps');
    return TenantPolicy(
      defaultAction: str(j, 'defaultAction'),
      allowUserRules: boolean(j, 'allowUserRules'),
      lockdown: boolean(j, 'lockdown'),
      excludedNetworks: strList(j, 'excludedNetworks'),
      enforceFullTunnel: boolean(j, 'enforceFullTunnel'),
      localDomains: strList(j, 'localDomains'),
      localMdns: boolean(j, 'localMdns'),
      rules: objList(j, 'rules', Rule.fromJson),
      apps: {for (final e in apps.entries) e.key: AppPolicy.fromJson(obj(e.value, 'apps.${e.key}'))},
      dns: DnsPolicy.fromJson(objOrEmpty(j, 'dns')),
      privateApps: objList(j, 'privateApps', TenantPrivateApp.fromJson),
      decideBlockDomains: strList(j, 'decideBlockDomains'),
      decideBlockCidrs: strList(j, 'decideBlockCidrs'),
      decideDefault: str(j, 'decideDefault'),
      saas: SaasPolicy.fromJson(objOrEmpty(j, 'saas')),
      web: WebPolicy.fromJson(objOrEmpty(j, 'web')),
      ips: IpsPolicy.fromJson(objOrEmpty(j, 'ips')),
      posture: TenantPosturePolicy.fromJson(objOrEmpty(j, 'posture')),
      categories: strList(j, 'categories'),
      safeSearch: boolean(j, 'safeSearch'),
      customLists: objList(j, 'customLists', CustomList.fromJson),
      builtinLists: strList(j, 'builtinLists'),
      forwarding: objList(j, 'forwarding', ForwardingRule.fromJson),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra)
      ..addAll({
        'defaultAction': defaultAction,
        'allowUserRules': allowUserRules,
        'lockdown': lockdown,
        'rules': [for (final r in rules) r.toJson()],
        'apps': {for (final e in apps.entries) e.key: e.value.toJson()},
        'dns': dns.toJson(),
      });
    putOmit(j, 'excludedNetworks', excludedNetworks);
    if (enforceFullTunnel) j['enforceFullTunnel'] = true;
    putOmit(j, 'localDomains', localDomains);
    if (localMdns) j['localMdns'] = true;
    putOmit(j, 'privateApps', [for (final p in privateApps) p.toJson()]);
    putOmit(j, 'decideBlockDomains', decideBlockDomains);
    putOmit(j, 'decideBlockCidrs', decideBlockCidrs);
    j['decideDefault'] = decideDefault;
    if (!saas.isEmpty) j['saas'] = saas.toJson();
    if (!web.isEmpty) j['web'] = web.toJson();
    if (!ips.isEmpty) j['ips'] = ips.toJson();
    if (!posture.isEmpty) j['posture'] = posture.toJson();
    putOmit(j, 'categories', categories);
    if (safeSearch) j['safeSearch'] = true;
    putOmit(j, 'customLists', [for (final l in customLists) l.toJson()]);
    putOmit(j, 'builtinLists', builtinLists);
    putOmit(j, 'forwarding', [for (final f in forwarding) f.toJson()]);
    return j;
  }

  TenantPolicy copy() => TenantPolicy.fromJson(toJson())..etag = etag;
}

/// api.FlowAlert: Suricata IPS alert attached to a flow record (ADR-0046).
class FlowAlert {
  FlowAlert({this.sid = 0, this.signature = '', this.category = '', this.severity = 0});

  int sid;
  String signature;
  String category;

  /// Suricata severity: 1 high, 2 medium, 3 low.
  int severity;

  factory FlowAlert.fromJson(Json j) => FlowAlert(
    sid: integer(j, 'sid'),
    signature: str(j, 'signature'),
    category: str(j, 'category'),
    severity: integer(j, 'severity'),
  );

  Json toJson() {
    final j = <String, dynamic>{'sid': sid, 'signature': signature};
    putOmit(j, 'category', category);
    j['severity'] = severity;
    return j;
  }
}

class FlowRecord {
  FlowRecord({
    this.start,
    this.end,
    Flow? flow,
    Decision? decision,
    this.bytesOut = 0,
    this.bytesIn = 0,
    this.where = '',
    this.deviceId = '',
    this.saasApp = '',
    List<String>? categories,
    this.alert,
    this.egress = '',
    this.forwardRule = '',
  }) : flow = flow ?? Flow(),
       decision = decision ?? Decision(),
       categories = categories ?? [];

  DateTime? start;
  DateTime? end;
  Flow flow;
  Decision decision;
  int bytesOut;
  int bytesIn;

  /// "device" | "edge" | "cloud".
  String where;
  String deviceId;

  /// Catalog app of the flow's hostname, set by the Control Plane (ADR-0017).
  String saasApp;

  /// Web categories of the flow's hostname, set by the Control Plane (issue #27).
  List<String> categories;

  /// Suricata IPS alert attached by the Edge (Decision.Layer "ips", ADR-0046).
  FlowAlert? alert;

  /// Where a forwarded flow left the network: `edge`, `connector:<id>` or `site:<id>` (ADR-0060).
  String egress;

  /// ID of the forwarding rule that matched (ADR-0060).
  String forwardRule;

  factory FlowRecord.fromJson(Json j) => FlowRecord(
    start: time(j, 'start'),
    end: time(j, 'end'),
    flow: Flow.fromJson(objOrEmpty(j, 'flow')),
    decision: Decision.fromJson(objOrEmpty(j, 'decision')),
    bytesOut: integer(j, 'bytesOut'),
    bytesIn: integer(j, 'bytesIn'),
    where: str(j, 'where'),
    deviceId: str(j, 'deviceId'),
    saasApp: str(j, 'saasApp'),
    categories: strList(j, 'categories'),
    alert: j['alert'] == null ? null : FlowAlert.fromJson(obj(j['alert'], 'alert')),
    egress: str(j, 'egress'),
    forwardRule: str(j, 'forwardRule'),
  );

  Json toJson() {
    final j = <String, dynamic>{
      'start': goTime(start),
      // Go's omitempty never omits a struct, so a zero End is written as the zero time.
      'end': goTime(end),
      'flow': flow.toJson(),
      'decision': decision.toJson(),
      'bytesOut': bytesOut,
      'bytesIn': bytesIn,
      'where': where,
    };
    putOmit(j, 'deviceId', deviceId);
    putOmit(j, 'saasApp', saasApp);
    putOmit(j, 'categories', categories);
    if (alert != null) j['alert'] = alert!.toJson();
    putOmit(j, 'egress', egress);
    putOmit(j, 'forwardRule', forwardRule);
    return j;
  }
}

class FlowBatch {
  FlowBatch({List<FlowRecord>? records}) : records = records ?? [];

  List<FlowRecord> records;

  factory FlowBatch.fromJson(Json j) => FlowBatch(records: objList(j, 'records', FlowRecord.fromJson));

  Json toJson() => {
    'records': [for (final r in records) r.toJson()],
  };
}

class AdminEdge {
  AdminEdge({required this.id, this.tenantId = '', this.revoked = false, this.createdAt});

  String id;

  /// Non-empty for a Private Edge bound to that tenant (ADR-0014).
  String tenantId;
  bool revoked;
  DateTime? createdAt;

  factory AdminEdge.fromJson(Json j) => AdminEdge(
    id: str(j, 'id'),
    tenantId: str(j, 'tenantId'),
    revoked: boolean(j, 'revoked'),
    createdAt: time(j, 'createdAt'),
  );

  Json toJson() => {
    'id': id,
    if (tenantId.isNotEmpty) 'tenantId': tenantId,
    'revoked': revoked,
    'createdAt': goTime(createdAt),
  };
}

/// internal/controlplane.AdminDevice (see the CONTRACT-CHANGE-REQUEST there).
class AdminDevice {
  AdminDevice({
    required this.id,
    this.userId = '',
    this.name = '',
    this.platform = '',
    this.revoked = false,
    this.createdAt,
  });

  String id;
  String userId;
  String name;
  String platform;
  bool revoked;
  DateTime? createdAt;

  factory AdminDevice.fromJson(Json j) => AdminDevice(
    id: str(j, 'id'),
    userId: str(j, 'userId'),
    name: str(j, 'name'),
    platform: str(j, 'platform'),
    revoked: boolean(j, 'revoked'),
    createdAt: time(j, 'createdAt'),
  );

  Json toJson() => {
    'id': id,
    'userId': userId,
    'name': name,
    'platform': platform,
    'revoked': revoked,
    'createdAt': goTime(createdAt),
  };
}

/// api.DevicePosture: device posture report (ADR-0035).
class DevicePosture {
  DevicePosture({
    this.os = '',
    this.osVersion = '',
    this.clientVersion = '',
    this.diskEncrypted,
    this.screenLock,
    this.firewall,
    this.managed,
    this.bootTime,
    this.collectedAt,
    List<String>? failing,
    this.reportedAt,
    Map<String, dynamic>? extra,
  }) : failing = failing ?? [],
       extra = extra ?? {};

  String os;
  String osVersion;
  String clientVersion;
  bool? diskEncrypted;
  bool? screenLock;
  bool? firewall;
  bool? managed;
  DateTime? bootTime;
  DateTime? collectedAt;
  List<String> failing;
  DateTime? reportedAt;
  Map<String, dynamic> extra;

  bool get isCompliant => failing.isEmpty;

  factory DevicePosture.fromJson(Json j) {
    const known = {
      'os',
      'osVersion',
      'clientVersion',
      'diskEncrypted',
      'screenLock',
      'firewall',
      'managed',
      'bootTime',
      'collectedAt',
      'failing',
      'reportedAt',
    };
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    bool? optBool(String key) {
      final v = j[key];
      return v is bool ? v : null;
    }

    return DevicePosture(
      os: str(j, 'os'),
      osVersion: str(j, 'osVersion'),
      clientVersion: str(j, 'clientVersion'),
      diskEncrypted: optBool('diskEncrypted'),
      screenLock: optBool('screenLock'),
      firewall: optBool('firewall'),
      managed: optBool('managed'),
      bootTime: time(j, 'bootTime'),
      collectedAt: time(j, 'collectedAt'),
      failing: strList(j, 'failing'),
      reportedAt: time(j, 'reportedAt'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    putOmit(j, 'os', os);
    putOmit(j, 'osVersion', osVersion);
    putOmit(j, 'clientVersion', clientVersion);
    if (diskEncrypted != null) j['diskEncrypted'] = diskEncrypted;
    if (screenLock != null) j['screenLock'] = screenLock;
    if (firewall != null) j['firewall'] = firewall;
    if (managed != null) j['managed'] = managed;
    if (bootTime != null) j['bootTime'] = goTime(bootTime);
    if (collectedAt != null) j['collectedAt'] = goTime(collectedAt);
    putOmit(j, 'failing', failing);
    if (reportedAt != null) j['reportedAt'] = goTime(reportedAt);
    return j;
  }
}

class AdminConnectorRequest {
  AdminConnectorRequest({required this.name, this.group = ''});

  String name;

  /// "" means "default" on the server.
  String group;

  factory AdminConnectorRequest.fromJson(Json j) => AdminConnectorRequest(name: str(j, 'name'), group: str(j, 'group'));

  Json toJson() => {'name': name, 'group': group};
}

class AdminConnector {
  AdminConnector({
    required this.id,
    this.tenantId = '',
    this.name = '',
    this.group = '',
    this.revoked = false,
    this.createdAt,
    this.lastSeen,
  });

  /// A Connector counts as online if an Edge reported it within this window.
  static const onlineWindow = Duration(minutes: 2);

  String id;
  String tenantId;
  String name;
  String group;
  bool revoked;
  DateTime? createdAt;
  DateTime? lastSeen;

  bool isOnline(DateTime now) => !revoked && lastSeen != null && now.difference(lastSeen!) <= onlineWindow;

  factory AdminConnector.fromJson(Json j) => AdminConnector(
    id: str(j, 'id'),
    tenantId: str(j, 'tenantId'),
    name: str(j, 'name'),
    group: str(j, 'group'),
    revoked: boolean(j, 'revoked'),
    createdAt: time(j, 'createdAt'),
    lastSeen: time(j, 'lastSeen'),
  );

  Json toJson() => {
    'id': id,
    'tenantId': tenantId,
    'name': name,
    'group': group,
    'revoked': revoked,
    'createdAt': goTime(createdAt),
    'lastSeen': goTime(lastSeen),
  };
}

class AdminConnectorCreated {
  AdminConnectorCreated({required this.connector, required this.provisioningKey});

  AdminConnector connector;
  String provisioningKey;

  factory AdminConnectorCreated.fromJson(Json j) => AdminConnectorCreated(
    connector: AdminConnector.fromJson(objOrEmpty(j, 'connector')),
    provisioningKey: str(j, 'provisioningKey'),
  );

  Json toJson() => {'connector': connector.toJson(), 'provisioningKey': provisioningKey};
}

/// The signed-in admin (GET /v1/admin/whoami). A tenant admin (ST-03) sees only its tenant and
/// cannot create tenants or manage Edges.
class AdminIdentity {
  AdminIdentity({required this.role, this.tenantId = '', this.tokenId = '', this.tenantRole = ''});

  String role;
  String tenantId;
  String tokenId;

  /// admin | policy-editor | viewer for a tenant token (ADR-0027).
  String tenantRole;

  bool get isSuper => role == 'super';

  factory AdminIdentity.fromJson(Json j) => AdminIdentity(
    role: str(j, 'role'),
    tenantId: str(j, 'tenantId'),
    tokenId: str(j, 'tokenId'),
    tenantRole: str(j, 'tenantRole'),
  );

  Json toJson() {
    final j = <String, dynamic>{'role': role};
    putOmit(j, 'tenantId', tenantId);
    putOmit(j, 'tokenId', tokenId);
    putOmit(j, 'tenantRole', tenantRole);
    return j;
  }
}

/// A tenant admin token, without its secret.
class AdminToken {
  AdminToken({
    required this.id,
    required this.tenantId,
    required this.name,
    this.createdAt,
    this.expiresAt,
    this.revoked = false,
    this.lastUsed,
    this.role = 'admin',
  });

  String id;
  String tenantId;
  String name;
  DateTime? createdAt;
  DateTime? expiresAt;
  bool revoked;
  DateTime? lastUsed;

  /// admin | policy-editor | viewer (ADR-0027).
  String role;

  bool isExpired(DateTime now) => expiresAt != null && !now.isBefore(expiresAt!);

  factory AdminToken.fromJson(Json j) => AdminToken(
    id: str(j, 'id'),
    tenantId: str(j, 'tenantId'),
    name: str(j, 'name'),
    createdAt: time(j, 'createdAt'),
    expiresAt: time(j, 'expiresAt'),
    revoked: boolean(j, 'revoked'),
    lastUsed: time(j, 'lastUsed'),
    role: str(j, 'role'),
  );

  Json toJson() {
    final j = <String, dynamic>{
      'id': id,
      'tenantId': tenantId,
      'name': name,
      'createdAt': goTime(createdAt),
      'expiresAt': goTime(expiresAt),
      'revoked': revoked,
      'role': role,
    };
    if (lastUsed != null) j['lastUsed'] = goTime(lastUsed);
    return j;
  }
}

/// The reply to admin token creation; [token] is shown only once.
class AdminTokenCreated {
  AdminTokenCreated({required this.adminToken, required this.token});

  AdminToken adminToken;
  String token;

  factory AdminTokenCreated.fromJson(Json j) =>
      AdminTokenCreated(adminToken: AdminToken.fromJson(j), token: str(j, 'token'));
}

/// One admin write (ADR-0016 audit log).
class AuditEntry {
  AuditEntry({
    required this.id,
    this.at,
    required this.actor,
    this.tenantId = '',
    required this.method,
    required this.path,
    required this.status,
  });

  int id;
  DateTime? at;
  String actor;
  String tenantId;
  String method;
  String path;
  int status;

  bool get ok => status >= 200 && status < 300;

  factory AuditEntry.fromJson(Json j) => AuditEntry(
    id: integer(j, 'id'),
    at: time(j, 'at'),
    actor: str(j, 'actor'),
    tenantId: str(j, 'tenantId'),
    method: str(j, 'method'),
    path: str(j, 'path'),
    status: integer(j, 'status'),
  );

  Json toJson() {
    final j = <String, dynamic>{'id': id, 'at': goTime(at), 'actor': actor};
    putOmit(j, 'tenantId', tenantId);
    j['method'] = method;
    j['path'] = path;
    j['status'] = status;
    return j;
  }
}

/// TenantPolicy.saas: block catalog apps or whole categories (ADR-0017).
class SaasPolicy {
  SaasPolicy({List<String>? blockApps, List<String>? blockCategories, List<String>? allowApps})
    : blockApps = blockApps ?? [],
      blockCategories = blockCategories ?? [],
      allowApps = allowApps ?? [];

  List<String> blockApps;
  List<String> blockCategories;

  /// Exempt from blockCategories (not from blockApps).
  List<String> allowApps;

  bool get isEmpty => blockApps.isEmpty && blockCategories.isEmpty && allowApps.isEmpty;

  /// Whether [app] of [category] is blocked by this policy.
  bool blocks(String app, String category) =>
      blockApps.contains(app) || (blockCategories.contains(category) && !allowApps.contains(app));

  factory SaasPolicy.fromJson(Json j) => SaasPolicy(
    blockApps: strList(j, 'blockApps'),
    blockCategories: strList(j, 'blockCategories'),
    allowApps: strList(j, 'allowApps'),
  );

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'blockApps', blockApps);
    putOmit(j, 'blockCategories', blockCategories);
    putOmit(j, 'allowApps', allowApps);
    return j;
  }
}

/// TenantPolicy.posture: tenant posture policy (ADR-0035).
class TenantPosturePolicy {
  TenantPosturePolicy({
    Map<String, String>? minOsVersion,
    this.minClientVersion = '',
    List<String>? require,
    this.restrict = false,
    List<String>? remediationDomains,
    Map<String, dynamic>? extra,
  }) : minOsVersion = minOsVersion ?? {},
       require = require ?? [],
       remediationDomains = remediationDomains ?? [],
       extra = extra ?? {};

  Map<String, String> minOsVersion;
  String minClientVersion;
  List<String> require;
  bool restrict;
  List<String> remediationDomains;
  Map<String, dynamic> extra;

  bool get isEmpty =>
      minOsVersion.isEmpty &&
      minClientVersion.isEmpty &&
      require.isEmpty &&
      !restrict &&
      remediationDomains.isEmpty &&
      extra.isEmpty;

  factory TenantPosturePolicy.fromJson(Json j) {
    const known = {'minOsVersion', 'minClientVersion', 'require', 'restrict', 'remediationDomains'};
    final extra = <String, dynamic>{
      for (final e in j.entries)
        if (!known.contains(e.key)) e.key: e.value,
    };
    final minOs = objOrEmpty(j, 'minOsVersion');
    return TenantPosturePolicy(
      minOsVersion: {for (final e in minOs.entries) e.key: e.value?.toString() ?? ''},
      minClientVersion: str(j, 'minClientVersion'),
      require: strList(j, 'require'),
      restrict: boolean(j, 'restrict'),
      remediationDomains: strList(j, 'remediationDomains'),
      extra: extra,
    );
  }

  Json toJson() {
    final j = Map<String, dynamic>.from(extra);
    putOmit(j, 'minOsVersion', minOsVersion);
    putOmit(j, 'minClientVersion', minClientVersion);
    putOmit(j, 'require', require);
    if (restrict) j['restrict'] = true;
    putOmit(j, 'remediationDomains', remediationDomains);
    return j;
  }

  TenantPosturePolicy copy() => TenantPosturePolicy.fromJson(toJson());
}

/// One entry of the built-in SaaS catalog.
class SaasApp {
  SaasApp({required this.id, required this.name, required this.category, List<String>? domains})
    : domains = domains ?? [];

  String id;
  String name;
  String category;
  List<String> domains;

  factory SaasApp.fromJson(Json j) =>
      SaasApp(id: str(j, 'id'), name: str(j, 'name'), category: str(j, 'category'), domains: strList(j, 'domains'));

  Json toJson() => {'id': id, 'name': name, 'category': category, 'domains': domains};
}

/// policy.WebPolicy: TLS inspection, URL rules and injected request headers (ADR-0018).
class WebPolicy {
  WebPolicy({
    this.inspect = false,
    this.blockEch = false,
    List<String>? bypass,
    List<WebRule>? rules,
    List<WebHeader>? headers,
    List<DlpRule>? dlp,
    MalwarePolicy? malware,
    List<CategoryRule>? categoryRules,
    this.failOpenUninspected = false,
    List<dynamic>? mcp,
  }) : malware = malware ?? MalwarePolicy(),
       categoryRules = categoryRules ?? [],
       bypass = bypass ?? [],
       rules = rules ?? [],
       headers = headers ?? [],
       dlp = dlp ?? [],
       mcp = mcp ?? [];

  /// Decrypt TLS at the Edge. Without it, rules and headers apply to plain HTTP only.
  bool inspect;

  /// Remove ECH configurations from DNS HTTPS/SVCB answers at the Edge (ADR-0030).
  bool blockEch;

  /// Domains never decrypted (pinned apps, banking, health).
  List<String> bypass;

  /// First match decides; no match allows.
  List<WebRule> rules;
  List<WebHeader> headers;

  /// Request body scanning (ADR-0019).
  List<DlpRule> dlp;

  /// Malware scanning (ADR-0020).
  MalwarePolicy malware;

  /// Category outcomes other than block: read-only browsing (ADR-0057) or isolation (ADR-0059).
  List<CategoryRule> categoryRules;

  /// Let hosts whose outcome needs inspection through when the Edge cannot inspect them.
  bool failOpenUninspected;

  /// MCP rules as raw JSON, kept as received until the portal has an editor for them.
  List<dynamic> mcp;

  /// Categories with the read-only outcome.
  List<String> get readOnlyCategories => [
    for (final r in categoryRules)
      if (r.action == 'readonly') r.category,
  ];

  /// Whether any URL rule or category has the read-only outcome.
  bool get usesReadOnly => rules.any((r) => r.action == 'readonly') || readOnlyCategories.isNotEmpty;

  /// Categories with the isolate outcome (ADR-0059).
  List<String> get isolateCategories => [
    for (final r in categoryRules)
      if (r.action == 'isolate') r.category,
  ];

  /// Whether any URL rule or category has the isolate outcome.
  bool get usesIsolate => rules.any((r) => r.action == 'isolate') || isolateCategories.isNotEmpty;

  bool get isEmpty =>
      !inspect &&
      !blockEch &&
      bypass.isEmpty &&
      rules.isEmpty &&
      headers.isEmpty &&
      dlp.isEmpty &&
      malware.isEmpty &&
      categoryRules.isEmpty &&
      !failOpenUninspected &&
      mcp.isEmpty;

  factory WebPolicy.fromJson(Json j) => WebPolicy(
    inspect: boolean(j, 'inspect'),
    blockEch: boolean(j, 'blockECH'),
    bypass: strList(j, 'bypass'),
    rules: objList(j, 'rules', WebRule.fromJson),
    headers: objList(j, 'headers', WebHeader.fromJson),
    dlp: objList(j, 'dlp', DlpRule.fromJson),
    malware: MalwarePolicy.fromJson(objOrEmpty(j, 'malware')),
    categoryRules: objList(j, 'categoryRules', CategoryRule.fromJson),
    failOpenUninspected: boolean(j, 'failOpenUninspected'),
    mcp: j['mcp'] is List ? List<dynamic>.from(j['mcp'] as List) : <dynamic>[],
  );

  Json toJson() {
    final j = <String, dynamic>{};
    if (inspect) j['inspect'] = true;
    if (blockEch) j['blockECH'] = true;
    putOmit(j, 'bypass', bypass);
    putOmit(j, 'rules', [for (final r in rules) r.toJson()]);
    putOmit(j, 'headers', [for (final h in headers) h.toJson()]);
    putOmit(j, 'dlp', [for (final d in dlp) d.toJson()]);
    if (!malware.isEmpty) j['malware'] = malware.toJson();
    putOmit(j, 'categoryRules', [for (final r in categoryRules) r.toJson()]);
    if (failOpenUninspected) j['failOpenUninspected'] = true;
    putOmit(j, 'mcp', mcp);
    return j;
  }

  WebPolicy copyWith({
    bool? inspect,
    bool? blockEch,
    List<String>? bypass,
    List<WebRule>? rules,
    List<WebHeader>? headers,
    List<DlpRule>? dlp,
    MalwarePolicy? malware,
    List<CategoryRule>? categoryRules,
    bool? failOpenUninspected,
    List<dynamic>? mcp,
  }) => WebPolicy(
    inspect: inspect ?? this.inspect,
    blockEch: blockEch ?? this.blockEch,
    bypass: bypass ?? this.bypass,
    rules: rules ?? this.rules,
    headers: headers ?? this.headers,
    dlp: dlp ?? this.dlp,
    malware: malware ?? this.malware,
    categoryRules: categoryRules ?? this.categoryRules,
    failOpenUninspected: failOpenUninspected ?? this.failOpenUninspected,
    mcp: mcp ?? this.mcp,
  );
}

/// policy.WebRule: matches requests by host, path prefix and method.
class WebRule {
  WebRule({
    required this.id,
    List<String>? domains,
    List<String>? pathPrefixes,
    List<String>? methods,
    this.action = 'block',
  }) : domains = domains ?? [],
       pathPrefixes = pathPrefixes ?? [],
       methods = methods ?? [];

  String id;
  List<String> domains;
  List<String> pathPrefixes;
  List<String> methods;

  /// allow | block | readonly (ADR-0057).
  String action;

  factory WebRule.fromJson(Json j) => WebRule(
    id: str(j, 'id'),
    domains: strList(j, 'domains'),
    pathPrefixes: strList(j, 'pathPrefixes'),
    methods: strList(j, 'methods'),
    action: str(j, 'action'),
  );

  Json toJson() {
    final j = <String, dynamic>{'id': id, 'domains': domains, 'action': action};
    putOmit(j, 'pathPrefixes', pathPrefixes);
    putOmit(j, 'methods', methods);
    return j;
  }
}

/// policy.WebHeader: a request header the Edge sets for matching hosts.
class WebHeader {
  WebHeader({List<String>? domains, required this.name, required this.value}) : domains = domains ?? [];

  List<String> domains;
  String name;
  String value;

  factory WebHeader.fromJson(Json j) =>
      WebHeader(domains: strList(j, 'domains'), name: str(j, 'name'), value: str(j, 'value'));

  Json toJson() => {'domains': domains, 'name': name, 'value': value};
}

/// policy.DLPRule: sensitive data in request bodies on the inspected path (ADR-0019).
class DlpRule {
  DlpRule({
    required this.id,
    List<String>? domains,
    List<String>? detectors,
    List<String>? patterns,
    this.minMatches = 0,
    this.action = 'block',
    this.blockUnscanned = false,
    this.downloads = false,
    List<String>? datasets,
  }) : domains = domains ?? [],
       datasets = datasets ?? [],
       detectors = detectors ?? [],
       patterns = patterns ?? [];

  /// Built-in detectors of pkg/dlp.
  static const builtinDetectors = ['credit-card', 'iban', 'private-key', 'it-tax-code', 'email'];

  String id;

  /// Empty: every inspected host.
  List<String> domains;
  List<String> detectors;
  List<String> patterns;

  /// 0 means 1.
  int minMatches;

  /// block | allow (record only).
  String action;
  bool blockUnscanned;

  /// Also scan file downloads (ADR-0021).
  bool downloads;

  /// Tenant DLP datasets by name (ADR-0029).
  List<String> datasets;

  factory DlpRule.fromJson(Json j) => DlpRule(
    id: str(j, 'id'),
    domains: strList(j, 'domains'),
    detectors: strList(j, 'detectors'),
    patterns: strList(j, 'patterns'),
    minMatches: integer(j, 'minMatches'),
    action: str(j, 'action'),
    blockUnscanned: boolean(j, 'blockUnscanned'),
    downloads: boolean(j, 'downloads'),
    datasets: strList(j, 'datasets'),
  );

  Json toJson() {
    final j = <String, dynamic>{'id': id, 'action': action};
    putOmit(j, 'domains', domains);
    putOmit(j, 'detectors', detectors);
    putOmit(j, 'patterns', patterns);
    putOmit(j, 'datasets', datasets);
    if (minMatches > 0) j['minMatches'] = minMatches;
    if (blockUnscanned) j['blockUnscanned'] = true;
    if (downloads) j['downloads'] = true;
    return j;
  }
}

/// policy.MalwarePolicy: uploads and file downloads scanned by ClamAV at the Edge (ADR-0020).
class MalwarePolicy {
  MalwarePolicy({this.uploads = false, this.downloads = false, this.blockUnscanned = false});

  bool uploads;
  bool downloads;
  bool blockUnscanned;

  bool get isEmpty => !uploads && !downloads && !blockUnscanned;

  factory MalwarePolicy.fromJson(Json j) => MalwarePolicy(
    uploads: boolean(j, 'uploads'),
    downloads: boolean(j, 'downloads'),
    blockUnscanned: boolean(j, 'blockUnscanned'),
  );

  Json toJson() => {
    if (uploads) 'uploads': true,
    if (downloads) 'downloads': true,
    if (blockUnscanned) 'blockUnscanned': true,
  };
}

/// policy.CategoryRule: an outcome other than block for a web category (ADR-0057).
class CategoryRule {
  CategoryRule({required this.category, this.action = 'readonly'});

  String category;

  /// readonly or isolate.
  String action;

  factory CategoryRule.fromJson(Json j) => CategoryRule(category: str(j, 'category'), action: str(j, 'action'));

  Json toJson() => {'category': category, 'action': action};
}

/// api.CategoryCatalog: the web category list loaded by the Control Plane (ADR-0022).
class CategoryCatalog {
  CategoryCatalog({
    this.source = '',
    this.licence = '',
    this.url = '',
    this.version = '',
    this.loadedAt,
    List<WebCategory>? categories,
  }) : categories = categories ?? [];

  String source;
  String licence;
  String url;

  /// Empty when no list is loaded.
  String version;
  DateTime? loadedAt;
  List<WebCategory> categories;

  factory CategoryCatalog.fromJson(Json j) => CategoryCatalog(
    source: str(j, 'source'),
    licence: str(j, 'licence'),
    url: str(j, 'url'),
    version: str(j, 'version'),
    loadedAt: time(j, 'loadedAt'),
    categories: objList(j, 'categories', WebCategory.fromJson),
  );
}

class WebCategory {
  WebCategory({
    required this.name,
    this.title = '',
    this.description = '',
    this.type = 'black',
    this.domains = 0,
    this.urls = 0,
    List<String>? aliases,
  }) : aliases = aliases ?? [];

  String name;
  String title;
  String description;

  /// black (can be blocked) | white (allow lists).
  String type;
  int domains;

  /// URL (path) entries, enforced on the inspected path.
  int urls;
  List<String> aliases;

  factory WebCategory.fromJson(Json j) => WebCategory(
    name: str(j, 'name'),
    title: str(j, 'title'),
    description: str(j, 'description'),
    type: str(j, 'type'),
    domains: integer(j, 'domains'),
    urls: integer(j, 'urls'),
    aliases: strList(j, 'aliases'),
  );
}

/// api.AdminInfo (GET /v1/admin/info).
class AdminInfo {
  AdminInfo({this.controlUrl = '', this.rootSha256 = '', this.version = '', List<String>? features})
    : features = features ?? [];

  /// The control URL devices enroll with, including the #sha256= root pin.
  String controlUrl;
  String rootSha256;
  String version;
  List<String> features;

  factory AdminInfo.fromJson(Json j) => AdminInfo(
    controlUrl: str(j, 'controlUrl'),
    rootSha256: str(j, 'rootSha256'),
    version: str(j, 'version'),
    features: strList(j, 'features'),
  );
}

/// api.AuditVerification: the admin audit hash chain check (ADR-0028).
class AuditVerification {
  AuditVerification({
    this.ok = false,
    this.entries = 0,
    this.headId = 0,
    this.head = '',
    this.anchorId = 0,
    this.badId = 0,
    this.reason = '',
  });

  bool ok;
  int entries;
  int headId;
  String head;
  int anchorId;
  int badId;
  String reason;

  factory AuditVerification.fromJson(Json j) => AuditVerification(
    ok: boolean(j, 'ok'),
    entries: integer(j, 'entries'),
    headId: integer(j, 'headId'),
    head: str(j, 'head'),
    anchorId: integer(j, 'anchorId'),
    badId: integer(j, 'badId'),
    reason: str(j, 'reason'),
  );
}

/// api.AdminStatus (GET /v1/admin/status, issue #73).
class AdminStatus {
  AdminStatus({
    List<EdgeStatus>? edges,
    this.devicesEnrolled = 0,
    this.devicesOnline = 0,
    this.connectorsTotal = 0,
    this.connectorsOnline = 0,
    List<CertExpiry>? certificates,
    this.auditChain = '',
    this.leader = false,
    this.categoryListAgeSec = -1,
  }) : edges = edges ?? [],
       certificates = certificates ?? [];

  List<EdgeStatus> edges;
  int devicesEnrolled;
  int devicesOnline;
  int connectorsTotal;
  int connectorsOnline;
  List<CertExpiry> certificates;
  String auditChain;
  bool leader;
  int categoryListAgeSec;

  factory AdminStatus.fromJson(Json j) => AdminStatus(
    edges: objList(j, 'edges', EdgeStatus.fromJson),
    devicesEnrolled: integer(j, 'devicesEnrolled'),
    devicesOnline: integer(j, 'devicesOnline'),
    connectorsTotal: integer(j, 'connectorsTotal'),
    connectorsOnline: integer(j, 'connectorsOnline'),
    certificates: objList(j, 'certificates', CertExpiry.fromJson),
    auditChain: str(j, 'auditChain'),
    leader: boolean(j, 'leader'),
    categoryListAgeSec: integer(j, 'categoryListAgeSeconds'),
  );

  Json toJson() => {
    'edges': [for (final e in edges) e.toJson()],
    'devicesEnrolled': devicesEnrolled,
    'devicesOnline': devicesOnline,
    'connectorsTotal': connectorsTotal,
    'connectorsOnline': connectorsOnline,
    'certificates': [for (final c in certificates) c.toJson()],
    'auditChain': auditChain,
    'leader': leader,
    'categoryListAgeSeconds': categoryListAgeSec,
  };
}

/// api.EdgeStatus
class EdgeStatus {
  EdgeStatus({required this.id, this.region = '', this.sessions = 0, this.reporting = false, this.ips = ''});

  String id;
  String region;
  int sessions;
  bool reporting;
  String ips;

  factory EdgeStatus.fromJson(Json j) => EdgeStatus(
    id: str(j, 'id'),
    region: str(j, 'region'),
    sessions: integer(j, 'sessions'),
    reporting: boolean(j, 'reporting'),
    ips: str(j, 'ips'),
  );

  Json toJson() {
    final j = <String, dynamic>{'id': id, 'region': region, 'sessions': sessions, 'reporting': reporting};
    putOmit(j, 'ips', ips);
    return j;
  }
}

/// api.CertExpiry
class CertExpiry {
  CertExpiry({required this.name, this.notAfter});

  String name;
  DateTime? notAfter;

  factory CertExpiry.fromJson(Json j) => CertExpiry(name: str(j, 'name'), notAfter: time(j, 'notAfter'));

  Json toJson() => {'name': name, 'notAfter': goTime(notAfter)};
}

/// api.TenantOIDC: OpenID Connect sign-in for tenant admins (issue #17, slice C, ADR-0031).
class TenantOidc {
  TenantOidc({
    required this.issuer,
    required this.clientId,
    this.hasSecret = false,
    Map<String, String>? groupRoles,
    this.redirectUrl = '',
  }) : groupRoles = groupRoles ?? <String, String>{};

  String issuer;
  String clientId;
  bool hasSecret;
  Map<String, String> groupRoles;
  String redirectUrl;

  /// The ETag the configuration was read at; sent as If-Match when saving. Not part of the JSON.
  String etag = '';

  factory TenantOidc.fromJson(Json j) {
    final gr = j['groupRoles'];
    final mapped = <String, String>{};
    if (gr is Map) {
      for (final e in gr.entries) {
        mapped[e.key.toString()] = e.value.toString();
      }
    }
    return TenantOidc(
      issuer: str(j, 'issuer'),
      clientId: str(j, 'clientId'),
      hasSecret: boolean(j, 'hasSecret'),
      groupRoles: mapped,
      redirectUrl: str(j, 'redirectUrl'),
    );
  }

  Json toJson({String? clientSecret}) {
    final j = <String, dynamic>{'issuer': issuer, 'clientId': clientId, 'groupRoles': groupRoles};
    if (clientSecret != null && clientSecret.isNotEmpty) {
      j['clientSecret'] = clientSecret;
    }
    putOmit(j, 'redirectUrl', redirectUrl);
    return j;
  }
}

/// api.PolicyTestRequest (issue #75).
class PolicyTestRequest {
  PolicyTestRequest({required this.deviceId, Flow? flow, this.edge = false}) : flow = flow ?? Flow();

  String deviceId;
  Flow flow;
  bool edge;

  factory PolicyTestRequest.fromJson(Json j) => PolicyTestRequest(
    deviceId: str(j, 'deviceId'),
    flow: Flow.fromJson(objOrEmpty(j, 'flow')),
    edge: boolean(j, 'edge'),
  );

  Json toJson() {
    final flowJson = flow.toJson();
    if (flow.dstIp.isEmpty) flowJson.remove('dstIp');
    final j = <String, dynamic>{'deviceId': deviceId, 'flow': flowJson};
    putOmit(j, 'edge', edge);
    return j;
  }
}

/// api.PolicyTestExit: where an allowed flow would leave the network (ADR-0060).
class PolicyTestExit {
  PolicyTestExit({this.ruleId = '', ForwardingTarget? via, this.fallback = '', this.available = false})
    : via = via ?? ForwardingTarget();

  String ruleId;
  ForwardingTarget via;
  String fallback;
  bool available;

  factory PolicyTestExit.fromJson(Json j) => PolicyTestExit(
    ruleId: str(j, 'ruleId'),
    via: ForwardingTarget.fromJson(objOrEmpty(j, 'via')),
    fallback: str(j, 'fallback'),
    available: boolean(j, 'available'),
  );

  Json toJson() {
    final j = <String, dynamic>{};
    putOmit(j, 'ruleId', ruleId);
    j['via'] = via.toJson();
    putOmit(j, 'fallback', fallback);
    j['available'] = available;
    return j;
  }
}

/// api.PolicyTestResult (issue #75).
class PolicyTestResult {
  PolicyTestResult({Decision? decision, this.snapshotVersion = 0, this.exit}) : decision = decision ?? Decision();

  Decision decision;
  int snapshotVersion;
  PolicyTestExit? exit;

  factory PolicyTestResult.fromJson(Json j) => PolicyTestResult(
    decision: Decision.fromJson(objOrEmpty(j, 'decision')),
    snapshotVersion: integer(j, 'snapshotVersion'),
    exit: j['exit'] == null ? null : PolicyTestExit.fromJson(obj(j['exit'], 'exit')),
  );

  Json toJson() => {
    'decision': decision.toJson(),
    'snapshotVersion': snapshotVersion,
    if (exit != null) 'exit': exit!.toJson(),
  };
}

/// api.ExperienceSummary (issue #76).
class ExperienceSummary {
  ExperienceSummary({
    this.deviceId = '',
    this.edgeId = '',
    this.samples = 0,
    this.rttP50Ms = 0.0,
    this.rttP95Ms = 0.0,
    this.lossPct = 0.0,
    this.dnsP50Ms = 0.0,
    this.last,
  });

  String deviceId;
  String edgeId;
  int samples;
  double rttP50Ms;
  double rttP95Ms;
  double lossPct;
  double dnsP50Ms;
  DateTime? last;

  factory ExperienceSummary.fromJson(Json j) => ExperienceSummary(
    deviceId: str(j, 'deviceId'),
    edgeId: str(j, 'edgeId'),
    samples: integer(j, 'samples'),
    rttP50Ms: floating(j, 'rttP50Ms'),
    rttP95Ms: floating(j, 'rttP95Ms'),
    lossPct: floating(j, 'lossPct'),
    dnsP50Ms: floating(j, 'dnsP50Ms'),
    last: time(j, 'last'),
  );

  Json toJson() => {
    'deviceId': deviceId,
    'edgeId': edgeId,
    'samples': samples,
    'rttP50Ms': rttP50Ms,
    'rttP95Ms': rttP95Ms,
    'lossPct': lossPct,
    'dnsP50Ms': dnsP50Ms,
    'last': goTime(last),
  };
}

/// api.TenantRetention: per-tenant data retention settings (ADR-0039).
class TenantRetention {
  TenantRetention({this.flowDays = 0, this.experienceDays = 0, this.defaultFlowDays = 0, this.auditDays = 0});

  /// 0 means the Control Plane default ([defaultFlowDays]).
  int flowDays;

  /// 0 means the Control Plane default ([defaultFlowDays]).
  int experienceDays;

  /// Control Plane default retention in days (read-only).
  int defaultFlowDays;

  /// Global admin audit retention in days (read-only).
  int auditDays;

  factory TenantRetention.fromJson(Json j) => TenantRetention(
    flowDays: integer(j, 'flowDays'),
    experienceDays: integer(j, 'experienceDays'),
    defaultFlowDays: integer(j, 'defaultFlowDays'),
    auditDays: integer(j, 'auditDays'),
  );

  Json toJson() => {'flowDays': flowDays, 'experienceDays': experienceDays};
}

/// api.ExportStatus: delivery state of a log export destination (ADR-0042).
class ExportStatus {
  ExportStatus({
    this.lastSuccess,
    this.lastError = '',
    this.lastErrorAt,
    this.sent = 0,
    this.dropped = 0,
    this.lag = 0,
  });

  DateTime? lastSuccess;
  String lastError;
  DateTime? lastErrorAt;
  int sent;
  int dropped;
  int lag;

  factory ExportStatus.fromJson(Json j) => ExportStatus(
    lastSuccess: time(j, 'lastSuccess'),
    lastError: str(j, 'lastError'),
    lastErrorAt: time(j, 'lastErrorAt'),
    sent: integer(j, 'sent'),
    dropped: integer(j, 'dropped'),
    lag: integer(j, 'lag'),
  );

  Json toJson() {
    final j = <String, dynamic>{'sent': sent, 'dropped': dropped, 'lag': lag};
    if (lastSuccess != null) j['lastSuccess'] = goTime(lastSuccess);
    putOmit(j, 'lastError', lastError);
    if (lastErrorAt != null) j['lastErrorAt'] = goTime(lastErrorAt);
    return j;
  }
}

/// api.ExportDestination: one log export destination of a tenant (ADR-0042).
///
/// [authorization] and [signingSecret] are write-only and omitted from JSON when empty;
/// [clearAuthorization] and [clearSigningSecret] are omitted when false.
class ExportDestination {
  ExportDestination({
    this.id = '',
    required this.name,
    required this.kind,
    List<String>? streams,
    this.enabled = true,
    this.address = '',
    this.caPem = '',
    this.url = '',
    this.authorization = '',
    this.signingSecret = '',
    this.clearAuthorization = false,
    this.clearSigningSecret = false,
    this.hasAuthorization = false,
    this.hasSigningSecret = false,
    this.status,
  }) : streams = streams ?? [];

  static const kindSyslog = 'syslog';
  static const kindWebhook = 'webhook';
  static const streamFlows = 'flows';
  static const streamAudit = 'audit';
  static const maxDestinations = 4;

  String id;
  String name;
  String kind;
  List<String> streams;
  bool enabled;

  /// Syslog host:port.
  String address;

  /// Optional custom CA bundle (PEM) for syslog TLS verification.
  String caPem;

  /// Webhook HTTPS URL.
  String url;

  /// Write-only Authorization header value for webhooks.
  String authorization;

  /// Write-only HMAC-SHA256 signing secret for webhooks.
  String signingSecret;

  /// Write-only (PUT): remove the stored Authorization header.
  bool clearAuthorization;

  /// Write-only (PUT): remove the stored signing secret.
  bool clearSigningSecret;

  /// Read-only: whether an Authorization header is stored.
  bool hasAuthorization;

  /// Read-only: whether a signing secret is stored.
  bool hasSigningSecret;

  /// Read-only delivery state.
  ExportStatus? status;

  factory ExportDestination.fromJson(Json j) => ExportDestination(
    id: str(j, 'id'),
    name: str(j, 'name'),
    kind: str(j, 'kind'),
    streams: strList(j, 'streams'),
    enabled: boolean(j, 'enabled'),
    address: str(j, 'address'),
    caPem: str(j, 'caPem'),
    url: str(j, 'url'),
    hasAuthorization: boolean(j, 'hasAuthorization'),
    hasSigningSecret: boolean(j, 'hasSigningSecret'),
    status: j['status'] == null ? null : ExportStatus.fromJson(obj(j['status'], 'status')),
  );

  Json toJson() {
    final j = <String, dynamic>{'name': name, 'kind': kind, 'streams': streams, 'enabled': enabled};
    putOmit(j, 'id', id);
    putOmit(j, 'address', address);
    putOmit(j, 'caPem', caPem);
    putOmit(j, 'url', url);
    putOmit(j, 'authorization', authorization);
    putOmit(j, 'signingSecret', signingSecret);
    putOmit(j, 'clearAuthorization', clearAuthorization);
    putOmit(j, 'clearSigningSecret', clearSigningSecret);
    return j;
  }

  /// Returns a copy with [enabled] updated and write-only secret fields left empty.
  ExportDestination withEnabled(bool enabled) => ExportDestination(
    id: id,
    name: name,
    kind: kind,
    streams: List<String>.of(streams),
    enabled: enabled,
    address: address,
    caPem: caPem,
    url: url,
    hasAuthorization: hasAuthorization,
    hasSigningSecret: hasSigningSecret,
    status: status,
  );
}

/// api.ExportTestResult: reply to POST /v1/admin/tenants/{t}/exports/{id}/test (ADR-0042).
class ExportTestResult {
  ExportTestResult({this.ok = false, this.error = ''});

  bool ok;
  String error;

  factory ExportTestResult.fromJson(Json j) => ExportTestResult(ok: boolean(j, 'ok'), error: str(j, 'error'));

  Json toJson() {
    final j = <String, dynamic>{'ok': ok};
    putOmit(j, 'error', error);
    return j;
  }
}

/// api.TenantClientUpdates: per-tenant client update settings (ADR-0043).
class TenantClientUpdates {
  TenantClientUpdates({
    this.recommendedVersion = '',
    this.autoUpdate = autoUpdateOff,
    this.effectiveVersion = '',
    this.releaseUrl = '',
  });

  /// Value of [autoUpdate] when automatic self-updates are turned off.
  static const autoUpdateOff = 'off';

  /// Recommended semver without leading `"v"`; empty means the Control Plane's own version.
  String recommendedVersion;

  /// Windows and Linux automatic update schedule: `"off"` or `"HH:MM-HH:MM"` (device local time).
  String autoUpdate;

  /// Effective client version currently advertised to devices (read-only).
  String effectiveVersion;

  /// Base URL of the client release files (read-only).
  String releaseUrl;

  /// Parses [TenantClientUpdates] from a JSON map.
  factory TenantClientUpdates.fromJson(Json j) {
    final auto = str(j, 'autoUpdate');
    return TenantClientUpdates(
      recommendedVersion: str(j, 'recommendedVersion'),
      autoUpdate: auto.isEmpty ? autoUpdateOff : auto,
      effectiveVersion: str(j, 'effectiveVersion'),
      releaseUrl: str(j, 'releaseUrl'),
    );
  }

  /// Serializes the writable fields (`recommendedVersion`, `autoUpdate`) for PUT requests.
  Json toJson() => {'recommendedVersion': recommendedVersion, 'autoUpdate': autoUpdate};
}

/// api.TenantEdgeEgress: one Edge's egress addresses for a tenant (ADR-0045).
class TenantEdgeEgress {
  TenantEdgeEgress({required this.edgeId, this.region = '', List<String>? addresses})
    : addresses = addresses ?? <String>[];

  String edgeId;
  String region;

  /// Dedicated egress addresses on this Edge; empty means the Edge's shared address.
  List<String> addresses;

  factory TenantEdgeEgress.fromJson(Json j) =>
      TenantEdgeEgress(edgeId: str(j, 'edgeId'), region: str(j, 'region'), addresses: strList(j, 'addresses'));

  Json toJson() {
    final j = <String, dynamic>{'edgeId': edgeId, 'addresses': addresses};
    putOmit(j, 'region', region);
    return j;
  }
}

/// api.TenantEgress: reply to GET /v1/admin/tenants/{t}/egress (ADR-0045).
class TenantEgress {
  TenantEgress({List<TenantEdgeEgress>? edges}) : edges = edges ?? <TenantEdgeEgress>[];

  List<TenantEdgeEgress> edges;

  factory TenantEgress.fromJson(Json j) => TenantEgress(edges: objList(j, 'edges', TenantEdgeEgress.fromJson));

  Json toJson() => {
    'edges': [for (final e in edges) e.toJson()],
  };
}

/// api.TenantSAML: SAML 2.0 sign-in configuration for a tenant (ADR-0047).
class TenantSaml {
  TenantSaml({
    this.idpMetadataXml = '',
    this.idpMetadataUrl = '',
    required this.groupAttribute,
    Map<String, String>? groupRoles,
    this.idpEntityId = '',
    this.entityId = '',
    this.acsUrl = '',
    this.metadataUrl = '',
    this.spCertificate = '',
  }) : groupRoles = groupRoles ?? <String, String>{};

  String idpMetadataXml;
  String idpMetadataUrl;
  String groupAttribute;
  Map<String, String> groupRoles;
  String idpEntityId;
  String entityId;
  String acsUrl;
  String metadataUrl;
  String spCertificate;

  /// The ETag the configuration was read at; sent as If-Match when saving. Not part of the JSON.
  String etag = '';

  factory TenantSaml.fromJson(Json j) {
    final gr = j['groupRoles'];
    final mapped = <String, String>{};
    if (gr is Map) {
      for (final e in gr.entries) {
        mapped[e.key.toString()] = e.value.toString();
      }
    }
    return TenantSaml(
      idpMetadataXml: str(j, 'idpMetadataXml'),
      idpMetadataUrl: str(j, 'idpMetadataUrl'),
      groupAttribute: str(j, 'groupAttribute'),
      groupRoles: mapped,
      idpEntityId: str(j, 'idpEntityId'),
      entityId: str(j, 'entityId'),
      acsUrl: str(j, 'acsUrl'),
      metadataUrl: str(j, 'metadataUrl'),
      spCertificate: str(j, 'spCertificate'),
    );
  }

  Json toJson() {
    final j = <String, dynamic>{'groupAttribute': groupAttribute, 'groupRoles': groupRoles};
    putOmit(j, 'idpMetadataXml', idpMetadataXml);
    putOmit(j, 'idpMetadataUrl', idpMetadataUrl);
    return j;
  }
}

/// api.SiteConnectorStatus: state of one Branch Connector of a Site (ADR-0041).
class SiteConnectorStatus {
  SiteConnectorStatus({
    required this.deviceId,
    this.name = '',
    this.online = false,
    this.active = false,
    this.edgeId = '',
    this.lastSeen,
    this.version = '',
  });

  String deviceId;
  String name;
  bool online;
  bool active;
  String edgeId;
  DateTime? lastSeen;
  String version;

  factory SiteConnectorStatus.fromJson(Json j) => SiteConnectorStatus(
    deviceId: str(j, 'deviceId'),
    name: str(j, 'name'),
    online: boolean(j, 'online'),
    active: boolean(j, 'active'),
    edgeId: str(j, 'edgeId'),
    lastSeen: time(j, 'lastSeen'),
    version: str(j, 'version'),
  );

  Json toJson() {
    final j = <String, dynamic>{'deviceId': deviceId, 'name': name, 'online': online, 'active': active};
    putOmit(j, 'edgeId', edgeId);
    if (lastSeen != null) j['lastSeen'] = goTime(lastSeen);
    putOmit(j, 'version', version);
    return j;
  }
}

/// api.SiteMapping: maps one LAN subnet of a routed site to the subnet the network uses (ADR-0051).
class SiteMapping {
  SiteMapping({required this.subnet, required this.mappedTo});

  String subnet;
  String mappedTo;

  factory SiteMapping.fromJson(Json j) => SiteMapping(subnet: str(j, 'subnet'), mappedTo: str(j, 'mappedTo'));

  Json toJson() => {'subnet': subnet, 'mappedTo': mappedTo};
}

/// api.Site: a branch office site and its active/standby connector pair (ADR-0041).
class Site {
  Site({
    this.id = '',
    required this.name,
    List<String>? subnets,
    this.mode = modeNat,
    List<String>? connectors,
    List<SiteMapping>? mappings,
    this.egress = false,
    this.active = '',
    this.epoch = 0,
    List<SiteConnectorStatus>? status,
    this.createdAt,
    this.updatedAt,
  }) : subnets = subnets ?? <String>[],
       connectors = connectors ?? <String>[],
       mappings = mappings ?? <SiteMapping>[],
       status = status ?? <SiteConnectorStatus>[];

  static const modeNat = 'nat';
  static const modeRouted = 'routed';
  static const maxConnectors = 2;
  static const maxSubnets = 32;

  String id;
  String name;
  List<String> subnets;
  String mode;
  List<String> connectors;
  List<SiteMapping> mappings;

  /// Allow forwarding rules to send public traffic out of this site's internet line (ADR-0060).
  bool egress;
  String active;
  int epoch;
  List<SiteConnectorStatus> status;
  DateTime? createdAt;
  DateTime? updatedAt;

  factory Site.fromJson(Json j) => Site(
    id: str(j, 'id'),
    name: str(j, 'name'),
    subnets: strList(j, 'subnets'),
    mode: str(j, 'mode'),
    connectors: strList(j, 'connectors'),
    mappings: objList(j, 'mappings', SiteMapping.fromJson),
    egress: boolean(j, 'egress'),
    active: str(j, 'active'),
    epoch: integer(j, 'epoch'),
    status: objList(j, 'status', SiteConnectorStatus.fromJson),
    createdAt: time(j, 'createdAt'),
    updatedAt: time(j, 'updatedAt'),
  );

  /// Serializes writable fields for POST/PUT requests.
  Json toJson() {
    final j = <String, dynamic>{'name': name, 'subnets': subnets, 'mode': mode};
    putOmit(j, 'id', id);
    putOmit(j, 'connectors', connectors);
    if (mappings.isNotEmpty) {
      j['mappings'] = [for (final m in mappings) m.toJson()];
    }
    if (egress) j['egress'] = true;
    return j;
  }
}

/// api.AdminIsolationNode: an isolation node as the super-admin sees it (ADR-0059). The
/// fields after [revoked] come from the latest Edge reports.
class AdminIsolationNode {
  AdminIsolationNode({
    required this.id,
    this.name = '',
    List<String>? edges,
    this.createdAt,
    this.enrolled = false,
    this.revoked = false,
    this.lastSeen,
    List<String>? edgesConnected,
    this.slots = 0,
    this.inUse = 0,
    this.version = '',
    this.chromiumVersion = '',
    this.chromiumBuilt,
  }) : edges = edges ?? [],
       edgesConnected = edgesConnected ?? [];

  /// A node counts as online if an Edge reported it within this window.
  static const onlineWindow = Duration(minutes: 2);

  /// A Chromium image older than this misses security fixes: rebuild it (every two weeks).
  static const chromiumMaxAge = Duration(days: 21);

  String id;
  String name;
  List<String> edges;
  DateTime? createdAt;
  bool enrolled;
  bool revoked;
  DateTime? lastSeen;
  List<String> edgesConnected;
  int slots;
  int inUse;
  String version;
  String chromiumVersion;
  DateTime? chromiumBuilt;

  bool isOnline(DateTime now) => !revoked && lastSeen != null && now.difference(lastSeen!) <= onlineWindow;

  bool chromiumOutdated(DateTime now) =>
      !revoked && chromiumBuilt != null && now.difference(chromiumBuilt!) > chromiumMaxAge;

  factory AdminIsolationNode.fromJson(Json j) => AdminIsolationNode(
    id: str(j, 'id'),
    name: str(j, 'name'),
    edges: strList(j, 'edges'),
    createdAt: time(j, 'createdAt'),
    enrolled: boolean(j, 'enrolled'),
    revoked: boolean(j, 'revoked'),
    lastSeen: time(j, 'lastSeen'),
    edgesConnected: strList(j, 'edgesConnected'),
    slots: integer(j, 'slots'),
    inUse: integer(j, 'inUse'),
    version: str(j, 'version'),
    chromiumVersion: str(j, 'chromiumVersion'),
    chromiumBuilt: time(j, 'chromiumBuilt'),
  );
}

/// api.AdminIsolationNodeCreated: the provisioning key is shown once.
class AdminIsolationNodeCreated {
  AdminIsolationNodeCreated({required this.node, required this.provisioningKey});

  AdminIsolationNode node;
  String provisioningKey;

  factory AdminIsolationNodeCreated.fromJson(Json j) => AdminIsolationNodeCreated(
    node: AdminIsolationNode.fromJson(objOrEmpty(j, 'node')),
    provisioningKey: str(j, 'provisioningKey'),
  );
}

/// api.IsolationStatus: whether the tenant can use the isolate outcome (ADR-0059).
class IsolationStatus {
  IsolationStatus({this.available = false, this.sessions = 0, this.oldClients = 0});

  /// An Edge serving the tenant reported an isolation node in the last 2 minutes.
  bool available;

  /// Open isolation sessions of the tenant.
  int sessions;

  /// Devices whose client is too old for isolate: they get a block instead.
  int oldClients;

  factory IsolationStatus.fromJson(Json j) => IsolationStatus(
    available: boolean(j, 'available'),
    sessions: integer(j, 'sessions'),
    oldClients: integer(j, 'oldClients'),
  );
}

/// api.LocalUser: a tenant-local account with a password and a TOTP authenticator (ADR-0061).
class LocalUser {
  LocalUser({
    required this.id,
    required this.email,
    this.name = '',
    this.portalRole = '',
    this.devices = false,
    List<String>? allowedCidrs,
    List<String>? allowedCountries,
    this.disabled = false,
    this.state = '',
    this.createdAt,
    this.lastLogin,
  }) : allowedCidrs = allowedCidrs ?? [],
       allowedCountries = allowedCountries ?? [];

  static const stateSetupPending = 'setup-pending';
  static const stateActive = 'active';
  static const stateLocked = 'locked';
  static const stateDisabled = 'disabled';

  String id;
  String email;
  String name;
  String portalRole;
  bool devices;
  List<String> allowedCidrs;
  List<String> allowedCountries;
  bool disabled;
  String state;
  DateTime? createdAt;
  DateTime? lastLogin;

  factory LocalUser.fromJson(Json j) => LocalUser(
    id: str(j, 'id'),
    email: str(j, 'email'),
    name: str(j, 'name'),
    portalRole: str(j, 'portalRole'),
    devices: boolean(j, 'devices'),
    allowedCidrs: strList(j, 'allowedCidrs'),
    allowedCountries: strList(j, 'allowedCountries'),
    disabled: boolean(j, 'disabled'),
    state: str(j, 'state'),
    createdAt: time(j, 'createdAt'),
    lastLogin: time(j, 'lastLogin'),
  );

  Json toJson() {
    final j = <String, dynamic>{
      'id': id,
      'email': email,
      'devices': devices,
      'disabled': disabled,
      'state': state,
      'createdAt': goTime(createdAt),
    };
    putOmit(j, 'name', name);
    putOmit(j, 'portalRole', portalRole);
    putOmit(j, 'allowedCidrs', allowedCidrs);
    putOmit(j, 'allowedCountries', allowedCountries);
    if (lastLogin != null) j['lastLogin'] = goTime(lastLogin);
    return j;
  }
}

/// api.LocalUserRequest: creates or changes a local user (ADR-0061).
class LocalUserRequest {
  LocalUserRequest({
    this.email = '',
    this.name = '',
    this.portalRole = '',
    this.devices = false,
    List<String>? allowedCidrs,
    List<String>? allowedCountries,
    this.disabled = false,
  }) : allowedCidrs = allowedCidrs ?? [],
       allowedCountries = allowedCountries ?? [];

  String email;
  String name;
  String portalRole;
  bool devices;
  List<String> allowedCidrs;
  List<String> allowedCountries;
  bool disabled;

  factory LocalUserRequest.fromJson(Json j) => LocalUserRequest(
    email: str(j, 'email'),
    name: str(j, 'name'),
    portalRole: str(j, 'portalRole'),
    devices: boolean(j, 'devices'),
    allowedCidrs: strList(j, 'allowedCidrs'),
    allowedCountries: strList(j, 'allowedCountries'),
    disabled: boolean(j, 'disabled'),
  );

  Json toJson() {
    final j = <String, dynamic>{
      'portalRole': portalRole,
      'devices': devices,
      'allowedCidrs': allowedCidrs,
      'allowedCountries': allowedCountries,
      'disabled': disabled,
    };
    putOmit(j, 'email', email);
    putOmit(j, 'name', name);
    return j;
  }
}

/// api.LocalUserSetup: carries the one-time setup link, shown only once (ADR-0061).
class LocalUserSetup {
  LocalUserSetup({required this.user, required this.setupUrl, this.expiresAt});

  LocalUser user;
  String setupUrl;
  DateTime? expiresAt;

  factory LocalUserSetup.fromJson(Json j) => LocalUserSetup(
    user: LocalUser.fromJson(objOrEmpty(j, 'user')),
    setupUrl: str(j, 'setupUrl'),
    expiresAt: time(j, 'expiresAt'),
  );
}

/// api.LocalSetupInfo: seed and otpauth URI shown on the setup page (ADR-0061).
class LocalSetupInfo {
  LocalSetupInfo({
    required this.tenant,
    required this.email,
    required this.issuer,
    required this.secret,
    required this.uri,
  });

  String tenant;
  String email;
  String issuer;
  String secret;
  String uri;

  factory LocalSetupInfo.fromJson(Json j) => LocalSetupInfo(
    tenant: str(j, 'tenant'),
    email: str(j, 'email'),
    issuer: str(j, 'issuer'),
    secret: str(j, 'secret'),
    uri: str(j, 'uri'),
  );
}

/// api.LocalLoginResponse: 1-hour portal token minted by local sign-in (ADR-0061).
class LocalLoginResponse {
  LocalLoginResponse({required this.token, this.expiresAt, this.role = ''});

  String token;
  DateTime? expiresAt;
  String role;

  factory LocalLoginResponse.fromJson(Json j) =>
      LocalLoginResponse(token: str(j, 'token'), expiresAt: time(j, 'expiresAt'), role: str(j, 'role'));
}

/// What identity provider metadata says (`POST .../saml/test`).
class SamlTestResult {
  const SamlTestResult({required this.entityId, required this.ssoUrl, required this.certificates});

  factory SamlTestResult.fromJson(Map<String, dynamic> j) => SamlTestResult(
    entityId: j['entityId'] as String? ?? '',
    ssoUrl: j['ssoUrl'] as String? ?? '',
    certificates: [
      for (final c in (j['certificates'] as List<dynamic>? ?? const []).cast<Map<String, dynamic>>())
        (
          subject: c['subject'] as String? ?? '',
          notAfter: DateTime.tryParse(c['notAfter'] as String? ?? ''),
          expired: c['expired'] as bool? ?? false,
        ),
    ],
  );

  final String entityId;
  final String ssoUrl;
  final List<({String subject, DateTime? notAfter, bool expired})> certificates;
}

// Lenient JSON readers for client update responses so missing or odd values never throw.
String _lenientStr(Json j, String key) {
  final v = j[key];
  return v is String ? v : '';
}

bool _lenientBool(Json j, String key) {
  final v = j[key];
  return v is bool ? v : false;
}

DateTime? _lenientTime(Json j, String key) {
  final v = j[key];
  if (v is! String || v.isEmpty) return null;
  final t = DateTime.tryParse(v);
  if (t == null || t.toUtc().year <= 1) return null;
  return t.toUtc();
}

Json? _lenientMap(Object? v) {
  if (v is Map<String, dynamic>) return v;
  if (v is Map) {
    return <String, dynamic>{
      for (final e in v.entries)
        if (e.key is String) e.key as String: e.value,
    };
  }
  return null;
}

List<String> _lenientStrList(Json j, String key) {
  final v = j[key];
  if (v is! List) return <String>[];
  return [
    for (final e in v)
      if (e is String) e,
  ];
}

/// api.ClientUpdateStatus: last update report of a device (ADR-0065).
class ClientUpdateStatus {
  ClientUpdateStatus({
    this.requestId = '',
    this.version = '',
    this.phase = '',
    this.error = '',
    this.canInstall = false,
    this.installBy,
    this.reportedAt,
  });

  static const phaseIdle = 'idle';
  static const phaseWaiting = 'waiting';
  static const phaseDownloading = 'downloading';
  static const phaseVerifying = 'verifying';
  static const phaseInstalling = 'installing';
  static const phaseDone = 'done';
  static const phaseFailed = 'failed';

  String requestId;
  String version;
  String phase;
  String error;
  bool canInstall;
  DateTime? installBy;
  DateTime? reportedAt;

  factory ClientUpdateStatus.fromJson(Json j) => ClientUpdateStatus(
    requestId: _lenientStr(j, 'requestId'),
    version: _lenientStr(j, 'version'),
    phase: _lenientStr(j, 'phase'),
    error: _lenientStr(j, 'error'),
    canInstall: _lenientBool(j, 'canInstall'),
    installBy: _lenientTime(j, 'installBy'),
    reportedAt: _lenientTime(j, 'reportedAt'),
  );
}

/// api.PendingClientUpdate: open update request of a device (ADR-0065).
class PendingClientUpdate {
  PendingClientUpdate({this.id = '', this.version = '', this.requestedBy = '', this.createdAt, this.expiresAt});

  String id;
  String version;
  String requestedBy;
  DateTime? createdAt;
  DateTime? expiresAt;

  factory PendingClientUpdate.fromJson(Json j) => PendingClientUpdate(
    id: _lenientStr(j, 'id'),
    version: _lenientStr(j, 'version'),
    requestedBy: _lenientStr(j, 'requestedBy'),
    createdAt: _lenientTime(j, 'createdAt'),
    expiresAt: _lenientTime(j, 'expiresAt'),
  );
}

/// api.ClientUpdateDevice: update state of one non-revoked device (ADR-0065).
class ClientUpdateDevice {
  ClientUpdateDevice({this.deviceId = '', this.clientVersion = '', this.upToDate = false, this.request, this.status});

  String deviceId;
  String clientVersion;
  bool upToDate;
  PendingClientUpdate? request;
  ClientUpdateStatus? status;

  factory ClientUpdateDevice.fromJson(Json j) {
    final reqMap = _lenientMap(j['request']);
    final stMap = _lenientMap(j['status']);
    return ClientUpdateDevice(
      deviceId: _lenientStr(j, 'deviceId'),
      clientVersion: _lenientStr(j, 'clientVersion'),
      upToDate: _lenientBool(j, 'upToDate'),
      request: reqMap == null ? null : PendingClientUpdate.fromJson(reqMap),
      status: stMap == null ? null : ClientUpdateStatus.fromJson(stMap),
    );
  }
}

/// api.ClientUpdateRequestCreate: body of POST .../client-updates/requests (ADR-0065).
class ClientUpdateRequestCreate {
  ClientUpdateRequestCreate({required this.deviceIds, this.version = ''});

  /// Maximum device IDs accepted per API call.
  static const maxDevicesPerCall = 500;

  List<String> deviceIds;
  String version;

  Json toJson() {
    final j = <String, dynamic>{'deviceIds': deviceIds};
    putOmit(j, 'version', version);
    return j;
  }
}

/// api.ClientUpdateRequestResult: reply to POST .../client-updates/requests (ADR-0065).
class ClientUpdateRequestResult {
  ClientUpdateRequestResult({this.version = '', List<String>? requested, List<String>? upToDate})
    : requested = requested ?? <String>[],
      upToDate = upToDate ?? <String>[];

  String version;
  List<String> requested;
  List<String> upToDate;

  factory ClientUpdateRequestResult.fromJson(Json j) => ClientUpdateRequestResult(
    version: _lenientStr(j, 'version'),
    requested: _lenientStrList(j, 'requested'),
    upToDate: _lenientStrList(j, 'upToDate'),
  );
}

int _lenientInt(Json j, String key) {
  final v = j[key];
  if (v is int) return v;
  if (v is num && v == v.roundToDouble()) return v.toInt();
  return 0;
}

Map<String, int> _lenientIntMap(Json j, String key) {
  final m = _lenientMap(j[key]);
  if (m == null) return <String, int>{};
  final out = <String, int>{};
  for (final e in m.entries) {
    final v = e.value;
    if (v is int) {
      out[e.key] = v;
    } else if (v is num && v == v.roundToDouble()) {
      out[e.key] = v.toInt();
    }
  }
  return out;
}

List<FlowRecord> _lenientFlowRecords(Json j, String key) {
  final v = j[key];
  if (v is! List) return <FlowRecord>[];
  final out = <FlowRecord>[];
  for (final e in v) {
    final m = _lenientMap(e);
    if (m == null) continue;
    try {
      out.add(FlowRecord.fromJson(m));
    } on FormatException {
      // Skip malformed entries so one bad record never fails the whole page.
    }
  }
  return out;
}

/// Wire names of security event kinds used by `/flows/search` and `/flows/counts`.
abstract final class FlowKinds {
  static const any = 'any';
  static const dlp = 'dlp';
  static const malware = 'malware';
  static const url = 'url';
  static const category = 'category';
  static const safeSearch = 'safesearch';
  static const saas = 'saas';
  static const inspection = 'inspection';
  static const all = [dlp, malware, url, category, safeSearch, saas, inspection];
}

/// Filter parameters for `/flows/search` and `/flows/counts` (ADR-0070).
class FlowQuery {
  const FlowQuery({
    this.since,
    this.until,
    this.device = '',
    this.user = '',
    this.domain = '',
    this.blocked,
    this.kind = '',
  });

  static const _unset = Object();

  final DateTime? since;
  final DateTime? until;
  final String device;
  final String user;
  final String domain;
  final bool? blocked;

  /// '', 'any', or one of the server [FlowKinds] values.
  final String kind;

  /// True when the search filters on a device or a user (audited by the server).
  bool get hasSubject => device.isNotEmpty || user.isNotEmpty;

  FlowQuery copyWith({
    Object? since = _unset,
    Object? until = _unset,
    String? device,
    String? user,
    String? domain,
    Object? blocked = _unset,
    String? kind,
  }) => FlowQuery(
    since: identical(since, _unset) ? this.since : since as DateTime?,
    until: identical(until, _unset) ? this.until : until as DateTime?,
    device: device ?? this.device,
    user: user ?? this.user,
    domain: domain ?? this.domain,
    blocked: identical(blocked, _unset) ? this.blocked : blocked as bool?,
    kind: kind ?? this.kind,
  );

  /// Query parameters accepted by `/flows/counts` (never sends blocked, kind or after).
  Map<String, String> toCountParams() {
    final q = <String, String>{};
    if (since != null) q['since'] = '${since!.millisecondsSinceEpoch ~/ 1000}';
    if (until != null) q['until'] = '${until!.millisecondsSinceEpoch ~/ 1000}';
    if (device.isNotEmpty) q['device'] = device;
    if (user.isNotEmpty) q['user'] = user;
    final d = domain.trim();
    if (d.isNotEmpty) q['domain'] = d;
    return q;
  }

  /// Query parameters accepted by `/flows/search`, including [after] when set.
  Map<String, String> toSearchParams({String? after}) {
    final q = toCountParams();
    if (blocked != null) q['blocked'] = blocked! ? 'true' : 'false';
    if (kind.isNotEmpty) q['kind'] = kind;
    if (after != null && after.isNotEmpty) q['after'] = after;
    return q;
  }

  static int? _sec(DateTime? t) => t == null ? null : t.millisecondsSinceEpoch ~/ 1000;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is FlowQuery &&
          runtimeType == other.runtimeType &&
          _sec(since) == _sec(other.since) &&
          _sec(until) == _sec(other.until) &&
          device == other.device &&
          user == other.user &&
          domain == other.domain &&
          blocked == other.blocked &&
          kind == other.kind;

  @override
  int get hashCode => Object.hash(_sec(since), _sec(until), device, user, domain, blocked, kind);
}

/// api.FlowPage: one page of the flow search (ADR-0070), newest first.
class FlowPage {
  FlowPage({List<FlowRecord>? records, this.next = '', this.completeFrom}) : records = records ?? <FlowRecord>[];

  final List<FlowRecord> records;
  final String next;
  final DateTime? completeFrom;

  bool get hasMore => next.isNotEmpty;

  factory FlowPage.fromJson(Json j) => FlowPage(
    records: _lenientFlowRecords(j, 'records'),
    next: _lenientStr(j, 'next'),
    completeFrom: _lenientTime(j, 'completeFrom'),
  );
}

/// api.FlowCounts: counts of flow records matching a query (ADR-0070).
class FlowCounts {
  FlowCounts({this.blocked = 0, Map<String, int>? kinds, this.completeFrom}) : kinds = kinds ?? <String, int>{};

  final int blocked;
  final Map<String, int> kinds;
  final DateTime? completeFrom;

  int get totalSecurityEvents => kinds.values.fold(0, (a, b) => a + b);

  factory FlowCounts.fromJson(Json j) => FlowCounts(
    blocked: _lenientInt(j, 'blocked'),
    kinds: _lenientIntMap(j, 'kinds'),
    completeFrom: _lenientTime(j, 'completeFrom'),
  );
}
