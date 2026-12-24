import 'dart:convert';

import 'package:http/http.dart' as http;

import 'admin_models.dart';
import 'json.dart';

/// A non-2xx answer from the Control Plane. [field] is the offending policy field of a
/// policy.ValidationError (400 on PUT policy), as sent in the server's error body.
class ApiException implements Exception {
  ApiException(this.status, this.message, {this.field = ''});

  final int status;
  final String message;
  final String field;

  bool get unauthorized => status == 401 || status == 403;

  @override
  String toString() => field.isEmpty ? 'HTTP $status: $message' : 'HTTP $status: $message ($field)';
}

/// Client of the Control Plane admin API (`/v1/admin/...`, Bearer admin token).
///
/// Paths are resolved against [base], which on the web is `Uri.base`, the page the portal
/// was served from: the portal is same-origin with the Control Plane, so no CORS.
class AdminApi {
  AdminApi({this.token = '', required this.client, Uri? base}) : base = base ?? Uri.base;

  final String token;
  final Uri base;
  final http.Client client;

  Uri _uri(String path, [Map<String, String>? query]) {
    final u = base.resolve(path);
    return query == null ? u : u.replace(queryParameters: query);
  }

  static String _seg(String s) => Uri.encodeComponent(s);

  Map<String, String> get _publicHeaders => const {'Accept': 'application/json', 'Content-Type': 'application/json'};

  Map<String, String> get _headers => {
    'Authorization': 'Bearer $token',
    'Accept': 'application/json',
    'Content-Type': 'application/json',
  };

  Future<Object?> _send(
    String method,
    String path, {
    Object? body,
    Map<String, String>? query,
    bool auth = true,
  }) async {
    final (v, _) = await _sendH(method, path, body: body, query: query, auth: auth);
    return v;
  }

  /// [_send] that also returns the response headers.
  Future<(Object?, Map<String, String>)> _sendH(
    String method,
    String path, {
    Object? body,
    Map<String, String>? query,
    Map<String, String>? headers,
    bool auth = true,
  }) async {
    final req = http.Request(method, _uri(path, query))..headers.addAll(auth ? _headers : _publicHeaders);
    if (headers != null) req.headers.addAll(headers);
    if (body != null) req.body = jsonEncode(body);
    final resp = await http.Response.fromStream(await client.send(req));
    final text = utf8.decode(resp.bodyBytes, allowMalformed: true);
    if (resp.statusCode < 200 || resp.statusCode > 299) {
      var msg = text.trim();
      var field = '';
      try {
        final j = jsonDecode(text);
        if (j is Map && j['error'] is String) {
          msg = j['error'] as String;
          field = j['field'] is String ? j['field'] as String : '';
        }
      } on FormatException {
        // Plain-text error body.
      }
      if (msg.isEmpty) msg = resp.reasonPhrase ?? 'request failed';
      throw ApiException(resp.statusCode, msg, field: field);
    }
    if (text.trim().isEmpty) return (null, resp.headers);
    return (jsonDecode(text), resp.headers);
  }

  /// GET of a non-JSON body (PEM).
  Future<String> _getText(String path) async {
    final req = http.Request('GET', _uri(path, null))
      ..headers.addAll({..._headers, 'Accept': 'application/x-pem-file'});
    final resp = await http.Response.fromStream(await client.send(req));
    final text = utf8.decode(resp.bodyBytes, allowMalformed: true);
    if (resp.statusCode < 200 || resp.statusCode > 299) {
      var msg = text.trim();
      try {
        final j = jsonDecode(text);
        if (j is Map && j['error'] is String) msg = j['error'] as String;
      } on FormatException {
        // Plain-text error body.
      }
      throw ApiException(resp.statusCode, msg.isEmpty ? (resp.reasonPhrase ?? 'request failed') : msg);
    }
    return text;
  }

  /// The tenant's web inspection root (PEM, ADR-0018), to install on its devices.
  Future<String> inspectionRoot(String tenant) => _getText('/v1/admin/tenants/${_seg(tenant)}/inspection-ca');

  static List<T> _list<T>(Object? v, T Function(Json) f) {
    if (v == null) return <T>[];
    if (v is! List) throw const FormatException('expected a JSON array');
    return [for (final e in v) f(obj(e, 'item'))];
  }

  // --- tenants and users ---

  Future<List<AdminTenant>> listTenants() async => _list(await _send('GET', '/v1/admin/tenants'), AdminTenant.fromJson);

  Future<AdminTenant> createTenant(AdminTenant t) async =>
      AdminTenant.fromJson(obj(await _send('POST', '/v1/admin/tenants', body: t.toJson()), 'tenant'));

  Future<List<AdminUser>> listUsers(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/users'), AdminUser.fromJson);

  Future<AdminUser> createUser(String tenant, AdminUser u) async =>
      AdminUser.fromJson(obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/users', body: u.toJson()), 'user'));

  /// Exports everything the Control Plane stores about [user] as formatted JSON (ADR-0036).
  Future<String> exportUser(String tenant, String user) async {
    final v = await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/users/${_seg(user)}/export');
    return const JsonEncoder.withIndent('  ').convert(v);
  }

  /// Erases [user], their devices, flow records, experience samples and personal rules (ADR-0036).
  Future<UserErased> eraseUser(String tenant, String user) async => UserErased.fromJson(
    obj(await _send('DELETE', '/v1/admin/tenants/${_seg(tenant)}/users/${_seg(user)}'), 'userErased'),
  );

  Future<ProvisioningKey> createProvisioningKey(String tenant, ProvisioningKeyRequest r) async =>
      ProvisioningKey.fromJson(
        obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/provisioning-keys', body: r.toJson()), 'key'),
      );

  // --- policy ---

  /// The tenant policy, with the ETag it was read at (issue #19).
  Future<TenantPolicy> getPolicy(String tenant) async {
    final (v, h) = await _sendH('GET', '/v1/admin/tenants/${_seg(tenant)}/policy');
    return TenantPolicy.fromJson(obj(v, 'policy'))..etag = h['etag'] ?? '';
  }

  /// Saves the policy with `If-Match: [p.etag]`, so the server refuses (412) if someone else
  /// changed the policy since it was read. Throws [StateError] if [p.etag] is empty (the policy
  /// was never loaded from the server). Sends [note] as query parameter `note` only when not empty,
  /// and [confirmWithin] as query parameter `confirmWithin` only when greater than 0.
  Future<void> putPolicy(String tenant, TenantPolicy p, {String? note, int confirmWithin = 0}) async {
    if (p.etag.isEmpty) {
      throw StateError('policy was not loaded from the server');
    }
    final trimmedNote = (note ?? '').trim();
    final query = <String, String>{
      if (trimmedNote.isNotEmpty) 'note': trimmedNote,
      if (confirmWithin > 0) 'confirmWithin': '$confirmWithin',
    };
    final (_, h) = await _sendH(
      'PUT',
      '/v1/admin/tenants/${_seg(tenant)}/policy',
      body: p.toJson(),
      query: query.isEmpty ? null : query,
      headers: {'If-Match': p.etag},
    );
    p.etag = h['etag'] ?? '';
  }

  /// Lists one page of policy versions for [tenant], newest first (ADR-0071).
  Future<PolicyVersions> listPolicyVersions(String tenant, {int? before}) async {
    final query = before != null && before > 0 ? {'before': '$before'} : null;
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/policy/versions', query: query);
    return PolicyVersions.fromJson(_lenientObject(v));
  }

  /// Compares policy version [from] with version [to] for [tenant] (ADR-0071).
  Future<PolicyDiff> policyDiff(String tenant, int from, int to) async {
    final v = await _send(
      'GET',
      '/v1/admin/tenants/${_seg(tenant)}/policy/diff',
      query: {'from': '$from', 'to': '$to'},
    );
    return PolicyDiff.fromJson(_lenientObject(v));
  }

  /// Restores policy [version] of [tenant] as a new version, sending `If-Match: [etag]` (ADR-0071).
  /// Sends [confirmWithin] in the body only when greater than 0 (ADR-0072).
  Future<PolicyVersion> restorePolicy(
    String tenant,
    int version, {
    String? note,
    required String etag,
    int confirmWithin = 0,
  }) async {
    final trimmedNote = (note ?? '').trim();
    final (v, _) = await _sendH(
      'POST',
      '/v1/admin/tenants/${_seg(tenant)}/policy/versions/$version/restore',
      body: <String, dynamic>{
        if (trimmedNote.isNotEmpty) 'note': trimmedNote,
        if (confirmWithin > 0) 'confirmWithin': confirmWithin,
      },
      headers: {'If-Match': etag},
    );
    return PolicyVersion.fromJson(_lenientObject(v));
  }

  /// Returns the policy change waiting for confirmation for [tenant], or version 0 if none waits (ADR-0072).
  Future<PolicyPending> policyPending(String tenant) async {
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/policy/pending');
    return PolicyPending.fromJson(_lenientObject(v));
  }

  /// Confirms pending policy [version] for [tenant] (ADR-0072).
  Future<void> confirmPolicy(String tenant, int version) async {
    await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/policy/versions/$version/confirm');
  }

  /// Undoes pending policy [version] for [tenant] now and returns the resulting version (ADR-0072).
  Future<PolicyVersion> revertPolicy(String tenant, int version) async {
    final v = await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/policy/versions/$version/revert');
    return PolicyVersion.fromJson(_lenientObject(v));
  }

  /// Evaluates a sample flow against a device's current signed snapshot (issue #75).
  Future<PolicyTestResult> policyTest(String tenant, PolicyTestRequest request) async => PolicyTestResult.fromJson(
    obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/policy-test', body: request.toJson()), 'policyTest'),
  );

  /// Control Plane description: the pinned control URL for enrollment QR codes (issue #19).
  Future<AdminInfo> info() async => AdminInfo.fromJson(obj(await _send('GET', '/v1/admin/info'), 'info'));

  // --- flows ---

  Future<FlowBatch> listFlows(String tenant, {int limit = 500}) async {
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/flows', query: {'limit': '$limit'});
    return v == null ? FlowBatch() : FlowBatch.fromJson(obj(v, 'flows'));
  }

  // --- digital experience (issue #76) ---

  Future<List<ExperienceSummary>> experience(String tenant, {DateTime? since, String? device}) async {
    final query = <String, String>{};
    if (since != null) {
      query['since'] = '${since.millisecondsSinceEpoch ~/ 1000}';
    }
    if (device != null && device.isNotEmpty) {
      query['device'] = device;
    }
    return _list(
      await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/experience', query: query.isEmpty ? null : query),
      ExperienceSummary.fromJson,
    );
  }

  // --- devices ---

  Future<List<AdminDevice>> listDevices(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/devices'), AdminDevice.fromJson);

  Future<DevicePosture?> getDevicePosture(String tenant, String device) async {
    try {
      final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/devices/${_seg(device)}/posture');
      return v == null ? null : DevicePosture.fromJson(v as Map<String, dynamic>);
    } on ApiException catch (e) {
      if (e.status == 404) return null;
      rethrow;
    }
  }

  Future<void> revokeDevice(String tenant, String device) async =>
      _send('POST', '/v1/admin/tenants/${_seg(tenant)}/devices/${_seg(device)}/revoke');

  // --- admin identity and tenant admin tokens (ST-03) ---

  Future<AdminIdentity> whoami() async =>
      AdminIdentity.fromJson(obj(await _send('GET', '/v1/admin/whoami'), 'identity'));

  Future<List<AdminToken>> listAdminTokens(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/admin-tokens'), AdminToken.fromJson);

  /// Creates a tenant admin token; [validFor] null means the server default (90 days).
  Future<AdminTokenCreated> createAdminToken(String tenant, String name, {Duration? validFor, String? role}) async =>
      AdminTokenCreated.fromJson(
        obj(
          await _send(
            'POST',
            '/v1/admin/tenants/${_seg(tenant)}/admin-tokens',
            body: {
              'name': name,
              if (validFor != null) 'validForSeconds': validFor.inSeconds,
              if (role != null && role.isNotEmpty) 'role': role,
            },
          ),
          'adminToken',
        ),
      );

  Future<void> revokeAdminToken(String tenant, String id) async =>
      _send('POST', '/v1/admin/tenants/${_seg(tenant)}/admin-tokens/${_seg(id)}/revoke');

  /// Admin writes on [tenant], newest first.
  /// Checks the audit hash chain (super-admin only, ADR-0028).
  Future<AuditVerification> verifyAudit() async =>
      AuditVerification.fromJson(obj(await _send('GET', '/v1/admin/audit/verify'), 'verification'));

  /// The deployment health for the status page (super-admin only, issue #73).
  Future<AdminStatus> status() async => AdminStatus.fromJson(obj(await _send('GET', '/v1/admin/status'), 'status'));

  Future<List<AuditEntry>> listAudit(String tenant, {int limit = 500}) async => _list(
    await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/audit', query: {'limit': '$limit'}),
    AuditEntry.fromJson,
  );

  /// The built-in SaaS catalog (ADR-0017).
  Future<List<SaasApp>> saasCatalog() async => _list(await _send('GET', '/v1/admin/saas/catalog'), SaasApp.fromJson);

  /// The web category list loaded by the Control Plane (ADR-0022).
  Future<CategoryCatalog> categories() async =>
      CategoryCatalog.fromJson(obj(await _send('GET', '/v1/admin/categories'), 'categories'));

  /// The built-in blocklists (issue #63).
  Future<List<BuiltinBlocklist>> blocklists() async =>
      _list(await _send('GET', '/v1/admin/blocklists'), BuiltinBlocklist.fromJson);

  // --- isolation nodes (ADR-0059) ---

  Future<List<AdminIsolationNode>> listIsolationNodes() async =>
      _list(await _send('GET', '/v1/admin/isolation-nodes'), AdminIsolationNode.fromJson);

  Future<AdminIsolationNodeCreated> createIsolationNode(String name, List<String> edges) async =>
      AdminIsolationNodeCreated.fromJson(
        obj(await _send('POST', '/v1/admin/isolation-nodes', body: {'name': name, 'edges': edges}), 'node'),
      );

  Future<void> revokeIsolationNode(String id) async => _send('POST', '/v1/admin/isolation-nodes/${_seg(id)}/revoke');

  /// Whether [tenant] can use the isolate outcome.
  Future<IsolationStatus> isolationStatus(String tenant) async =>
      IsolationStatus.fromJson(obj(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/isolation'), 'isolation'));

  // --- edges ---

  Future<List<AdminEdge>> listEdges() async => _list(await _send('GET', '/v1/admin/edges'), AdminEdge.fromJson);

  Future<void> createEdge(String id, {String tenantId = ''}) async => _send(
    'POST',
    '/v1/admin/edges',
    body: AdminEdge(id: id, tenantId: tenantId).toJson(),
  );

  Future<void> revokeEdge(String id) async => _send('POST', '/v1/admin/edges/${_seg(id)}/revoke');

  // --- Connectors ---

  Future<List<AdminConnector>> listConnectors(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/connectors'), AdminConnector.fromJson);

  Future<AdminConnectorCreated> createConnector(String tenant, AdminConnectorRequest r) async =>
      AdminConnectorCreated.fromJson(
        obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/connectors', body: r.toJson()), 'connector'),
      );

  Future<void> revokeConnector(String tenant, String connector) async =>
      _send('POST', '/v1/admin/tenants/${_seg(tenant)}/connectors/${_seg(connector)}/revoke');

  // --- OIDC ---

  Future<TenantOidc?> getTenantOidc(String tenant) async {
    try {
      final (v, h) = await _sendH('GET', '/v1/admin/tenants/${_seg(tenant)}/oidc');
      if (v == null) return null;
      return TenantOidc.fromJson(obj(v, 'oidc'))..etag = h['etag'] ?? '';
    } on ApiException catch (e) {
      if (e.status == 404) return null;
      rethrow;
    }
  }

  Future<TenantOidc> putTenantOidc(String tenant, TenantOidc oidc, {String? clientSecret}) async {
    final (v, h) = await _sendH(
      'PUT',
      '/v1/admin/tenants/${_seg(tenant)}/oidc',
      body: oidc.toJson(clientSecret: clientSecret),
      headers: oidc.etag.isEmpty ? const {'If-None-Match': '*'} : {'If-Match': oidc.etag},
    );
    return TenantOidc.fromJson(obj(v, 'oidc'))..etag = h['etag'] ?? '';
  }

  Future<void> deleteTenantOidc(String tenant, {String etag = ''}) async {
    await _sendH('DELETE', '/v1/admin/tenants/${_seg(tenant)}/oidc', headers: etag.isEmpty ? null : {'If-Match': etag});
  }

  // --- SAML (ADR-0047) ---

  Future<TenantSaml?> getTenantSaml(String tenant) async {
    try {
      final (v, h) = await _sendH('GET', '/v1/admin/tenants/${_seg(tenant)}/saml');
      if (v == null) return null;
      return TenantSaml.fromJson(obj(v, 'saml'))..etag = h['etag'] ?? '';
    } on ApiException catch (e) {
      if (e.status == 404) return null;
      rethrow;
    }
  }

  Future<TenantSaml> putTenantSaml(String tenant, TenantSaml saml) async {
    final (v, h) = await _sendH(
      'PUT',
      '/v1/admin/tenants/${_seg(tenant)}/saml',
      body: saml.toJson(),
      headers: saml.etag.isEmpty ? const {'If-None-Match': '*'} : {'If-Match': saml.etag},
    );
    return TenantSaml.fromJson(obj(v, 'saml'))..etag = h['etag'] ?? '';
  }

  /// Reads and checks identity provider metadata; nothing is saved.
  Future<SamlTestResult> testTenantSaml(String tenant, {String metadataUrl = '', String metadataXml = ''}) async {
    final v = await _send(
      'POST',
      '/v1/admin/tenants/${_seg(tenant)}/saml/test',
      body: {'idpMetadataUrl': metadataUrl, 'idpMetadataXml': metadataXml},
    );
    return SamlTestResult.fromJson(obj(v, 'samlTest'));
  }

  Future<void> deleteTenantSaml(String tenant, {String etag = ''}) async {
    await _sendH('DELETE', '/v1/admin/tenants/${_seg(tenant)}/saml', headers: etag.isEmpty ? null : {'If-Match': etag});
  }

  // --- Retention (ADR-0039) ---

  Future<TenantRetention> getTenantRetention(String tenant) async {
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/retention');
    return TenantRetention.fromJson(obj(v, 'retention'));
  }

  Future<TenantRetention> putTenantRetention(String tenant, int flowDays, int experienceDays) async {
    final v = await _send(
      'PUT',
      '/v1/admin/tenants/${_seg(tenant)}/retention',
      body: TenantRetention(flowDays: flowDays, experienceDays: experienceDays).toJson(),
    );
    return TenantRetention.fromJson(obj(v, 'retention'));
  }

  // --- Log export (ADR-0042) ---

  Future<List<ExportDestination>> listExports(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/exports'), ExportDestination.fromJson);

  Future<ExportDestination> createExport(String tenant, ExportDestination d) async => ExportDestination.fromJson(
    obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/exports', body: d.toJson()), 'export'),
  );

  Future<ExportDestination> updateExport(String tenant, ExportDestination d) async => ExportDestination.fromJson(
    obj(await _send('PUT', '/v1/admin/tenants/${_seg(tenant)}/exports/${_seg(d.id)}', body: d.toJson()), 'export'),
  );

  Future<void> deleteExport(String tenant, String id) async =>
      _send('DELETE', '/v1/admin/tenants/${_seg(tenant)}/exports/${_seg(id)}');

  Future<ExportTestResult> testExport(String tenant, String id) async => ExportTestResult.fromJson(
    obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/exports/${_seg(id)}/test'), 'exportTest'),
  );

  // --- Client updates (ADR-0043, ADR-0065) ---

  static Json _lenientObject(Object? v) {
    if (v is Map<String, dynamic>) return v;
    if (v is Map) {
      return <String, dynamic>{
        for (final e in v.entries)
          if (e.key is String) e.key as String: e.value,
      };
    }
    return <String, dynamic>{};
  }

  /// Reads the tenant's client update settings.
  Future<TenantClientUpdates> getClientUpdates(String tenant) async {
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/client-updates');
    return TenantClientUpdates.fromJson(obj(v, 'clientUpdates'));
  }

  /// Updates the tenant's recommended client version and Windows/Linux automatic update schedule.
  Future<TenantClientUpdates> putClientUpdates(String tenant, String recommendedVersion, String autoUpdate) async {
    final v = await _send(
      'PUT',
      '/v1/admin/tenants/${_seg(tenant)}/client-updates',
      body: TenantClientUpdates(recommendedVersion: recommendedVersion, autoUpdate: autoUpdate).toJson(),
    );
    return TenantClientUpdates.fromJson(obj(v, 'clientUpdates'));
  }

  /// Lists the client version, open request and last update status of each non-revoked device.
  Future<List<ClientUpdateDevice>> listClientUpdateDevices(String tenant) async {
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/client-updates/devices');
    if (v is! List) return <ClientUpdateDevice>[];
    return [
      for (final e in v)
        if (e is Map) ClientUpdateDevice.fromJson(_lenientObject(e)),
    ];
  }

  /// Requests client updates for [deviceIds] in sequential batches of at most 500 devices.
  Future<ClientUpdateRequestResult> requestClientUpdates(
    String tenant,
    List<String> deviceIds, [
    String version = '',
  ]) async {
    final trimmedVersion = version.trim();
    if (deviceIds.isEmpty) {
      return ClientUpdateRequestResult(version: trimmedVersion);
    }
    const maxBatch = ClientUpdateRequestCreate.maxDevicesPerCall;
    var resolvedVersion = trimmedVersion;
    final requested = <String>[];
    final upToDate = <String>[];
    for (var i = 0; i < deviceIds.length; i += maxBatch) {
      final end = (i + maxBatch) > deviceIds.length ? deviceIds.length : (i + maxBatch);
      final req = ClientUpdateRequestCreate(deviceIds: deviceIds.sublist(i, end), version: trimmedVersion);
      final v = await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/client-updates/requests', body: req.toJson());
      final part = ClientUpdateRequestResult.fromJson(_lenientObject(v));
      if (part.version.isNotEmpty) resolvedVersion = part.version;
      requested.addAll(part.requested);
      upToDate.addAll(part.upToDate);
    }
    return ClientUpdateRequestResult(version: resolvedVersion, requested: requested, upToDate: upToDate);
  }

  /// Cancels one open client update request.
  Future<void> cancelClientUpdate(String tenant, String requestId) async {
    await _send('DELETE', '/v1/admin/tenants/${_seg(tenant)}/client-updates/requests/${_seg(requestId)}');
  }

  // --- Dedicated egress addresses (ADR-0045) ---

  /// Lists the tenant's dedicated egress addresses on every usable Edge.
  Future<TenantEgress> getTenantEgress(String tenant) async {
    final v = await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/egress');
    return TenantEgress.fromJson(obj(v, 'egress'));
  }

  // --- Branch sites (ADR-0041) ---

  Future<List<Site>> listSites(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/sites'), Site.fromJson);

  Future<Site> getSite(String tenant, String id) async =>
      Site.fromJson(obj(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/sites/${_seg(id)}'), 'site'));

  Future<Site> createSite(String tenant, Site s) async =>
      Site.fromJson(obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/sites', body: s.toJson()), 'site'));

  Future<Site> updateSite(String tenant, Site s) async => Site.fromJson(
    obj(await _send('PUT', '/v1/admin/tenants/${_seg(tenant)}/sites/${_seg(s.id)}', body: s.toJson()), 'site'),
  );

  Future<void> deleteSite(String tenant, String id) async =>
      _send('DELETE', '/v1/admin/tenants/${_seg(tenant)}/sites/${_seg(id)}');

  // --- Local users (ADR-0061) ---

  Future<List<LocalUser>> listLocalUsers(String tenant) async =>
      _list(await _send('GET', '/v1/admin/tenants/${_seg(tenant)}/local-users'), LocalUser.fromJson);

  Future<LocalUserSetup> createLocalUser(String tenant, LocalUserRequest req) async => LocalUserSetup.fromJson(
    obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/local-users', body: req.toJson()), 'localUserSetup'),
  );

  Future<LocalUser> updateLocalUser(String tenant, String id, LocalUserRequest req) async => LocalUser.fromJson(
    obj(
      await _send('PUT', '/v1/admin/tenants/${_seg(tenant)}/local-users/${_seg(id)}', body: req.toJson()),
      'localUser',
    ),
  );

  Future<void> deleteLocalUser(String tenant, String id) async =>
      _send('DELETE', '/v1/admin/tenants/${_seg(tenant)}/local-users/${_seg(id)}');

  Future<void> signOutLocalUser(String tenant, String id) =>
      _send('POST', '/v1/admin/tenants/${_seg(tenant)}/local-users/${_seg(id)}/sign-out');

  Future<LocalUserSetup> resetLocalUser(String tenant, String id) async => LocalUserSetup.fromJson(
    obj(await _send('POST', '/v1/admin/tenants/${_seg(tenant)}/local-users/${_seg(id)}/reset'), 'localUserSetup'),
  );

  /// Loads the one-time TOTP setup seed for a setup link (no admin token).
  Future<LocalSetupInfo> localSetupInfo(String token) async => LocalSetupInfo.fromJson(
    obj(await _send('POST', '/v1/auth/local/setup/info', body: {'token': token}, auth: false), 'localSetupInfo'),
  );

  /// Completes a local account setup link with a password and TOTP code (no admin token).
  Future<void> completeLocalSetup(String token, String password, String code) async =>
      _send('POST', '/v1/auth/local/setup', body: {'token': token, 'password': password, 'code': code}, auth: false);

  /// Signs a local user in to the portal and returns a 1-hour token (no admin token).
  Future<LocalLoginResponse> localLogin(String tenant, String email, String password, String code) async =>
      LocalLoginResponse.fromJson(
        obj(
          await _send(
            'POST',
            '/v1/auth/local/${_seg(tenant.trim())}/login',
            body: {'email': email, 'password': password, 'code': code},
            auth: false,
          ),
          'localLoginResponse',
        ),
      );
}
