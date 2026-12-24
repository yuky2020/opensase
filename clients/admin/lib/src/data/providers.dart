import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import 'session.dart';

const _controlUrlKey = 'opensase.admin.controlUrl';
const _tenantKey = 'opensase.admin.tenant';

/// Admin settings: the control URL put into enrollment QR codes. Non-secret, so it is kept in
/// localStorage. Defaults to the portal's own origin (the pin still has to be appended).
class ControlUrlNotifier extends Notifier<String> {
  @override
  String build() => ref.read(persistentStorageProvider).read(_controlUrlKey) ?? '';

  void set(String url) {
    url = url.trim();
    ref.read(persistentStorageProvider).write(_controlUrlKey, url.isEmpty ? null : url);
    state = url;
  }
}

final controlUrlProvider = NotifierProvider<ControlUrlNotifier, String>(ControlUrlNotifier.new);

/// The Control Plane's own description (issue #19).
final adminInfoProvider = FutureProvider<AdminInfo>((ref) => ref.watch(apiProvider).info());

/// Whether the Control Plane exposes the policy history endpoints (ADR-0071).
final hasPolicyHistoryProvider = Provider<bool>(
  (ref) => ref.watch(adminInfoProvider).value?.features.contains('policy-history') ?? false,
);

/// Whether the Control Plane exposes the policy confirmation endpoints (ADR-0072).
final hasPolicyConfirmProvider = Provider<bool>(
  (ref) => ref.watch(adminInfoProvider).value?.features.contains('policy-confirm') ?? false,
);

/// The control URL for enrollment QR codes: the admin's setting if any, else the pinned URL the
/// Control Plane reports.
final effectiveControlUrlProvider = Provider<String>((ref) {
  final set = ref.watch(controlUrlProvider);
  if (set.isNotEmpty) return set;
  return ref.watch(adminInfoProvider).value?.controlUrl ?? '';
});

/// The tenant the per-tenant screens show.
class SelectedTenantNotifier extends Notifier<String?> {
  @override
  String? build() => ref.read(persistentStorageProvider).read(_tenantKey);

  void select(String? id) {
    ref.read(persistentStorageProvider).write(_tenantKey, id);
    state = id;
  }
}

final selectedTenantProvider = NotifierProvider<SelectedTenantNotifier, String?>(SelectedTenantNotifier.new);

final tenantsProvider = FutureProvider<List<AdminTenant>>((ref) => ref.watch(apiProvider).listTenants());

/// The selected tenant if it still exists, else the first one.
final currentTenantProvider = Provider<String?>((ref) {
  final tenants = ref.watch(tenantsProvider).value;
  final sel = ref.watch(selectedTenantProvider);
  if (tenants == null) return sel;
  if (tenants.any((t) => t.id == sel)) return sel;
  return tenants.isEmpty ? null : tenants.first.id;
});

final usersProvider = FutureProvider.family<List<AdminUser>, String>((ref, t) => ref.watch(apiProvider).listUsers(t));

final devicesProvider = FutureProvider.family<List<AdminDevice>, String>(
  (ref, t) => ref.watch(apiProvider).listDevices(t),
);

final devicePostureProvider = FutureProvider.family<DevicePosture?, (String, String)>(
  (ref, arg) => ref.watch(apiProvider).getDevicePosture(arg.$1, arg.$2),
);

/// Per-device client update state of a tenant (ADR-0065); null on an older Control Plane
/// without the endpoint. Other errors propagate, so a failed refresh keeps the last value.
final deviceUpdatesProvider = FutureProvider.family<Map<String, ClientUpdateDevice>?, String>((ref, t) async {
  try {
    final list = await ref.watch(apiProvider).listClientUpdateDevices(t);
    return {for (final d in list) d.deviceId: d};
  } on ApiException catch (e) {
    if (e.status == 404 || e.status == 405) return null;
    rethrow;
  }
});

/// Refresh period of the Devices screen while an update request is open; null disables the timer (tests).
final deviceUpdatesRefreshPeriodProvider = Provider<Duration?>((ref) => const Duration(seconds: 30));

final connectorsProvider = FutureProvider.family<List<AdminConnector>, String>(
  (ref, t) => ref.watch(apiProvider).listConnectors(t),
);

final sitesProvider = FutureProvider.family<List<Site>, String>((ref, t) => ref.watch(apiProvider).listSites(t));

/// Who is signed in: the super-admin or a tenant admin (ST-03).
final identityProvider = FutureProvider<AdminIdentity>((ref) => ref.watch(apiProvider).whoami());

/// True once the Control Plane confirmed the super-admin. False while loading, so
/// super-admin-only UI (tenant creation, Edges) never flashes for a tenant admin.
final isSuperProvider = Provider<bool>((ref) => ref.watch(identityProvider).value?.isSuper ?? false);

final edgesProvider = FutureProvider<List<AdminEdge>>((ref) => ref.watch(apiProvider).listEdges());

final isolationNodesProvider = FutureProvider<List<AdminIsolationNode>>(
  (ref) => ref.watch(apiProvider).listIsolationNodes(),
);

/// Whether the tenant can use the isolate outcome. A Control Plane that does not know the
/// endpoint, or any error, reads as not available.
final isolationStatusProvider = FutureProvider.family<IsolationStatus, String>((ref, t) async {
  try {
    return await ref.watch(apiProvider).isolationStatus(t);
  } on Object {
    return IsolationStatus();
  }
});

final auditProvider = FutureProvider.family<List<AuditEntry>, String>((ref, t) => ref.watch(apiProvider).listAudit(t));
final auditVerifyProvider = FutureProvider<AuditVerification>((ref) => ref.watch(apiProvider).verifyAudit());
final statusProvider = FutureProvider<AdminStatus>((ref) => ref.watch(apiProvider).status());

final saasCatalogProvider = FutureProvider<List<SaasApp>>((ref) => ref.watch(apiProvider).saasCatalog());
final categoriesProvider = FutureProvider<CategoryCatalog>((ref) => ref.watch(apiProvider).categories());
final blocklistsProvider = FutureProvider<List<BuiltinBlocklist>>((ref) => ref.watch(apiProvider).blocklists());

final adminTokensProvider = FutureProvider.family<List<AdminToken>, String>(
  (ref, t) => ref.watch(apiProvider).listAdminTokens(t),
);

final tenantOidcProvider = FutureProvider.family<TenantOidc?, String>(
  (ref, t) => ref.watch(apiProvider).getTenantOidc(t),
);

final tenantSamlProvider = FutureProvider.family<TenantSaml?, String>(
  (ref, t) => ref.watch(apiProvider).getTenantSaml(t),
);

/// Number of flow records the Activity and Overview screens fetch.
const flowLimit = 500;

final flowsProvider = FutureProvider.family<List<FlowRecord>, String>(
  (ref, t) async => (await ref.watch(apiProvider).listFlows(t, limit: flowLimit)).records,
);

/// Refresh period of the Experience screen; null disables the timer (tests).
final experienceRefreshPeriodProvider = Provider<Duration?>((ref) => const Duration(seconds: 60));

/// Query parameters for digital experience telemetry (issue #76).
class ExperienceQuery {
  const ExperienceQuery({required this.tenant, required this.since, this.device});

  final String tenant;
  final DateTime since;
  final String? device;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ExperienceQuery &&
          runtimeType == other.runtimeType &&
          tenant == other.tenant &&
          since.millisecondsSinceEpoch ~/ 1000 == other.since.millisecondsSinceEpoch ~/ 1000 &&
          device == other.device;

  @override
  int get hashCode => Object.hash(tenant, since.millisecondsSinceEpoch ~/ 1000, device);
}

final experienceProvider = FutureProvider.autoDispose.family<List<ExperienceSummary>, ExperienceQuery>(
  (ref, q) => ref.watch(apiProvider).experience(q.tenant, since: q.since, device: q.device),
);

/// Current time; overridable in tests.
final clockProvider = Provider<DateTime Function()>((ref) => DateTime.now);
