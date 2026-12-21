import 'dart:convert';
import 'dart:math' as math;

import '../contracts/api.dart';
import '../contracts/engine_types.dart';
import '../contracts/policy.dart';

/// Number of days of hourly totals kept on disk.
const int insightsRetentionDays = 7;

/// Maximum number of hourly buckets kept on disk (7 days × 24 hours).
const int insightsMaxStoredHours = insightsRetentionDays * 24;

/// Maximum entries shown in each "Top" breakdown chart.
const int insightsTopLimit = 8;

/// Maximum number of flow fingerprints kept in the recently-seen map.
const int insightsMaxFingerprints = 2000;

/// Serialized schema version for [InsightsHistory].
const int insightsStoreVersion = 2;

/// Safety cap on raw persisted store size (256 KiB).
const int insightsMaxRawBytes = 256 * 1024;

/// Time range displayed on the Insights screen.
enum InsightsPeriod { last24Hours, last7Days }

/// High-level reason a connection was blocked, derived from [Decision.layer].
enum BlockReason { firewallRules, dns, web, app, other }

const int _fnvOffset = (0xcbf29ce4 << 32) | 0x84222325;
const int _fnvPrime = 0x100000001b3;
const int _fingerprintMask = 0x000fffffffffffff;

int _fnvString(int hash, String value) {
  var h = hash;
  for (final b in utf8.encode(value)) {
    h = (h ^ b) * _fnvPrime;
  }
  return (h ^ 0xff) * _fnvPrime;
}

int _fnvInt64(int hash, int value) {
  var h = hash;
  for (var shift = 0; shift < 64; shift += 8) {
    h = (h ^ ((value >>> shift) & 0xff)) * _fnvPrime;
  }
  return h;
}

/// Computes a 52-bit FNV-1a fingerprint from non-identifying flow fields only:
/// start, end, bytesIn, bytesOut, protocol, destination port, and action.
int flowFingerprint(FlowRecord record) {
  var h = _fnvOffset;
  h = _fnvString(h, record.start);
  h = _fnvString(h, record.end);
  h = _fnvInt64(h, record.bytesIn);
  h = _fnvInt64(h, record.bytesOut);
  h = _fnvString(h, record.flow.protocol);
  h = _fnvInt64(h, record.flow.dstPort);
  final actionByte = switch (record.decision.action) {
    Verdict.allow => 1,
    Verdict.block => 2,
    Verdict.ask => 3,
  };
  h = (h ^ actionByte) * _fnvPrime;
  return ((h >>> 52) ^ h) & _fingerprintMask;
}

/// Parses a flow timestamp string into UTC, returning null for empty, malformed,
/// or zero timestamps (such as Go's `0001-01-01T00:00:00Z` or Unix epoch zero).
DateTime? parseFlowTimestamp(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty || trimmed.startsWith('0001-')) return null;
  final parsed = DateTime.tryParse(trimmed);
  if (parsed == null) return null;
  final utc = parsed.toUtc();
  if (utc.year <= 1 || utc.millisecondsSinceEpoch <= 0) return null;
  return utc;
}

/// Returns the effective UTC timestamp of [record]: valid `end`, falling back to valid `start`.
DateTime? flowTimestamp(FlowRecord record) => parseFlowTimestamp(record.end) ?? parseFlowTimestamp(record.start);

/// Truncates [dt] to the start of its UTC hour.
DateTime utcHourFloor(DateTime dt) {
  final u = dt.toUtc();
  return DateTime.utc(u.year, u.month, u.day, u.hour);
}

/// Normalizes a full host name without attempting registrable-domain extraction.
/// Returns an empty string when no host name is present.
String normalizeHost(String domain) {
  var s = domain.trim().toLowerCase();
  while (s.endsWith('.')) {
    s = s.substring(0, s.length - 1);
  }
  return s;
}

/// Maps [Decision.layer] to one of the five display block reasons.
BlockReason classifyBlockLayer(String layer) => switch (layer.trim().toLowerCase()) {
  'tenant' || 'user' || 'default' || 'lockdown' => BlockReason.firewallRules,
  'dns' => BlockReason.dns,
  'web' => BlockReason.web,
  'app' => BlockReason.app,
  _ => BlockReason.other,
};

/// Converts a UTC instant to a wall-clock [DateTime] in local time (or shifted by [localOffset] in tests).
/// The returned value carries the target wall-clock fields (`year`, `month`, `day`, `hour`, ...) in UTC
/// so date formatting never drifts on synthetic offsets or host DST boundaries.
DateTime toDisplayWallClock(DateTime utc, {Duration? localOffset}) {
  if (localOffset != null) {
    final shifted = utc.toUtc().add(localOffset);
    return DateTime.utc(
      shifted.year,
      shifted.month,
      shifted.day,
      shifted.hour,
      shifted.minute,
      shifted.second,
    );
  }
  final local = utc.toLocal();
  return DateTime.utc(local.year, local.month, local.day, local.hour, local.minute, local.second);
}

/// Privacy-safe totals for one UTC hour. Contains no site, address, or app identifiers.
class HourlyBucket {
  HourlyBucket({
    required DateTime hourUtc,
    this.bytesIn = 0,
    this.bytesOut = 0,
    this.allowed = 0,
    this.blocked = 0,
  }) : hourUtc = utcHourFloor(hourUtc);

  final DateTime hourUtc;
  final int bytesIn;
  final int bytesOut;
  final int allowed;
  final int blocked;

  int get totalBytes => bytesIn + bytesOut;
  int get totalConnections => allowed + blocked;

  HourlyBucket add({required int bytesIn, required int bytesOut, required int allowed, required int blocked}) =>
      HourlyBucket(
        hourUtc: hourUtc,
        bytesIn: this.bytesIn + bytesIn,
        bytesOut: this.bytesOut + bytesOut,
        allowed: this.allowed + allowed,
        blocked: this.blocked + blocked,
      );

  Map<String, dynamic> toJson() => {
    'hour': hourUtc.toUtc().toIso8601String(),
    'bytesIn': bytesIn,
    'bytesOut': bytesOut,
    'allowed': allowed,
    'blocked': blocked,
  };

  static HourlyBucket? tryFromJson(Object? raw) {
    if (raw is! Map) return null;
    final hourRaw = raw['hour'];
    final bytesIn = raw['bytesIn'];
    final bytesOut = raw['bytesOut'];
    final allowed = raw['allowed'];
    final blocked = raw['blocked'];
    if (hourRaw is! String || bytesIn is! int || bytesOut is! int || allowed is! int || blocked is! int) {
      return null;
    }
    if (bytesIn < 0 || bytesOut < 0 || allowed < 0 || blocked < 0) return null;
    final hour = parseFlowTimestamp(hourRaw);
    if (hour == null) return null;
    return HourlyBucket(
      hourUtc: utcHourFloor(hour),
      bytesIn: bytesIn,
      bytesOut: bytesOut,
      allowed: allowed,
      blocked: blocked,
    );
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is HourlyBucket &&
          hourUtc == other.hourUtc &&
          bytesIn == other.bytesIn &&
          bytesOut == other.bytesOut &&
          allowed == other.allowed &&
          blocked == other.blocked;

  @override
  int get hashCode => Object.hash(hourUtc, bytesIn, bytesOut, allowed, blocked);
}

/// Persisted hourly totals, recently counted flow fingerprints, and clear time floor.
///
/// Only hourly totals, 52-bit fingerprints of non-identifying flow fields, and an optional
/// clear timestamp are stored (never site names, IP addresses, app names, or rules).
class InsightsHistory {
  InsightsHistory._({
    required Map<DateTime, HourlyBucket> buckets,
    required Map<int, int> seen,
    required this.clearedBeforeUtc,
  }) : buckets = Map<DateTime, HourlyBucket>.unmodifiable(buckets),
       seen = Map<int, int>.unmodifiable(seen);

  factory InsightsHistory.empty() => InsightsHistory._(
    buckets: const {},
    seen: const {},
    clearedBeforeUtc: null,
  );

  /// Creates an [InsightsHistory] from pre-built buckets (for tests).
  factory InsightsHistory.fromBuckets(
    Iterable<HourlyBucket> buckets, {
    Map<int, int> seen = const {},
    DateTime? clearedBeforeUtc,
  }) {
    final map = <DateTime, HourlyBucket>{};
    for (final b in buckets) {
      final h = utcHourFloor(b.hourUtc);
      final prev = map[h];
      map[h] = prev == null
          ? HourlyBucket(
              hourUtc: h,
              bytesIn: math.max(0, b.bytesIn),
              bytesOut: math.max(0, b.bytesOut),
              allowed: math.max(0, b.allowed),
              blocked: math.max(0, b.blocked),
            )
          : prev.add(
              bytesIn: math.max(0, b.bytesIn),
              bytesOut: math.max(0, b.bytesOut),
              allowed: math.max(0, b.allowed),
              blocked: math.max(0, b.blocked),
            );
    }
    final boundedSeen = <int, int>{};
    for (final e in seen.entries) {
      if (e.key < 0 || e.key > _fingerprintMask || e.value <= 0) continue;
      boundedSeen.remove(e.key);
      boundedSeen[e.key] = e.value;
    }
    _trimSeen(boundedSeen);
    return InsightsHistory._(
      buckets: _boundBuckets(map),
      seen: boundedSeen,
      clearedBeforeUtc: clearedBeforeUtc?.toUtc(),
    );
  }

  /// Map from UTC hour start to totals for that hour.
  final Map<DateTime, HourlyBucket> buckets;

  /// Insertion-ordered map from 52-bit flow fingerprint to times counted (oldest first).
  final Map<int, int> seen;

  /// UTC timestamp of the latest clear; flows ending at or before this time are ignored.
  final DateTime? clearedBeforeUtc;

  bool get isEmpty => buckets.isEmpty;

  /// Buckets sorted chronologically from oldest to newest.
  List<HourlyBucket> get sortedBuckets {
    final list = buckets.values.toList()..sort((a, b) => a.hourUtc.compareTo(b.hourUtc));
    return list;
  }

  /// Serializes schema version, optional clear floor, hourly totals, and seen fingerprints.
  Map<String, dynamic> toJsonMap() => {
    'version': insightsStoreVersion,
    if (clearedBeforeUtc != null) 'clearedBefore': clearedBeforeUtc!.toUtc().toIso8601String(),
    'hours': [for (final b in sortedBuckets) b.toJson()],
    'seen': [
      for (final e in seen.entries) [e.key, e.value],
    ],
  };

  /// Encodes the privacy-safe store JSON string.
  String toJsonString() => jsonEncode(toJsonMap());

  /// Parses persisted JSON, returning [InsightsHistory.empty] on older, corrupt, or oversized data.
  static InsightsHistory fromJsonString(String raw) {
    if (raw.isEmpty || raw.length > insightsMaxRawBytes) return InsightsHistory.empty();
    if (utf8.encode(raw).length > insightsMaxRawBytes) return InsightsHistory.empty();
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map<String, dynamic>) return InsightsHistory.empty();
      if (decoded['version'] != insightsStoreVersion) return InsightsHistory.empty();

      DateTime? clearedBefore;
      if (decoded.containsKey('clearedBefore') && decoded['clearedBefore'] != null) {
        final rawFloor = decoded['clearedBefore'];
        if (rawFloor is! String) return InsightsHistory.empty();
        clearedBefore = parseFlowTimestamp(rawFloor);
        if (clearedBefore == null) return InsightsHistory.empty();
      }

      final hoursRaw = decoded['hours'];
      if (hoursRaw is! List) return InsightsHistory.empty();

      final seenRaw = decoded['seen'];
      if (seenRaw is! List) return InsightsHistory.empty();

      final map = <DateTime, HourlyBucket>{};
      for (final item in hoursRaw) {
        final bucket = HourlyBucket.tryFromJson(item);
        if (bucket == null) return InsightsHistory.empty();
        final prev = map[bucket.hourUtc];
        map[bucket.hourUtc] = prev == null
            ? bucket
            : prev.add(
                bytesIn: bucket.bytesIn,
                bytesOut: bucket.bytesOut,
                allowed: bucket.allowed,
                blocked: bucket.blocked,
              );
      }

      final seenMap = <int, int>{};
      for (final item in seenRaw) {
        if (item is! List || item.length != 2) return InsightsHistory.empty();
        final fp = item[0];
        final count = item[1];
        if (fp is! int || count is! int) return InsightsHistory.empty();
        if (fp < 0 || fp > _fingerprintMask || count <= 0) return InsightsHistory.empty();
        seenMap.remove(fp);
        seenMap[fp] = count;
      }
      _trimSeen(seenMap);

      return InsightsHistory._(
        buckets: _boundBuckets(map),
        seen: seenMap,
        clearedBeforeUtc: clearedBefore,
      );
    } catch (_) {
      return InsightsHistory.empty();
    }
  }

  /// Drops buckets older than the 7-day rolling window relative to [now] and enforces the size bound.
  InsightsHistory pruned(DateTime now) {
    final oldestKept = _oldestKeptHour(now);
    var removed = false;
    final kept = <DateTime, HourlyBucket>{};
    for (final e in buckets.entries) {
      if (e.key.isBefore(oldestKept)) {
        removed = true;
      } else {
        kept[e.key] = e.value;
      }
    }
    final bounded = _boundBuckets(kept);
    if (!removed && bounded.length == buckets.length) return this;
    return InsightsHistory._(
      buckets: bounded,
      seen: seen,
      clearedBeforeUtc: clearedBeforeUtc,
    );
  }

  /// Empties hourly totals while keeping seen fingerprints and raising the clear time floor.
  ///
  /// Any [pendingBatches] or [pendingEvents] queued before the clear have their fingerprints
  /// recorded without adding to the totals.
  InsightsHistory cleared(
    DateTime now, {
    Iterable<Iterable<FlowRecord>> pendingBatches = const [],
    Iterable<FlowRecord> pendingEvents = const [],
  }) {
    final nowUtc = now.toUtc();
    final floor = clearedBeforeUtc;
    final nextFloor = floor == null || nowUtc.isAfter(floor) ? nowUtc : floor;
    final oldestKept = _oldestKeptHour(nowUtc);
    final nextSeen = Map<int, int>.of(seen);

    for (final batch in pendingBatches) {
      final batchCounts = <int, int>{};
      for (final f in batch) {
        final ts = flowTimestamp(f);
        if (ts == null || utcHourFloor(ts).isBefore(oldestKept)) continue;
        final fp = flowFingerprint(f);
        batchCounts[fp] = (batchCounts[fp] ?? 0) + 1;
      }
      for (final entry in batchCounts.entries) {
        final prev = nextSeen.remove(entry.key) ?? 0;
        nextSeen[entry.key] = math.max(prev, entry.value);
      }
    }

    for (final ev in pendingEvents) {
      final ts = flowTimestamp(ev);
      if (ts == null || utcHourFloor(ts).isBefore(oldestKept)) continue;
      final fp = flowFingerprint(ev);
      final prev = nextSeen.remove(fp) ?? 0;
      nextSeen[fp] = math.max(prev, 1);
    }

    _trimSeen(nextSeen);
    return InsightsHistory._(
      buckets: const {},
      seen: nextSeen,
      clearedBeforeUtc: nextFloor,
    );
  }

  /// Idempotently ingests a refreshed batch of flows (such as from `recentFlows()`).
  ///
  /// For each fingerprint, counts `(occurrences in list - times already counted)` when positive
  /// in each flow's own UTC hour, then marks the list's fingerprints as recently seen.
  /// Returns `this` unchanged when nothing changed.
  InsightsHistory ingestBatch(Iterable<FlowRecord> flows, DateTime now) {
    final oldestKept = _oldestKeptHour(now);
    final floor = clearedBeforeUtc;
    final batchCounts = <int, int>{};
    final toCount = <({FlowRecord flow, DateTime hour})>[];

    for (final f in flows) {
      final ts = flowTimestamp(f);
      if (ts == null) continue;
      if (floor != null && !ts.isAfter(floor)) continue;
      final hour = utcHourFloor(ts);
      if (hour.isBefore(oldestKept)) continue;

      final fp = flowFingerprint(f);
      final occ = (batchCounts[fp] ?? 0) + 1;
      batchCounts[fp] = occ;
      if (occ > (seen[fp] ?? 0)) {
        toCount.add((flow: f, hour: hour));
      }
    }

    if (toCount.isEmpty && _isRecentSuffix(seen, batchCounts)) {
      return pruned(now);
    }

    final nextBuckets = _copyPrunedBuckets(oldestKept);
    for (final item in toCount) {
      _addFlow(nextBuckets, item.hour, item.flow);
    }

    final nextSeen = Map<int, int>.of(seen);
    for (final entry in batchCounts.entries) {
      final prev = nextSeen.remove(entry.key) ?? 0;
      nextSeen[entry.key] = math.max(prev, entry.value);
    }
    _trimSeen(nextSeen);

    return InsightsHistory._(
      buckets: _boundBuckets(nextBuckets),
      seen: nextSeen,
      clearedBeforeUtc: clearedBeforeUtc,
    );
  }

  /// Idempotently ingests one live flow event.
  ///
  /// Counts the flow only when its fingerprint has not been counted yet.
  /// Returns `this` unchanged when nothing changed.
  InsightsHistory ingestEvent(FlowRecord flow, DateTime now) {
    final ts = flowTimestamp(flow);
    if (ts == null) return pruned(now);
    final floor = clearedBeforeUtc;
    if (floor != null && !ts.isAfter(floor)) return pruned(now);

    final oldestKept = _oldestKeptHour(now);
    final hour = utcHourFloor(ts);
    if (hour.isBefore(oldestKept)) return pruned(now);

    final fp = flowFingerprint(flow);
    if (seen.containsKey(fp)) return pruned(now);

    final nextBuckets = _copyPrunedBuckets(oldestKept);
    _addFlow(nextBuckets, hour, flow);
    final nextSeen = Map<int, int>.of(seen)..[fp] = 1;
    _trimSeen(nextSeen);

    return InsightsHistory._(
      buckets: _boundBuckets(nextBuckets),
      seen: nextSeen,
      clearedBeforeUtc: clearedBeforeUtc,
    );
  }

  Map<DateTime, HourlyBucket> _copyPrunedBuckets(DateTime oldestKept) => {
    for (final e in buckets.entries)
      if (!e.key.isBefore(oldestKept)) e.key: e.value,
  };

  static bool _isRecentSuffix(Map<int, int> seen, Map<int, int> batchCounts) {
    if (batchCounts.isEmpty) return true;
    final skip = seen.length - batchCounts.length;
    if (skip < 0) return false;
    var i = 0;
    for (final key in seen.keys) {
      if (i++ < skip) continue;
      if (!batchCounts.containsKey(key)) return false;
    }
    return true;
  }

  static void _trimSeen(Map<int, int> map) {
    while (map.length > insightsMaxFingerprints) {
      map.remove(map.keys.first);
    }
  }

  static DateTime _oldestKeptHour(DateTime now) =>
      utcHourFloor(now).subtract(const Duration(hours: insightsMaxStoredHours - 1));

  static void _addFlow(Map<DateTime, HourlyBucket> map, DateTime hourUtc, FlowRecord f) {
    final blocked = f.decision.action == Verdict.block;
    final bIn = math.max(0, f.bytesIn);
    final bOut = math.max(0, f.bytesOut);
    final addAllowed = blocked ? 0 : 1;
    final addBlocked = blocked ? 1 : 0;
    final prev = map[hourUtc];
    map[hourUtc] = prev == null
        ? HourlyBucket(
            hourUtc: hourUtc,
            bytesIn: bIn,
            bytesOut: bOut,
            allowed: addAllowed,
            blocked: addBlocked,
          )
        : prev.add(bytesIn: bIn, bytesOut: bOut, allowed: addAllowed, blocked: addBlocked);
  }

  static Map<DateTime, HourlyBucket> _boundBuckets(Map<DateTime, HourlyBucket> map) {
    if (map.length <= insightsMaxStoredHours) return map;
    final keys = map.keys.toList()..sort();
    final keep = keys.sublist(keys.length - insightsMaxStoredHours);
    return {for (final k in keep) k: map[k]!};
  }
}

/// One hour (24h view) or one local day (7d view) in the time-series charts.
class TimeSlot {
  const TimeSlot({
    required this.localTime,
    this.bytesIn = 0,
    this.bytesOut = 0,
    this.allowed = 0,
    this.blocked = 0,
    this.hasData = false,
  });

  /// Wall-clock local start of this hour or day (stored in UTC fields for safe formatting).
  final DateTime localTime;
  final int bytesIn;
  final int bytesOut;
  final int allowed;
  final int blocked;

  /// False when no hourly total was recorded in this interval (gap in history).
  final bool hasData;

  int get totalBytes => bytesIn + bytesOut;
  int get totalConnections => allowed + blocked;
}

/// Traffic volume grouped by full host name (empty [host] means unknown destination).
class SiteTraffic {
  const SiteTraffic({required this.host, required this.bytesIn, required this.bytesOut});

  final String host;
  final int bytesIn;
  final int bytesOut;

  int get totalBytes => bytesIn + bytesOut;
  bool get isUnknown => host.isEmpty;
}

/// Blocked connection count grouped by full host name (empty [host] means unknown destination).
class SiteBlockCount {
  const SiteBlockCount({required this.host, required this.blocked});

  final String host;
  final int blocked;

  bool get isUnknown => host.isEmpty;
}

/// Traffic volume for one app from [AppStat].
class AppTraffic {
  const AppTraffic({required this.app, required this.bytesIn, required this.bytesOut});

  final String app;
  final int bytesIn;
  final int bytesOut;

  int get totalBytes => bytesIn + bytesOut;
}

/// One non-zero slice of the blocked-reasons donut chart.
class BlockReasonSlice {
  const BlockReasonSlice({required this.reason, required this.count});

  final BlockReason reason;
  final int count;
}

/// Metadata describing which window of in-memory recent flows feeds the site and block-reason lists.
class RecentFlowsCoverage {
  const RecentFlowsCoverage({
    this.flowCount = 0,
    this.earliestLocal,
    this.latestLocal,
    this.bufferFull = false,
    this.isPartial = false,
  });

  final int flowCount;
  final DateTime? earliestLocal;
  final DateTime? latestLocal;
  final bool bufferFull;
  final bool isPartial;
}

/// Precomputed snapshot rendered by `InsightsScreen`.
class InsightsReport {
  const InsightsReport({
    required this.period,
    required this.slots,
    required this.totalBytesIn,
    required this.totalBytesOut,
    required this.totalAllowed,
    required this.totalBlocked,
    required this.topSites,
    required this.mostBlockedSites,
    required this.topApps,
    required this.blockReasons,
    required this.recentCoverage,
  });

  final InsightsPeriod period;
  final List<TimeSlot> slots;
  final int totalBytesIn;
  final int totalBytesOut;
  final int totalAllowed;
  final int totalBlocked;
  final List<SiteTraffic> topSites;
  final List<SiteBlockCount> mostBlockedSites;
  final List<AppTraffic> topApps;
  final List<BlockReasonSlice> blockReasons;
  final RecentFlowsCoverage recentCoverage;

  int get totalConnections => totalAllowed + totalBlocked;

  double get blockedPercent => totalConnections == 0 ? 0.0 : (totalBlocked * 100.0) / totalConnections;

  int get coveredSlots => slots.where((s) => s.hasData).length;

  bool get hasTrafficData => slots.any((s) => s.hasData && s.totalBytes > 0);

  bool get hasConnectionsData => slots.any((s) => s.hasData && s.totalConnections > 0);

  bool get isPartialHistory => coveredSlots > 0 && coveredSlots < slots.length;

  int get totalBlockedInRecent => blockReasons.fold(0, (a, s) => a + s.count);
}

/// Pure aggregation producing an [InsightsReport] for [period] at [now].
///
/// Pass [localOffset] in tests for deterministic UTC-to-local conversion independent of host TZ.
InsightsReport buildInsightsReport({
  required InsightsHistory history,
  required List<FlowRecord> recentFlows,
  required List<AppStat> appStats,
  required InsightsPeriod period,
  required DateTime now,
  int maxRecentFlows = 500,
  Duration? localOffset,
}) {
  final nowUtc = now.toUtc();
  final currentHourUtc = utcHourFloor(nowUtc);
  final slots = switch (period) {
    InsightsPeriod.last24Hours => _buildHourlySlots(history, currentHourUtc, localOffset: localOffset),
    InsightsPeriod.last7Days => _buildDailySlots(history, nowUtc, localOffset: localOffset),
  };

  var totalIn = 0;
  var totalOut = 0;
  var totalAllowed = 0;
  var totalBlocked = 0;
  for (final s in slots) {
    if (!s.hasData) continue;
    totalIn += s.bytesIn;
    totalOut += s.bytesOut;
    totalAllowed += s.allowed;
    totalBlocked += s.blocked;
  }

  final nowWall = toDisplayWallClock(nowUtc, localOffset: localOffset);
  final todayWall = DateTime.utc(nowWall.year, nowWall.month, nowWall.day);
  final firstDayWall = todayWall.subtract(const Duration(days: insightsRetentionDays - 1));
  final hourWindowStartUtc = currentHourUtc.subtract(const Duration(hours: 23));
  final hourWindowEndUtc = currentHourUtc.add(const Duration(hours: 1));

  final siteIn = <String, int>{};
  final siteOut = <String, int>{};
  final siteBlocked = <String, int>{};
  final reasons = <BlockReason, int>{};

  var matchedFlows = 0;
  DateTime? earliestUtc;
  DateTime? latestUtc;

  for (final r in recentFlows) {
    final ts = flowTimestamp(r);
    if (ts == null) continue;
    final inPeriod = switch (period) {
      InsightsPeriod.last24Hours => !ts.isBefore(hourWindowStartUtc) && ts.isBefore(hourWindowEndUtc),
      InsightsPeriod.last7Days => () {
        final w = toDisplayWallClock(ts, localOffset: localOffset);
        final d = DateTime.utc(w.year, w.month, w.day);
        return !d.isBefore(firstDayWall) && !d.isAfter(todayWall);
      }(),
    };
    if (!inPeriod) continue;

    matchedFlows++;
    if (earliestUtc == null || ts.isBefore(earliestUtc)) earliestUtc = ts;
    if (latestUtc == null || ts.isAfter(latestUtc)) latestUtc = ts;

    final host = normalizeHost(r.flow.domain);
    final bIn = math.max(0, r.bytesIn);
    final bOut = math.max(0, r.bytesOut);
    if (bIn > 0 || bOut > 0) {
      siteIn[host] = (siteIn[host] ?? 0) + bIn;
      siteOut[host] = (siteOut[host] ?? 0) + bOut;
    }

    if (r.decision.action == Verdict.block) {
      siteBlocked[host] = (siteBlocked[host] ?? 0) + 1;
      final reason = classifyBlockLayer(r.decision.layer);
      reasons[reason] = (reasons[reason] ?? 0) + 1;
    }
  }

  final topSites =
      [
        for (final host in {...siteIn.keys, ...siteOut.keys})
          SiteTraffic(host: host, bytesIn: siteIn[host] ?? 0, bytesOut: siteOut[host] ?? 0),
      ]..sort((a, b) {
        final byTotal = b.totalBytes.compareTo(a.totalBytes);
        if (byTotal != 0) return byTotal;
        if (a.isUnknown != b.isUnknown) return a.isUnknown ? 1 : -1;
        return a.host.compareTo(b.host);
      });

  final mostBlocked =
      [
        for (final e in siteBlocked.entries) SiteBlockCount(host: e.key, blocked: e.value),
      ]..sort((a, b) {
        final byCount = b.blocked.compareTo(a.blocked);
        if (byCount != 0) return byCount;
        if (a.isUnknown != b.isUnknown) return a.isUnknown ? 1 : -1;
        return a.host.compareTo(b.host);
      });

  final topApps =
      [
        for (final a in appStats)
          if (math.max(0, a.bytesIn) + math.max(0, a.bytesOut) > 0)
            AppTraffic(app: a.app, bytesIn: math.max(0, a.bytesIn), bytesOut: math.max(0, a.bytesOut)),
      ]..sort((a, b) {
        final byTotal = b.totalBytes.compareTo(a.totalBytes);
        if (byTotal != 0) return byTotal;
        return a.app.compareTo(b.app);
      });

  final blockReasonSlices =
      [
        for (final e in reasons.entries)
          if (e.value > 0) BlockReasonSlice(reason: e.key, count: e.value),
      ]..sort((a, b) {
        final byCount = b.count.compareTo(a.count);
        if (byCount != 0) return byCount;
        return a.reason.index.compareTo(b.reason.index);
      });

  final bufferFull = maxRecentFlows > 0 && recentFlows.length >= maxRecentFlows;
  final earliestLocal = earliestUtc == null ? null : toDisplayWallClock(earliestUtc, localOffset: localOffset);
  final latestLocal = latestUtc == null ? null : toDisplayWallClock(latestUtc, localOffset: localOffset);
  final isPartial =
      matchedFlows > 0 &&
      (bufferFull ||
          earliestUtc == null ||
          switch (period) {
            InsightsPeriod.last24Hours => earliestUtc.isAfter(hourWindowStartUtc),
            InsightsPeriod.last7Days =>
              earliestLocal == null ||
                  DateTime.utc(earliestLocal.year, earliestLocal.month, earliestLocal.day).isAfter(firstDayWall),
          });

  return InsightsReport(
    period: period,
    slots: slots,
    totalBytesIn: totalIn,
    totalBytesOut: totalOut,
    totalAllowed: totalAllowed,
    totalBlocked: totalBlocked,
    topSites: topSites.take(insightsTopLimit).toList(growable: false),
    mostBlockedSites: mostBlocked.take(insightsTopLimit).toList(growable: false),
    topApps: topApps.take(insightsTopLimit).toList(growable: false),
    blockReasons: blockReasonSlices,
    recentCoverage: RecentFlowsCoverage(
      flowCount: matchedFlows,
      earliestLocal: earliestLocal,
      latestLocal: latestLocal,
      bufferFull: bufferFull,
      isPartial: isPartial,
    ),
  );
}

List<TimeSlot> _buildHourlySlots(InsightsHistory history, DateTime currentHourUtc, {Duration? localOffset}) {
  return List<TimeSlot>.generate(24, (i) {
    final slotUtc = currentHourUtc.subtract(Duration(hours: 23 - i));
    final b = history.buckets[slotUtc];
    final local = toDisplayWallClock(slotUtc, localOffset: localOffset);
    if (b == null) {
      return TimeSlot(localTime: local, hasData: false);
    }
    return TimeSlot(
      localTime: local,
      bytesIn: b.bytesIn,
      bytesOut: b.bytesOut,
      allowed: b.allowed,
      blocked: b.blocked,
      hasData: true,
    );
  }, growable: false);
}

List<TimeSlot> _buildDailySlots(InsightsHistory history, DateTime nowUtc, {Duration? localOffset}) {
  final nowWall = toDisplayWallClock(nowUtc, localOffset: localOffset);
  final todayWall = DateTime.utc(nowWall.year, nowWall.month, nowWall.day);
  final days = List<DateTime>.generate(
    insightsRetentionDays,
    (i) => todayWall.subtract(Duration(days: insightsRetentionDays - 1 - i)),
    growable: false,
  );
  final indexByDay = {for (var i = 0; i < days.length; i++) days[i]: i};

  final bytesIn = List<int>.filled(insightsRetentionDays, 0);
  final bytesOut = List<int>.filled(insightsRetentionDays, 0);
  final allowed = List<int>.filled(insightsRetentionDays, 0);
  final blocked = List<int>.filled(insightsRetentionDays, 0);
  final hasData = List<bool>.filled(insightsRetentionDays, false);

  for (final b in history.buckets.values) {
    final w = toDisplayWallClock(b.hourUtc, localOffset: localOffset);
    final day = DateTime.utc(w.year, w.month, w.day);
    final idx = indexByDay[day];
    if (idx == null) continue;
    bytesIn[idx] += b.bytesIn;
    bytesOut[idx] += b.bytesOut;
    allowed[idx] += b.allowed;
    blocked[idx] += b.blocked;
    hasData[idx] = true;
  }

  return List<TimeSlot>.generate(
    insightsRetentionDays,
    (i) => TimeSlot(
      localTime: days[i],
      bytesIn: bytesIn[i],
      bytesOut: bytesOut[i],
      allowed: allowed[i],
      blocked: blocked[i],
      hasData: hasData[i],
    ),
    growable: false,
  );
}
