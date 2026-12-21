import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:opensase/src/contracts/api.dart';
import 'package:opensase/src/contracts/engine_types.dart';
import 'package:opensase/src/contracts/policy.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/insights.dart';
import 'package:opensase/src/data/insights_store.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:shared_preferences/shared_preferences.dart';

FlowRecord _flow({
  String start = '',
  String end = '',
  String app = 'com.example.browser',
  int uid = 10001,
  NetworkType network = NetworkType.wifi,
  String domain = 'www.example.com',
  String dstIp = '203.0.113.10',
  int dstPort = 443,
  String protocol = 'tcp',
  int bytesIn = 1000,
  int bytesOut = 200,
  Verdict action = Verdict.allow,
  String layer = 'default',
  String ruleId = '',
  bool log = false,
  String where = 'device',
  String deviceId = 'dev-01',
}) => FlowRecord(
  start: start,
  end: end,
  flow: NetFlow(
    app: app,
    uid: uid,
    network: network,
    dstIp: dstIp,
    dstPort: dstPort,
    domain: domain,
    protocol: protocol,
  ),
  decision: Decision(action: action, layer: layer, ruleId: ruleId, log: log),
  bytesIn: bytesIn,
  bytesOut: bytesOut,
  where: where,
  deviceId: deviceId,
);

Future<void> _pumpMicrotasks([int count = 10]) async {
  for (var i = 0; i < count; i++) {
    await Future<void>.microtask(() {});
  }
}

class _DelayedInsightsStore extends InMemoryInsightsStore {
  _DelayedInsightsStore(this.loadGate, [super.rawJson]);

  final Completer<void> loadGate;

  @override
  Future<InsightsHistory> load() async {
    await loadGate.future;
    return super.load();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final fixedNow = DateTime.utc(2026, 6, 15, 14, 30);

  group('fingerprint', () {
    test('is a 52-bit integer depending only on non-identifying flow fields', () {
      final t1 = DateTime.utc(2026, 6, 15, 14, 0).toIso8601String();
      final t2 = DateTime.utc(2026, 6, 15, 14, 1).toIso8601String();
      final base = _flow(
        start: t1,
        end: t2,
        bytesIn: 1234,
        bytesOut: 567,
        protocol: 'tcp',
        dstPort: 443,
        action: Verdict.allow,
      );
      final baseFp = flowFingerprint(base);
      expect(baseFp, greaterThanOrEqualTo(0));
      expect(baseFp, lessThan(1 << 52));

      // Changing site, address, app, rule, layer, network, uid, log, where, or deviceId must not change it.
      final differentMeta = _flow(
        start: t1,
        end: t2,
        bytesIn: 1234,
        bytesOut: 567,
        protocol: 'tcp',
        dstPort: 443,
        action: Verdict.allow,
        app: 'com.other.app',
        uid: 99999,
        network: NetworkType.cellular,
        domain: 'secret.corp.example',
        dstIp: '198.51.100.99',
        layer: 'tenant',
        ruleId: 'rule-secret-1',
        log: true,
        where: 'edge',
        deviceId: 'other-device',
      );
      expect(flowFingerprint(differentMeta), baseFp);

      // Changing any of the seven counted fields produces a different fingerprint.
      final variants = [
        _flow(start: t2, end: t2, bytesIn: 1234, bytesOut: 567, protocol: 'tcp', dstPort: 443, action: Verdict.allow),
        _flow(start: t1, end: t1, bytesIn: 1234, bytesOut: 567, protocol: 'tcp', dstPort: 443, action: Verdict.allow),
        _flow(start: t1, end: t2, bytesIn: 1235, bytesOut: 567, protocol: 'tcp', dstPort: 443, action: Verdict.allow),
        _flow(start: t1, end: t2, bytesIn: 1234, bytesOut: 568, protocol: 'tcp', dstPort: 443, action: Verdict.allow),
        _flow(start: t1, end: t2, bytesIn: 1234, bytesOut: 567, protocol: 'udp', dstPort: 443, action: Verdict.allow),
        _flow(start: t1, end: t2, bytesIn: 1234, bytesOut: 567, protocol: 'tcp', dstPort: 80, action: Verdict.allow),
        _flow(start: t1, end: t2, bytesIn: 1234, bytesOut: 567, protocol: 'tcp', dstPort: 443, action: Verdict.block),
      ];
      for (final v in variants) {
        final fp = flowFingerprint(v);
        expect(fp, greaterThanOrEqualTo(0));
        expect(fp, lessThan(1 << 52));
        expect(fp, isNot(baseFp));
      }
    });
  });

  group('aggregation', () {
    test('hour buckets sum bytes and verdicts in UTC hours', () {
      final h12a = DateTime.utc(2026, 6, 15, 12, 5).toIso8601String();
      final h12b = DateTime.utc(2026, 6, 15, 12, 42).toIso8601String();
      final h12c = DateTime.utc(2026, 6, 15, 12, 59).toIso8601String();
      final h14 = DateTime.utc(2026, 6, 15, 14, 10).toIso8601String();

      final flows = [
        _flow(start: h14, end: h14, bytesIn: 4000, bytesOut: 500, action: Verdict.allow),
        _flow(start: h12c, end: h12c, bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'dns'),
        _flow(start: h12b, end: h12b, bytesIn: 2500, bytesOut: 300, action: Verdict.allow),
        _flow(start: h12a, end: h12a, bytesIn: 1500, bytesOut: 200, action: Verdict.allow),
      ];

      final history = InsightsHistory.empty().ingestBatch(flows, fixedNow);
      expect(history.buckets.length, 2);

      final b12 = history.buckets[DateTime.utc(2026, 6, 15, 12)]!;
      expect(b12.bytesIn, 4000);
      expect(b12.bytesOut, 500);
      expect(b12.allowed, 2);
      expect(b12.blocked, 1);

      final b14 = history.buckets[DateTime.utc(2026, 6, 15, 14)]!;
      expect(b14.bytesIn, 4000);
      expect(b14.bytesOut, 500);
      expect(b14.allowed, 1);
      expect(b14.blocked, 0);

      final report = buildInsightsReport(
        history: history,
        recentFlows: flows,
        appStats: const [],
        period: InsightsPeriod.last24Hours,
        now: fixedNow,
        localOffset: Duration.zero,
      );
      expect(report.slots.length, 24);
      expect(report.coveredSlots, 2);
      expect(report.totalBytesIn, 8000);
      expect(report.totalBytesOut, 1000);
      expect(report.totalAllowed, 3);
      expect(report.totalBlocked, 1);
      expect(report.totalConnections, 4);
      expect(report.blockedPercent, 25.0);
    });

    test('UTC buckets convert to local time for hourly and 7-day daily slots', () {
      final lateUtcNow = DateTime.utc(2026, 6, 15, 23, 30);
      final bucketUtc = DateTime.utc(2026, 6, 15, 23);
      final history = InsightsHistory.fromBuckets([
        HourlyBucket(hourUtc: bucketUtc, bytesIn: 2048, bytesOut: 512, allowed: 5, blocked: 1),
      ]);

      // UTC+2 shifts 23:00 UTC on June 15 to 01:00 local on June 16.
      final plus2Hourly = buildInsightsReport(
        history: history,
        recentFlows: const [],
        appStats: const [],
        period: InsightsPeriod.last24Hours,
        now: lateUtcNow,
        localOffset: const Duration(hours: 2),
      );
      expect(plus2Hourly.slots.last.hasData, isTrue);
      expect(plus2Hourly.slots.last.localTime, DateTime.utc(2026, 6, 16, 1));

      final plus2Daily = buildInsightsReport(
        history: history,
        recentFlows: const [],
        appStats: const [],
        period: InsightsPeriod.last7Days,
        now: lateUtcNow,
        localOffset: const Duration(hours: 2),
      );
      expect(plus2Daily.slots.length, 7);
      expect(plus2Daily.slots.last.localTime, DateTime.utc(2026, 6, 16));
      expect(plus2Daily.slots.last.hasData, isTrue);
      expect(plus2Daily.slots.last.bytesIn, 2048);
      expect(plus2Daily.slots[5].hasData, isFalse);

      // UTC-5 shifts 23:00 UTC on June 15 to 18:00 local on June 15.
      final minus5Hourly = buildInsightsReport(
        history: history,
        recentFlows: const [],
        appStats: const [],
        period: InsightsPeriod.last24Hours,
        now: lateUtcNow,
        localOffset: const Duration(hours: -5),
      );
      expect(minus5Hourly.slots.last.hasData, isTrue);
      expect(minus5Hourly.slots.last.localTime, DateTime.utc(2026, 6, 15, 18));
    });

    test('allowed flow ending 10 minutes before a counted block counts in its own hour', () {
      final blockAt = DateTime.utc(2026, 6, 15, 14, 5).toIso8601String();
      final allowStart = DateTime.utc(2026, 6, 15, 13, 50).toIso8601String();
      final allowEnd = DateTime.utc(2026, 6, 15, 13, 55).toIso8601String();
      final hour13 = DateTime.utc(2026, 6, 15, 13);
      final hour14 = DateTime.utc(2026, 6, 15, 14);

      final blocked = _flow(
        start: blockAt,
        end: blockAt,
        bytesIn: 0,
        bytesOut: 0,
        action: Verdict.block,
        layer: 'tenant',
      );
      final allowed = _flow(
        start: allowStart,
        end: allowEnd,
        bytesIn: 5000,
        bytesOut: 900,
        action: Verdict.allow,
      );

      // As a live event arriving after the block.
      var byEvent = InsightsHistory.empty().ingestEvent(blocked, fixedNow);
      byEvent = byEvent.ingestEvent(allowed, fixedNow);
      expect(byEvent.buckets[hour13]!.allowed, 1);
      expect(byEvent.buckets[hour13]!.blocked, 0);
      expect(byEvent.buckets[hour13]!.bytesIn, 5000);
      expect(byEvent.buckets[hour13]!.bytesOut, 900);
      expect(byEvent.buckets[hour14]!.allowed, 0);
      expect(byEvent.buckets[hour14]!.blocked, 1);
      expect(identical(byEvent.ingestEvent(allowed, fixedNow), byEvent), isTrue);

      // In a refreshed batch arriving after the block.
      var byBatch = InsightsHistory.empty().ingestEvent(blocked, fixedNow);
      byBatch = byBatch.ingestBatch([blocked, allowed], fixedNow);
      expect(byBatch.buckets[hour13]!.allowed, 1);
      expect(byBatch.buckets[hour13]!.blocked, 0);
      expect(byBatch.buckets[hour13]!.bytesIn, 5000);
      expect(byBatch.buckets[hour13]!.bytesOut, 900);
      expect(byBatch.buckets[hour14]!.allowed, 0);
      expect(byBatch.buckets[hour14]!.blocked, 1);
      expect(identical(byBatch.ingestBatch([blocked, allowed], fixedNow), byBatch), isTrue);
    });

    test('same list twice, event then list, and list then event each count once', () {
      final t1 = DateTime.utc(2026, 6, 15, 14, 10).toIso8601String();
      final t2 = DateTime.utc(2026, 6, 15, 14, 12).toIso8601String();
      final hour14 = DateTime.utc(2026, 6, 15, 14);

      final f1 = _flow(start: t1, end: t1, bytesIn: 100, bytesOut: 10);
      final f2 = _flow(start: t2, end: t2, bytesIn: 200, bytesOut: 20);

      // Same list twice counts once and returns the exact same instance.
      final once = InsightsHistory.empty().ingestBatch([f2, f1], fixedNow);
      final twice = once.ingestBatch([f2, f1], fixedNow);
      expect(identical(twice, once), isTrue);
      expect(once.buckets[hour14]!.allowed, 2);
      expect(once.buckets[hour14]!.bytesIn, 300);

      // Event then list counts once without triggering a change.
      final fromEvents = InsightsHistory.empty().ingestEvent(f1, fixedNow).ingestEvent(f2, fixedNow);
      final eventThenList = fromEvents.ingestBatch([f2, f1], fixedNow);
      expect(identical(eventThenList, fromEvents), isTrue);
      expect(eventThenList.buckets[hour14]!.allowed, 2);
      expect(eventThenList.buckets[hour14]!.bytesIn, 300);

      // List then event counts once without triggering a change.
      final listThenEvent1 = once.ingestEvent(f1, fixedNow);
      final listThenEvent2 = listThenEvent1.ingestEvent(f2, fixedNow);
      expect(identical(listThenEvent1, once), isTrue);
      expect(identical(listThenEvent2, once), isTrue);
      expect(listThenEvent2.buckets[hour14]!.allowed, 2);
    });

    test('two equal flows in one list count twice, and batch catches up after duplicate events', () {
      final t = DateTime.utc(2026, 6, 15, 14, 15).toIso8601String();
      final hour14 = DateTime.utc(2026, 6, 15, 14);
      final a = _flow(start: t, end: t, domain: 'one.example', bytesIn: 500, bytesOut: 50);
      final b = _flow(start: t, end: t, domain: 'two.example', bytesIn: 500, bytesOut: 50);
      expect(flowFingerprint(a), flowFingerprint(b));

      // Two equal flows in one list count twice, and repeating the list counts nothing.
      final fromBatch = InsightsHistory.empty().ingestBatch([a, b], fixedNow);
      expect(fromBatch.buckets[hour14]!.allowed, 2);
      expect(fromBatch.buckets[hour14]!.bytesIn, 1000);
      expect(fromBatch.buckets[hour14]!.bytesOut, 100);
      expect(fromBatch.seen[flowFingerprint(a)], 2);
      expect(identical(fromBatch.ingestBatch([a, b], fixedNow), fromBatch), isTrue);

      // Two equal flows arriving as events count once, then the next batch adds the missing one.
      var h = InsightsHistory.empty().ingestEvent(a, fixedNow);
      expect(h.buckets[hour14]!.allowed, 1);
      final afterSecondEvent = h.ingestEvent(b, fixedNow);
      expect(identical(afterSecondEvent, h), isTrue);
      expect(h.buckets[hour14]!.allowed, 1);

      h = h.ingestBatch([a, b], fixedNow);
      expect(h.buckets[hour14]!.allowed, 2);
      expect(h.buckets[hour14]!.bytesIn, 1000);
      expect(h.seen[flowFingerprint(a)], 2);
      expect(identical(h.ingestBatch([a, b], fixedNow), h), isTrue);
    });

    test('restart adds nothing for the same list and counts a new older flow in that list', () async {
      final blockAt = DateTime.utc(2026, 6, 15, 14, 5).toIso8601String();
      final allowNewer = DateTime.utc(2026, 6, 15, 14, 10).toIso8601String();
      final allowOlder = DateTime.utc(2026, 6, 15, 13, 55).toIso8601String();
      final hour13 = DateTime.utc(2026, 6, 15, 13);
      final hour14 = DateTime.utc(2026, 6, 15, 14);

      final fBlock = _flow(start: blockAt, end: blockAt, bytesIn: 0, bytesOut: 0, action: Verdict.block);
      final fNewer = _flow(start: allowNewer, end: allowNewer, bytesIn: 1200, bytesOut: 300);
      final fOlder = _flow(start: allowOlder, end: allowOlder, bytesIn: 800, bytesOut: 150);

      final store = InMemoryInsightsStore();
      final initial = InsightsHistory.empty().ingestBatch([fNewer, fBlock], fixedNow);
      await store.save(initial);

      final restarted = await store.load();
      expect(identical(restarted.ingestBatch([fNewer, fBlock], fixedNow), restarted), isTrue);
      expect(restarted.buckets[hour14]!.allowed, 1);
      expect(restarted.buckets[hour14]!.blocked, 1);

      // A newly finished older flow in the refreshed list is counted in its own hour.
      final updated = restarted.ingestBatch([fNewer, fBlock, fOlder], fixedNow);
      expect(updated.buckets[hour14]!.allowed, 1);
      expect(updated.buckets[hour14]!.blocked, 1);
      expect(updated.buckets[hour13]!.allowed, 1);
      expect(updated.buckets[hour13]!.bytesIn, 800);
      expect(updated.buckets[hour13]!.bytesOut, 150);
      expect(identical(updated.ingestBatch([fNewer, fBlock, fOlder], fixedNow), updated), isTrue);
    });

    test('keeps at most 2000 fingerprints and drops least recently seen', () {
      final t = DateTime.utc(2026, 6, 15, 14, 0).toIso8601String();
      final hour14 = DateTime.utc(2026, 6, 15, 14);
      FlowRecord numbered(int i) => _flow(start: t, end: t, bytesIn: i + 1, bytesOut: 1, dstPort: 1000 + (i % 50000));

      final first2000 = [for (var i = 0; i < insightsMaxFingerprints; i++) numbered(i)];
      var h = InsightsHistory.empty().ingestBatch(first2000, fixedNow);
      expect(h.seen.length, insightsMaxFingerprints);
      expect(h.buckets[hour14]!.allowed, insightsMaxFingerprints);

      // Refreshing a list with flow 0 marks it recently seen without recounting it.
      final f0 = first2000[0];
      final f1 = first2000[1];
      h = h.ingestBatch([f0], fixedNow);
      expect(h.buckets[hour14]!.allowed, insightsMaxFingerprints);
      expect(h.seen.length, insightsMaxFingerprints);
      expect(h.seen.keys.last, flowFingerprint(f0));

      // Adding one more flow evicts flow 1 (now least recently seen), not flow 0.
      final f2000 = numbered(insightsMaxFingerprints);
      h = h.ingestEvent(f2000, fixedNow);
      expect(h.seen.length, insightsMaxFingerprints);
      expect(h.seen.containsKey(flowFingerprint(f0)), isTrue);
      expect(h.seen.containsKey(flowFingerprint(f1)), isFalse);
      expect(h.seen.containsKey(flowFingerprint(f2000)), isTrue);
      expect(h.buckets[hour14]!.allowed, insightsMaxFingerprints + 1);

      // Retained flow 0 is still skipped; evicted flow 1 would be treated as unseen.
      expect(identical(h.ingestEvent(f0, fixedNow), h), isTrue);
      final readdedF1 = h.ingestEvent(f1, fixedNow);
      expect(readdedF1.buckets[hour14]!.allowed, insightsMaxFingerprints + 2);
      expect(readdedF1.seen.length, insightsMaxFingerprints);

      // All 2000 entries survive JSON round-trip within the size cap.
      final raw = h.toJsonString();
      expect(raw.length, lessThanOrEqualTo(insightsMaxRawBytes));
      final loaded = InsightsHistory.fromJsonString(raw);
      expect(loaded.seen.length, insightsMaxFingerprints);
      expect(loaded.seen.keys.toList(), h.seen.keys.toList());
    });

    test('handles missing, zero, and malformed start/end timestamps', () {
      final validStart = DateTime.utc(2026, 6, 15, 13, 20).toIso8601String();
      final validEnd = DateTime.utc(2026, 6, 15, 13, 25).toIso8601String();

      final flows = [
        // Blocked DNS flow from Go core: valid start, empty end.
        _flow(start: validStart, end: '', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'dns'),
        // Valid start, Go zero end time.
        _flow(
          start: validStart,
          end: '0001-01-01T00:00:00Z',
          bytesIn: 0,
          bytesOut: 0,
          action: Verdict.block,
          layer: 'tenant',
        ),
        // Invalid start, valid end.
        _flow(start: 'not-a-timestamp', end: validEnd, bytesIn: 700, bytesOut: 100, action: Verdict.allow),
        // Both invalid / zero -> must be ignored without crashing.
        _flow(start: '', end: '', bytesIn: 9999, bytesOut: 9999),
        _flow(start: '0001-01-01T00:00:00Z', end: '0001-01-01T00:00:00Z', bytesIn: 9999, bytesOut: 9999),
        _flow(start: 'garbage', end: 'also-garbage', bytesIn: 9999, bytesOut: 9999),
        _flow(start: '1970-01-01T00:00:00Z', end: '', bytesIn: 9999, bytesOut: 9999),
      ];

      final h = InsightsHistory.empty().ingestBatch(flows, fixedNow);
      expect(h.buckets.length, 1);
      final b = h.buckets[DateTime.utc(2026, 6, 15, 13)]!;
      expect(b.allowed, 1);
      expect(b.blocked, 2);
      expect(b.bytesIn, 700);
      expect(b.bytesOut, 100);
      expect(h.seen.length, 3);
    });

    test('prunes data older than 7 days and keeps stored buckets bounded', () {
      final eightDaysAgo = fixedNow.subtract(const Duration(days: 8)).toIso8601String();
      final exactSevenDaysAgo = fixedNow.subtract(const Duration(days: 7)).toIso8601String();
      final oldestKept = utcHourFloor(fixedNow).subtract(const Duration(hours: 167)).toIso8601String();
      final oneHourAgo = fixedNow.subtract(const Duration(hours: 1)).toIso8601String();

      final h = InsightsHistory.empty().ingestBatch([
        _flow(start: eightDaysAgo, end: eightDaysAgo, bytesIn: 10),
        _flow(start: exactSevenDaysAgo, end: exactSevenDaysAgo, bytesIn: 20),
        _flow(start: oldestKept, end: oldestKept, bytesIn: 30),
        _flow(start: oneHourAgo, end: oneHourAgo, bytesIn: 40),
      ], fixedNow);

      expect(h.buckets.length, 2);
      expect(h.buckets.containsKey(utcHourFloor(fixedNow).subtract(const Duration(hours: 167))), isTrue);
      expect(h.buckets.containsKey(utcHourFloor(fixedNow).subtract(const Duration(hours: 1))), isTrue);

      // Events older than 7 days are ignored and return unchanged.
      final oldEvent = _flow(start: eightDaysAgo, end: eightDaysAgo, bytesIn: 99);
      expect(identical(h.ingestEvent(oldEvent, fixedNow), h), isTrue);

      // After 8 days elapse, pruning empties all old buckets.
      final pruned = h.pruned(fixedNow.add(const Duration(days: 8)));
      expect(pruned.isEmpty, isTrue);

      // Hard cap on bucket count (168 hours).
      final many = [
        for (var i = 0; i < 240; i++)
          HourlyBucket(hourUtc: DateTime.utc(2026, 6, 1, 0).add(Duration(hours: i)), bytesIn: i + 1),
      ];
      final bounded = InsightsHistory.fromBuckets(many);
      expect(bounded.buckets.length, insightsMaxStoredHours);
      expect(bounded.sortedBuckets.first.hourUtc, DateTime.utc(2026, 6, 1, 0).add(const Duration(hours: 72)));
    });

    test('partial history keeps missing hours empty and reports coverage', () {
      final tA = DateTime.utc(2026, 6, 15, 11, 15).toIso8601String();
      final tB = DateTime.utc(2026, 6, 15, 14, 10).toIso8601String();
      final flows = [
        _flow(start: tB, end: tB, domain: 'api.example.com', bytesIn: 500),
        _flow(start: tA, end: tA, domain: 'cdn.example.com', bytesIn: 300),
      ];
      final history = InsightsHistory.empty().ingestBatch(flows, fixedNow);

      final report = buildInsightsReport(
        history: history,
        recentFlows: flows,
        appStats: const [],
        period: InsightsPeriod.last24Hours,
        now: fixedNow,
        maxRecentFlows: 500,
        localOffset: Duration.zero,
      );

      expect(report.isPartialHistory, isTrue);
      expect(report.coveredSlots, 2);
      expect(report.slots.where((s) => !s.hasData).length, 22);
      for (final gap in report.slots.where((s) => !s.hasData)) {
        expect(gap.bytesIn, 0);
        expect(gap.bytesOut, 0);
        expect(gap.allowed, 0);
        expect(gap.blocked, 0);
      }
      expect(report.recentCoverage.flowCount, 2);
      expect(report.recentCoverage.earliestLocal, DateTime.utc(2026, 6, 15, 11, 15));
      expect(report.recentCoverage.latestLocal, DateTime.utc(2026, 6, 15, 14, 10));
      expect(report.recentCoverage.bufferFull, isFalse);
      expect(report.recentCoverage.isPartial, isTrue);

      final fullBufferReport = buildInsightsReport(
        history: history,
        recentFlows: flows,
        appStats: const [],
        period: InsightsPeriod.last24Hours,
        now: fixedNow,
        maxRecentFlows: 2,
        localOffset: Duration.zero,
      );
      expect(fullBufferReport.recentCoverage.bufferFull, isTrue);
    });

    test('groups full hosts, unknown destinations, top 8 limits, and block reason layers', () {
      final t = DateTime.utc(2026, 6, 15, 14, 0).toIso8601String();
      final flows = <FlowRecord>[
        // Two subdomains under the same registrable domain must stay separate.
        _flow(start: t, end: t, domain: 'a.sub.example.co.uk', bytesIn: 900, bytesOut: 100),
        _flow(start: t, end: t, domain: 'b.sub.example.co.uk.', bytesIn: 800, bytesOut: 50),
        // Flows without domain group under Unknown destination (''), NOT by IP.
        _flow(start: t, end: t, domain: '', dstIp: '198.51.100.1', bytesIn: 700, bytesOut: 0),
        _flow(start: t, end: t, domain: '   ', dstIp: '198.51.100.2', bytesIn: 500, bytesOut: 0),
        // Extra hosts to verify top-8 cap.
        for (var i = 0; i < 10; i++)
          _flow(start: t, end: t, domain: 'site$i.example', bytesIn: (i + 1) * 10, bytesOut: 0),
        // Blocked flows across all five reason categories.
        _flow(start: t, end: t, domain: 'ads.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'dns'),
        _flow(start: t, end: t, domain: 'ads.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'dns'),
        _flow(start: t, end: t, domain: 'fw.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'tenant'),
        _flow(start: t, end: t, domain: 'fw.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'user'),
        _flow(start: t, end: t, domain: 'fw.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'default'),
        _flow(start: t, end: t, domain: 'fw.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'lockdown'),
        _flow(start: t, end: t, domain: 'web.example', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'web'),
        _flow(start: t, end: t, domain: '', bytesIn: 0, bytesOut: 0, action: Verdict.block, layer: 'app'),
        _flow(
          start: t,
          end: t,
          domain: 'other.example',
          bytesIn: 0,
          bytesOut: 0,
          action: Verdict.block,
          layer: 'cloud',
        ),
      ];

      final appStats = [
        for (var i = 0; i < 10; i++) AppStat(app: 'com.app.$i', bytesIn: (i + 1) * 1000, bytesOut: 100),
      ];

      final report = buildInsightsReport(
        history: InsightsHistory.empty().ingestBatch(flows, fixedNow),
        recentFlows: flows,
        appStats: appStats,
        period: InsightsPeriod.last24Hours,
        now: fixedNow,
        localOffset: Duration.zero,
      );

      expect(report.topSites.length, insightsTopLimit);
      expect(report.topSites.first.isUnknown, isTrue);
      expect(report.topSites.first.totalBytes, 1200);
      expect(report.topSites[1].host, 'a.sub.example.co.uk');
      expect(report.topSites[2].host, 'b.sub.example.co.uk');

      expect(report.topApps.length, insightsTopLimit);
      expect(report.topApps.first.app, 'com.app.9');

      final reasonMap = {for (final s in report.blockReasons) s.reason: s.count};
      expect(reasonMap[BlockReason.dns], 2);
      expect(reasonMap[BlockReason.firewallRules], 4);
      expect(reasonMap[BlockReason.web], 1);
      expect(reasonMap[BlockReason.app], 1);
      expect(reasonMap[BlockReason.other], 1);
      expect(report.mostBlockedSites.any((s) => s.isUnknown && s.blocked == 1), isTrue);

      expect(classifyBlockLayer('tenant'), BlockReason.firewallRules);
      expect(classifyBlockLayer('user'), BlockReason.firewallRules);
      expect(classifyBlockLayer('default'), BlockReason.firewallRules);
      expect(classifyBlockLayer(' Lockdown '), BlockReason.firewallRules);
    });
  });

  group('store', () {
    test('round trip through InMemoryInsightsStore and PrefsInsightsStore', () async {
      final t = DateTime.utc(2026, 6, 15, 14, 12, 34).toIso8601String();
      final flow = _flow(start: t, end: t, bytesIn: 4096, bytesOut: 1024, action: Verdict.allow);
      final history = InsightsHistory.empty().ingestBatch([flow], fixedNow);

      final mem = InMemoryInsightsStore();
      await mem.save(history);
      final memLoaded = await mem.load();
      expect(memLoaded.buckets, history.buckets);
      expect(memLoaded.seen, history.seen);
      expect(memLoaded.clearedBeforeUtc, history.clearedBeforeUtc);

      SharedPreferences.setMockInitialValues({});
      final prefsStore = PrefsInsightsStore();
      await prefsStore.save(history);
      final prefsLoaded = await prefsStore.load();
      expect(prefsLoaded.buckets, history.buckets);
      expect(prefsLoaded.seen, history.seen);
      expect(prefsLoaded.clearedBeforeUtc, history.clearedBeforeUtc);
    });

    test('older, corrupt, or oversized stored data starts empty without throwing', () async {
      final corruptSamples = [
        'not valid json {{{',
        '[]',
        '{"version": 1, "hours": [], "seen": []}',
        '{"version": 999, "hours": [], "seen": []}',
        '{"version": $insightsStoreVersion, "clearedBefore": "invalid-date", "hours": [], "seen": []}',
        '{"version": $insightsStoreVersion, "clearedBefore": 12345, "hours": [], "seen": []}',
        '{"version": $insightsStoreVersion, "hours": "not-a-list", "seen": []}',
        '{"version": $insightsStoreVersion, "hours": []}',
        '{"version": $insightsStoreVersion, "hours": [], "seen": "not-a-list"}',
        '{"version": $insightsStoreVersion, "hours": [], "seen": [["bad", 1]]}',
        '{"version": $insightsStoreVersion, "hours": [], "seen": [[123, 0]]}',
        '{"version": $insightsStoreVersion, "hours": [], "seen": [[-1, 1]]}',
        '{"version": $insightsStoreVersion, "hours": [], "seen": [[${1 << 52}, 1]]}',
        jsonEncode({
          'version': insightsStoreVersion,
          'hours': [
            {'hour': 'bad', 'bytesIn': 1, 'bytesOut': 1, 'allowed': 1, 'blocked': 0},
          ],
          'seen': [],
        }),
        jsonEncode({
          'version': insightsStoreVersion,
          'hours': [
            {'hour': '2026-06-15T14:00:00.000Z', 'bytesIn': -5, 'bytesOut': 0, 'allowed': 1, 'blocked': 0},
          ],
          'seen': [],
        }),
        'x' * (insightsMaxRawBytes + 10),
      ];

      for (final raw in corruptSamples) {
        final mem = InMemoryInsightsStore(raw);
        final loaded = await mem.load();
        expect(loaded.isEmpty, isTrue);
        expect(loaded.seen, isEmpty);
        expect(loaded.clearedBeforeUtc, isNull);
      }

      SharedPreferences.setMockInitialValues({PrefsInsightsStore.storageKey: '{corrupt'});
      final prefsLoaded = await PrefsInsightsStore().load();
      expect(prefsLoaded.isEmpty, isTrue);
      expect(prefsLoaded.seen, isEmpty);
    });

    test('stored text contains no site, address, app, or rule', () async {
      final t = DateTime.utc(2026, 6, 15, 14, 0).toIso8601String();
      final history = InsightsHistory.empty().ingestBatch([
        _flow(
          start: t,
          end: t,
          app: 'com.acme.secretmessenger',
          domain: 'private-payroll.corp.example',
          dstIp: '198.51.100.77',
          bytesIn: 9000,
          bytesOut: 1200,
          action: Verdict.block,
          layer: 'tenant',
          ruleId: 'confidential-rule-42',
          deviceId: 'pixel-secret-99',
        ),
      ], fixedNow);

      final mem = InMemoryInsightsStore();
      await mem.save(history);
      final raw = mem.rawJson!;

      for (final forbidden in [
        'secretmessenger',
        'com.acme',
        'private-payroll',
        'corp.example',
        '198.51.100.77',
        'confidential-rule-42',
        'tenant',
        'pixel-secret-99',
      ]) {
        expect(raw, isNot(contains(forbidden)));
      }

      final decoded = jsonDecode(raw) as Map<String, dynamic>;
      expect(decoded.keys.toSet(), {'version', 'hours', 'seen'});
      final hours = decoded['hours'] as List<dynamic>;
      expect(hours.length, 1);
      final firstHour = hours.first as Map<String, dynamic>;
      expect(firstHour.keys.toSet(), {'hour', 'bytesIn', 'bytesOut', 'allowed', 'blocked'});
      final seen = decoded['seen'] as List<dynamic>;
      expect(seen.length, 1);
      final entry = seen.first as List<dynamic>;
      expect(entry.length, 2);
      expect(entry[0], isA<int>());
      expect(entry[1], 1);
    });

    test('InsightsHistoryNotifier debounces saves', () async {
      final store = InMemoryInsightsStore();
      final container = ProviderContainer(
        overrides: [
          insightsStoreProvider.overrideWithValue(store),
          insightsClockProvider.overrideWithValue(() => fixedNow),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
        ],
      );
      addTearDown(container.dispose);

      container.read(insightsHistoryProvider);
      await _pumpMicrotasks();

      final notifier = container.read(insightsHistoryProvider.notifier);
      final t1 = DateTime.utc(2026, 6, 15, 14, 1).toIso8601String();
      final t2 = DateTime.utc(2026, 6, 15, 14, 2).toIso8601String();
      notifier.ingestEvent(_flow(start: t1, end: t1, bytesIn: 1000, bytesOut: 100));
      notifier.ingestEvent(_flow(start: t2, end: t2, bytesIn: 2000, bytesOut: 200));

      expect(store.saveCount, 0);
      expect(container.read(insightsHistoryProvider).buckets[DateTime.utc(2026, 6, 15, 14)]!.bytesIn, 3000);

      await notifier.flush();
      expect(store.saveCount, 1);
      expect(store.rawJson, isNotNull);
    });

    test('clear then refresh and clear then restart then refresh stay empty while new flow counts', () async {
      var now = fixedNow;
      final store = InMemoryInsightsStore();
      final container = ProviderContainer(
        overrides: [
          insightsStoreProvider.overrideWithValue(store),
          insightsClockProvider.overrideWithValue(() => now),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
        ],
      );
      addTearDown(container.dispose);

      container.read(insightsHistoryProvider);
      await _pumpMicrotasks();

      final tBefore1 = now.subtract(const Duration(minutes: 5)).toIso8601String();
      final tBefore2 = now.subtract(const Duration(minutes: 2)).toIso8601String();
      final tDelayed = now.subtract(const Duration(minutes: 10)).toIso8601String();
      final f1 = _flow(start: tBefore1, end: tBefore1, bytesIn: 1000, bytesOut: 100);
      final f2 = _flow(start: tBefore2, end: tBefore2, bytesIn: 2000, bytesOut: 200);
      final fDelayed = _flow(start: tDelayed, end: tDelayed, bytesIn: 3000, bytesOut: 300);

      final notifier = container.read(insightsHistoryProvider.notifier);
      notifier.ingestBatch([f2, f1]);
      await notifier.flush();
      expect(container.read(insightsHistoryProvider).isEmpty, isFalse);

      // Clear empties totals, keeps fingerprints, and persists the clear time floor.
      await notifier.clear();
      expect(container.read(insightsHistoryProvider).isEmpty, isTrue);
      expect(container.read(insightsHistoryProvider).seen.keys, containsAll([flowFingerprint(f1), flowFingerprint(f2)]));
      expect(container.read(insightsHistoryProvider).clearedBeforeUtc, now);
      expect(store.rawJson, isNotNull);

      // Refresh with old flows and an unseen flow that ended before the clear stays empty.
      notifier.ingestBatch([f2, f1, fDelayed]);
      notifier.ingestEvent(fDelayed);
      expect(container.read(insightsHistoryProvider).isEmpty, isTrue);

      // Restart from persisted store: refresh still stays empty.
      final restarted = ProviderContainer(
        overrides: [
          insightsStoreProvider.overrideWithValue(store),
          insightsClockProvider.overrideWithValue(() => now),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
        ],
      );
      addTearDown(restarted.dispose);

      restarted.read(insightsHistoryProvider);
      await _pumpMicrotasks();

      final restartedNotifier = restarted.read(insightsHistoryProvider.notifier);
      expect(restarted.read(insightsHistoryProvider).isEmpty, isTrue);
      restartedNotifier.ingestBatch([f2, f1, fDelayed]);
      expect(restarted.read(insightsHistoryProvider).isEmpty, isTrue);

      // A new flow after the clear counts cleanly.
      now = now.add(const Duration(minutes: 1));
      final tAfter = now.toIso8601String();
      final fNew = _flow(start: tAfter, end: tAfter, bytesIn: 4500, bytesOut: 500);
      restartedNotifier.ingestBatch([fNew, f2, f1, fDelayed]);

      final afterNew = restarted.read(insightsHistoryProvider);
      final b14 = afterNew.buckets[DateTime.utc(2026, 6, 15, 14)]!;
      expect(b14.allowed, 1);
      expect(b14.bytesIn, 4500);
      expect(b14.bytesOut, 500);
    });

    test('clear during load deletes stored totals and keeps stored and pending fingerprints', () async {
      var now = fixedNow;
      final tDisk = now.subtract(const Duration(minutes: 20)).toIso8601String();
      final tBatch = now.subtract(const Duration(minutes: 5)).toIso8601String();
      final tDup = now.subtract(const Duration(minutes: 4)).toIso8601String();
      final tEvent = now.subtract(const Duration(minutes: 1)).toIso8601String();

      final fDisk = _flow(start: tDisk, end: tDisk, bytesIn: 5000, bytesOut: 500);
      final fPendingBatch = _flow(start: tBatch, end: tBatch, bytesIn: 1100, bytesOut: 100);
      final fPendingDup = _flow(start: tDup, end: tDup, bytesIn: 1200, bytesOut: 120);
      final fPendingEvent = _flow(start: tEvent, end: tEvent, bytesIn: 1300, bytesOut: 130);

      final seeded = InsightsHistory.empty().ingestBatch([fDisk], now);
      final loadGate = Completer<void>();
      final store = _DelayedInsightsStore(loadGate, seeded.toJsonString());

      final container = ProviderContainer(
        overrides: [
          insightsStoreProvider.overrideWithValue(store),
          insightsClockProvider.overrideWithValue(() => now),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
        ],
      );
      addTearDown(container.dispose);

      // Start loading (blocked on loadGate) and queue pending flows before clearing.
      container.read(insightsHistoryProvider);
      final notifier = container.read(insightsHistoryProvider.notifier);
      notifier.ingestBatch([fPendingBatch, fPendingDup, fPendingDup]);
      notifier.ingestEvent(fPendingEvent);

      final clearFuture = notifier.clear();
      loadGate.complete();
      await clearFuture;

      final afterClear = container.read(insightsHistoryProvider);
      expect(afterClear.isEmpty, isTrue);
      expect(afterClear.clearedBeforeUtc, now);
      expect(afterClear.seen[flowFingerprint(fDisk)], 1);
      expect(afterClear.seen[flowFingerprint(fPendingBatch)], 1);
      expect(afterClear.seen[flowFingerprint(fPendingDup)], 2);
      expect(afterClear.seen[flowFingerprint(fPendingEvent)], 1);

      // Verify persisted content has empty totals and all fingerprints kept.
      final persisted = InsightsHistory.fromJsonString(store.rawJson!);
      expect(persisted.isEmpty, isTrue);
      expect(persisted.clearedBeforeUtc, now);
      expect(persisted.seen[flowFingerprint(fDisk)], 1);
      expect(persisted.seen[flowFingerprint(fPendingBatch)], 1);
      expect(persisted.seen[flowFingerprint(fPendingDup)], 2);
      expect(persisted.seen[flowFingerprint(fPendingEvent)], 1);

      // Refresh with all those flows stays empty, even after a restart.
      notifier.ingestBatch([fPendingEvent, fPendingDup, fPendingDup, fPendingBatch, fDisk]);
      expect(container.read(insightsHistoryProvider).isEmpty, isTrue);

      final restarted = ProviderContainer(
        overrides: [
          insightsStoreProvider.overrideWithValue(InMemoryInsightsStore(store.rawJson)),
          insightsClockProvider.overrideWithValue(() => now),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
        ],
      );
      addTearDown(restarted.dispose);

      restarted.read(insightsHistoryProvider);
      await _pumpMicrotasks();

      final restartedNotifier = restarted.read(insightsHistoryProvider.notifier);
      restartedNotifier.ingestBatch([fPendingEvent, fPendingDup, fPendingDup, fPendingBatch, fDisk]);
      expect(restarted.read(insightsHistoryProvider).isEmpty, isTrue);

      // A flow after the clear still counts.
      now = now.add(const Duration(minutes: 2));
      final tAfter = now.toIso8601String();
      final fAfter = _flow(start: tAfter, end: tAfter, bytesIn: 777, bytesOut: 77);
      restartedNotifier.ingestEvent(fAfter);
      expect(restarted.read(insightsHistoryProvider).buckets[DateTime.utc(2026, 6, 15, 14)]!.bytesIn, 777);
    });

    test('unenroll erases everything from memory and disk', () async {
      final t = DateTime.utc(2026, 6, 15, 14, 0).toIso8601String();
      final flow = _flow(start: t, end: t, bytesIn: 1234, bytesOut: 567);

      // PrefsInsightsStore erase removes the SharedPreferences entry completely.
      SharedPreferences.setMockInitialValues({});
      final prefsStore = PrefsInsightsStore();
      final prefsContainer = ProviderContainer(
        overrides: [
          insightsStoreProvider.overrideWithValue(prefsStore),
          insightsClockProvider.overrideWithValue(() => fixedNow),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
        ],
      );
      addTearDown(prefsContainer.dispose);

      prefsContainer.read(insightsHistoryProvider);
      await _pumpMicrotasks();
      prefsContainer.read(insightsHistoryProvider.notifier).ingestEvent(flow);
      await prefsContainer.read(insightsHistoryProvider.notifier).flush();
      final prefs = await SharedPreferences.getInstance();
      expect(prefs.getString(PrefsInsightsStore.storageKey), isNotNull);

      await prefsContainer.read(insightsHistoryProvider.notifier).erase();
      expect(prefs.getString(PrefsInsightsStore.storageKey), isNull);
      expect(prefsContainer.read(insightsHistoryProvider).isEmpty, isTrue);
      expect(prefsContainer.read(insightsHistoryProvider).seen, isEmpty);
      expect(prefsContainer.read(insightsHistoryProvider).clearedBeforeUtc, isNull);

      // CoreNotifier.unenroll() calls erase() and leaves nothing on disk.
      final memStore = InMemoryInsightsStore();
      final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => fixedNow);
      addTearDown(engine.dispose);
      final coreContainer = ProviderContainer(
        overrides: [
          engineProvider.overrideWithValue(engine),
          userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
          insightsStoreProvider.overrideWithValue(memStore),
          insightsClockProvider.overrideWithValue(() => fixedNow),
          insightsSaveDebounceProvider.overrideWithValue(const Duration(seconds: 30)),
          pollIntervalProvider.overrideWithValue(null),
        ],
      );
      addTearDown(coreContainer.dispose);

      coreContainer.read(insightsHistoryProvider);
      coreContainer.read(coreProvider);
      await coreContainer.read(coreProvider.notifier).refreshAll();
      await _pumpMicrotasks();
      await coreContainer.read(insightsHistoryProvider.notifier).flush();

      expect(memStore.rawJson, isNotNull);
      expect(coreContainer.read(insightsHistoryProvider).isEmpty, isFalse);

      await coreContainer.read(coreProvider.notifier).unenroll();
      expect(memStore.clearCount, 1);
      expect(memStore.rawJson, isNull);
      expect(coreContainer.read(insightsHistoryProvider).isEmpty, isTrue);
      expect(coreContainer.read(insightsHistoryProvider).seen, isEmpty);
      expect(coreContainer.read(insightsHistoryProvider).clearedBeforeUtc, isNull);
      expect(coreContainer.read(coreProvider).enrolled, isFalse);
    });
  });
}
