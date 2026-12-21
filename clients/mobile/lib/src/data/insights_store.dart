import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../contracts/api.dart';
import 'insights.dart';

/// Persists hourly totals, flow fingerprints, and clear time floor on this device only.
abstract class InsightsStore {
  Future<InsightsHistory> load();
  Future<void> save(InsightsHistory history);
  Future<void> clear();
}

/// In-memory store keeping the exact serialized JSON string, for tests.
class InMemoryInsightsStore implements InsightsStore {
  InMemoryInsightsStore([this.rawJson]);

  /// Raw serialized JSON currently stored, or null when empty/erased.
  String? rawJson;

  /// Number of [save] calls performed, for verifying debouncing in tests.
  int saveCount = 0;

  /// Number of [clear] calls performed.
  int clearCount = 0;

  @override
  Future<InsightsHistory> load() async {
    final s = rawJson;
    if (s == null || s.isEmpty) return InsightsHistory.empty();
    return InsightsHistory.fromJsonString(s);
  }

  @override
  Future<void> save(InsightsHistory history) async {
    saveCount++;
    rawJson = history.toJsonString();
  }

  @override
  Future<void> clear() async {
    clearCount++;
    rawJson = null;
  }
}

/// `SharedPreferences`-backed store for local insights history.
/// Corrupt or unreadable storage degrades to an empty history and never breaks the app.
class PrefsInsightsStore implements InsightsStore {
  static const storageKey = 'insights_hourly_v1';

  @override
  Future<InsightsHistory> load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(storageKey);
      if (raw == null || raw.isEmpty) return InsightsHistory.empty();
      return InsightsHistory.fromJsonString(raw);
    } catch (_) {
      return InsightsHistory.empty();
    }
  }

  @override
  Future<void> save(InsightsHistory history) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(storageKey, history.toJsonString());
    } catch (_) {
      // Ignore storage errors so insights persistence never breaks the app.
    }
  }

  @override
  Future<void> clear() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.remove(storageKey);
    } catch (_) {
      // Ignore storage errors so clearing never breaks the app.
    }
  }
}

/// Clock source for insights bucketing, pruning and period windows (overridable in tests).
final insightsClockProvider = Provider<DateTime Function()>((ref) => DateTime.now);

/// Optional fixed UTC offset for deterministic timezone formatting in tests (null uses local time).
final insightsLocalOffsetProvider = Provider<Duration?>((ref) => null);

/// Persistence backend for hourly totals (override with [InMemoryInsightsStore] in tests).
final insightsStoreProvider = Provider<InsightsStore>((ref) => PrefsInsightsStore());

/// Debounce interval before flushing updated hourly totals to disk.
final insightsSaveDebounceProvider = Provider<Duration>((ref) => const Duration(seconds: 2));

class InsightsPeriodNotifier extends Notifier<InsightsPeriod> {
  @override
  InsightsPeriod build() => InsightsPeriod.last24Hours;

  void set(InsightsPeriod period) => state = period;
}

final insightsPeriodProvider = NotifierProvider<InsightsPeriodNotifier, InsightsPeriod>(InsightsPeriodNotifier.new);

/// Manages the local 7-day hourly totals, queuing early flows until disk load finishes
/// and debouncing persistence writes.
class InsightsHistoryNotifier extends Notifier<InsightsHistory> {
  static const _maxPendingEvents = 500;

  late InsightsStore _store;
  late DateTime Function() _clock;
  late Duration _debounce;

  var _generation = 0;
  var _loaded = false;
  Future<void>? _loadDone;
  Future<void> _io = Future<void>.value();
  List<FlowRecord>? _pendingBatch;
  final List<FlowRecord> _pendingEvents = [];
  DateTime? _pendingClearFloorUtc;
  final List<List<FlowRecord>> _pendingClearBatches = [];
  final List<FlowRecord> _pendingClearEvents = [];
  Timer? _saveTimer;
  var _dirty = false;

  @override
  InsightsHistory build() {
    _store = ref.watch(insightsStoreProvider);
    _clock = ref.watch(insightsClockProvider);
    _debounce = ref.watch(insightsSaveDebounceProvider);

    final gen = ++_generation;
    _saveTimer?.cancel();
    _saveTimer = null;
    _loaded = false;
    _pendingBatch = null;
    _pendingEvents.clear();
    _pendingClearFloorUtc = null;
    _pendingClearBatches.clear();
    _pendingClearEvents.clear();
    _dirty = false;

    ref.onDispose(() {
      _saveTimer?.cancel();
      _saveTimer = null;
    });

    final loadDone = _load(gen);
    _loadDone = loadDone;
    unawaited(loadDone);
    return InsightsHistory.empty();
  }

  Future<void> _load(int gen) async {
    InsightsHistory loaded;
    try {
      loaded = await _store.load();
    } catch (_) {
      loaded = InsightsHistory.empty();
    }
    if (!ref.mounted || _generation != gen) return;

    final now = _clock();
    final clearFloor = _pendingClearFloorUtc;
    final hadPendingClear = clearFloor != null;
    var next = loaded;
    var dirty = false;

    if (hadPendingClear) {
      final clearBatches = List<List<FlowRecord>>.of(_pendingClearBatches);
      final clearEvents = List<FlowRecord>.of(_pendingClearEvents);
      _pendingClearFloorUtc = null;
      _pendingClearBatches.clear();
      _pendingClearEvents.clear();
      next = loaded.cleared(clearFloor, pendingBatches: clearBatches, pendingEvents: clearEvents);
    } else {
      next = loaded.pruned(now);
      dirty = !identical(next, loaded);
    }

    final batch = _pendingBatch;
    _pendingBatch = null;
    if (batch != null) {
      final updated = next.ingestBatch(batch, now);
      if (!identical(updated, next)) {
        next = updated;
        dirty = true;
      }
    }

    if (_pendingEvents.isNotEmpty) {
      final events = List<FlowRecord>.of(_pendingEvents);
      _pendingEvents.clear();
      for (final ev in events) {
        final updated = next.ingestEvent(ev, now);
        if (!identical(updated, next)) {
          next = updated;
          dirty = true;
        }
      }
    }

    _loaded = true;
    state = next;
    if (hadPendingClear) {
      final snap = next;
      await _runIo(() async {
        if (!ref.mounted || _generation != gen) return;
        await _store.save(snap);
      });
    } else if (dirty) {
      _scheduleSave();
    }
  }

  /// Idempotently counts a refreshed batch of recent flows into the hourly totals.
  void ingestBatch(List<FlowRecord> flows) {
    if (!_loaded) {
      _pendingBatch = List<FlowRecord>.of(flows);
      return;
    }
    final next = state.ingestBatch(flows, _clock());
    if (identical(next, state)) return;
    state = next;
    _scheduleSave();
  }

  /// Idempotently counts one live flow event into the hourly totals.
  void ingestEvent(FlowRecord flow) {
    if (!_loaded) {
      if (_pendingEvents.length >= _maxPendingEvents) {
        _pendingEvents.removeAt(0);
      }
      _pendingEvents.add(flow);
      return;
    }
    final next = state.ingestEvent(flow, _clock());
    if (identical(next, state)) return;
    state = next;
    _scheduleSave();
  }

  /// Clears stored hourly totals while keeping flow fingerprints and the clear time floor.
  Future<void> clear() async {
    _saveTimer?.cancel();
    _saveTimer = null;
    _dirty = false;

    final clearTime = _clock().toUtc();
    if (!_loaded) {
      final prevFloor = _pendingClearFloorUtc;
      if (prevFloor == null || clearTime.isAfter(prevFloor)) {
        _pendingClearFloorUtc = clearTime;
      }
      if (_pendingBatch != null) {
        _pendingClearBatches.add(_pendingBatch!);
        _pendingBatch = null;
      }
      if (_pendingEvents.isNotEmpty) {
        _pendingClearEvents.addAll(_pendingEvents);
        _pendingEvents.clear();
      }
      final loadDone = _loadDone;
      if (loadDone != null) {
        await loadDone;
      }
      return;
    }

    final gen = _generation;
    final next = state.cleared(clearTime);
    state = next;
    await _runIo(() async {
      if (!ref.mounted || _generation != gen) return;
      await _store.save(next);
    });
  }

  /// Erases all totals, fingerprints, and clear state from memory and disk (used on unenroll).
  Future<void> erase() async {
    final gen = ++_generation;
    _saveTimer?.cancel();
    _saveTimer = null;
    _dirty = false;
    _pendingBatch = null;
    _pendingEvents.clear();
    _pendingClearFloorUtc = null;
    _pendingClearBatches.clear();
    _pendingClearEvents.clear();
    _loaded = true;
    state = InsightsHistory.empty();
    await _runIo(() async {
      if (!ref.mounted || _generation != gen) return;
      await _store.clear();
    });
  }

  /// Immediately writes any pending changes to the store (cancelling the debounce timer).
  Future<void> flush() async {
    _saveTimer?.cancel();
    _saveTimer = null;
    if (!_dirty) {
      await _io;
      return;
    }
    _dirty = false;
    final gen = _generation;
    final snap = state;
    await _runIo(() async {
      if (!ref.mounted || _generation != gen) return;
      await _store.save(snap);
    });
  }

  Future<void> _runIo(Future<void> Function() action) {
    final next = _io.then((_) async {
      try {
        await action();
      } catch (_) {
        // Persistence errors are intentionally swallowed.
      }
    });
    _io = next;
    return next;
  }

  void _scheduleSave() {
    _dirty = true;
    _saveTimer?.cancel();
    _saveTimer = Timer(_debounce, () {
      if (!ref.mounted) return;
      unawaited(flush());
    });
  }
}

final insightsHistoryProvider = NotifierProvider<InsightsHistoryNotifier, InsightsHistory>(
  InsightsHistoryNotifier.new,
);
