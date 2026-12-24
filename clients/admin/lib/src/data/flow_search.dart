import 'package:flutter/foundation.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';

export '../api/admin_models.dart' show FlowCounts, FlowKinds, FlowPage, FlowQuery;

/// Presets of the period selector for server-side flow searches.
enum FlowPeriodPreset { hour1, hours24, days7, all, custom }

/// Selected search period: a relative window, all time, or a custom range.
class FlowPeriod {
  const FlowPeriod.preset(this.preset) : start = null, end = null;

  const FlowPeriod.custom(DateTime this.start, DateTime this.end) : preset = FlowPeriodPreset.custom;

  static const hour1 = FlowPeriod.preset(FlowPeriodPreset.hour1);
  static const hours24 = FlowPeriod.preset(FlowPeriodPreset.hours24);
  static const days7 = FlowPeriod.preset(FlowPeriodPreset.days7);
  static const all = FlowPeriod.preset(FlowPeriodPreset.all);

  final FlowPeriodPreset preset;

  /// Start of a custom range; null for non-custom presets.
  final DateTime? start;

  /// End of a custom range; sent to the server only for a custom range.
  final DateTime? end;

  /// Resolves this period against [now]. Relative windows set only `since`; `until` is set only
  /// for a custom range.
  ({DateTime? since, DateTime? until}) resolve(DateTime now) => switch (preset) {
    FlowPeriodPreset.hour1 => (since: now.subtract(const Duration(hours: 1)), until: null),
    FlowPeriodPreset.hours24 => (since: now.subtract(const Duration(hours: 24)), until: null),
    FlowPeriodPreset.days7 => (since: now.subtract(const Duration(days: 7)), until: null),
    FlowPeriodPreset.all => (since: null, until: null),
    FlowPeriodPreset.custom => (since: start, until: end),
  };

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is FlowPeriod &&
          runtimeType == other.runtimeType &&
          preset == other.preset &&
          start == other.start &&
          end == other.end;

  @override
  int get hashCode => Object.hash(preset, start, end);
}

/// Formats [t] in local time as `YYYY-MM-DD HH:MM`.
String formatLocalDateTime(DateTime t) {
  final l = t.toLocal();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${l.year.toString().padLeft(4, '0')}-${two(l.month)}-${two(l.day)} ${two(l.hour)}:${two(l.minute)}';
}

/// Parses `YYYY-MM-DD HH:MM` (or with `T` and optional `:SS`) as a local [DateTime].
/// Returns null on bad format or out-of-range dates such as February 30.
DateTime? parseLocalDateTime(String raw) {
  final s = raw.trim();
  final m = RegExp(r'^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?$').firstMatch(s);
  if (m == null) return null;
  final y = int.parse(m.group(1)!);
  final mo = int.parse(m.group(2)!);
  final d = int.parse(m.group(3)!);
  final h = int.parse(m.group(4)!);
  final mi = int.parse(m.group(5)!);
  final sec = m.group(6) == null ? 0 : int.parse(m.group(6)!);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || sec > 59) return null;
  final dt = DateTime(y, mo, d, h, mi, sec);
  if (dt.year != y || dt.month != mo || dt.day != d || dt.hour != h || dt.minute != mi || dt.second != sec) {
    return null;
  }
  return dt;
}

typedef FlowSearchFetcher = Future<FlowPage> Function(FlowQuery query, {String? after});

/// Snapshot of a paged flow search.
class FlowSearchState {
  const FlowSearchState({
    this.query = const FlowQuery(),
    this.records = const <FlowRecord>[],
    this.next = '',
    this.completeFrom,
    this.hasLoaded = false,
    this.loading = false,
    this.loadingMore = false,
    this.pagesLoaded = 0,
    this.error,
    this.loadMoreError,
  });

  static const _unset = Object();

  /// Exact query (with resolved since and until) of the loaded pages.
  final FlowQuery query;

  /// Records accumulated across all loaded pages.
  final List<FlowRecord> records;

  /// Cursor for the next page; empty when there are no older events.
  final String next;

  /// Set while older records are still being indexed on the server.
  final DateTime? completeFrom;

  /// True once at least the first page has loaded.
  final bool hasLoaded;

  /// True while a first page load or refresh is running.
  final bool loading;

  /// True while a "load more" request is running.
  final bool loadingMore;

  /// Number of pages loaded since the last search or refresh.
  final int pagesLoaded;

  /// Error from the last initial search or refresh.
  final Object? error;

  /// Error from the last "load more" request.
  final Object? loadMoreError;

  bool get hasMore => next.isNotEmpty;

  bool get busy => loading || loadingMore;

  /// Auto refresh runs only when just the first page is shown and no request is running.
  bool get canAutoRefresh => hasLoaded && pagesLoaded == 1 && !busy && loadMoreError == null;

  FlowSearchState copyWith({
    FlowQuery? query,
    List<FlowRecord>? records,
    String? next,
    Object? completeFrom = _unset,
    bool? hasLoaded,
    bool? loading,
    bool? loadingMore,
    int? pagesLoaded,
    Object? error = _unset,
    Object? loadMoreError = _unset,
  }) => FlowSearchState(
    query: query ?? this.query,
    records: records ?? this.records,
    next: next ?? this.next,
    completeFrom: identical(completeFrom, _unset) ? this.completeFrom : completeFrom as DateTime?,
    hasLoaded: hasLoaded ?? this.hasLoaded,
    loading: loading ?? this.loading,
    loadingMore: loadingMore ?? this.loadingMore,
    pagesLoaded: pagesLoaded ?? this.pagesLoaded,
    error: identical(error, _unset) ? this.error : error,
    loadMoreError: identical(loadMoreError, _unset) ? this.loadMoreError : loadMoreError,
  );
}

/// Pure controller for a paged flow search: first page, load more with the same period, refresh,
/// and stale-reply protection when filters change while a request is in flight.
class FlowSearchController extends ChangeNotifier {
  FlowSearchController({required this.fetch, this.onUnauthorized});

  final FlowSearchFetcher fetch;
  final VoidCallback? onUnauthorized;

  FlowSearchState _state = const FlowSearchState();
  int _generation = 0;
  bool _disposed = false;

  FlowSearchState get state => _state;

  void _emit(FlowSearchState next) {
    if (_disposed) return;
    _state = next;
    notifyListeners();
  }

  void _checkUnauthorized(Object e) {
    if (e is ApiException && e.status == 401) {
      onUnauthorized?.call();
    }
  }

  /// Starts a new search from the first page, discarding older in-flight replies.
  Future<void> search(FlowQuery query) async {
    if (_disposed) return;
    final gen = ++_generation;
    _emit(FlowSearchState(query: query, loading: true));
    try {
      final page = await fetch(query);
      if (_disposed || gen != _generation) return;
      _emit(
        FlowSearchState(
          query: query,
          records: List<FlowRecord>.unmodifiable(page.records),
          next: page.next,
          completeFrom: page.completeFrom,
          hasLoaded: true,
          pagesLoaded: 1,
        ),
      );
    } on Object catch (e) {
      if (_disposed || gen != _generation) return;
      _checkUnauthorized(e);
      _emit(FlowSearchState(query: query, error: e));
    }
  }

  /// Loads the next page using the same query (including since and until) as the first page.
  /// On failure, keeps the already loaded records so the caller can try again.
  Future<void> loadMore() async {
    if (_disposed || _state.busy || !_state.hasLoaded || !_state.hasMore) return;
    final gen = _generation;
    final query = _state.query;
    final cursor = _state.next;
    _emit(_state.copyWith(loadingMore: true, loadMoreError: null));
    try {
      final page = await fetch(query, after: cursor);
      if (_disposed || gen != _generation) return;
      _emit(
        _state.copyWith(
          records: List<FlowRecord>.unmodifiable([..._state.records, ...page.records]),
          next: page.next,
          completeFrom: page.completeFrom ?? _state.completeFrom,
          loadingMore: false,
          pagesLoaded: _state.pagesLoaded + 1,
          loadMoreError: null,
        ),
      );
    } on Object catch (e) {
      if (_disposed || gen != _generation) return;
      _checkUnauthorized(e);
      _emit(_state.copyWith(loadingMore: false, loadMoreError: e));
    }
  }

  /// Reloads the first page (optionally with an updated relative [query]).
  /// On failure, keeps the already shown records and stores the error.
  Future<void> refresh([FlowQuery? query]) async {
    if (_disposed) return;
    final target = query ?? _state.query;
    final gen = ++_generation;
    if (!_state.hasLoaded) {
      _emit(FlowSearchState(query: target, loading: true));
    } else {
      _emit(_state.copyWith(loading: true, loadingMore: false, error: null, loadMoreError: null));
    }
    try {
      final page = await fetch(target);
      if (_disposed || gen != _generation) return;
      _emit(
        FlowSearchState(
          query: target,
          records: List<FlowRecord>.unmodifiable(page.records),
          next: page.next,
          completeFrom: page.completeFrom,
          hasLoaded: true,
          pagesLoaded: 1,
        ),
      );
    } on Object catch (e) {
      if (_disposed || gen != _generation) return;
      _checkUnauthorized(e);
      if (!_state.hasLoaded) {
        _emit(FlowSearchState(query: target, error: e));
      } else {
        _emit(_state.copyWith(loading: false, error: e));
      }
    }
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}

typedef FlowCountsFetcher = Future<FlowCounts> Function(FlowQuery query);

/// Snapshot of a flow counts request.
class FlowCountsState {
  const FlowCountsState({this.query = const FlowQuery(), this.counts, this.loading = false, this.error});

  static const _unset = Object();

  final FlowQuery query;
  final FlowCounts? counts;
  final bool loading;
  final Object? error;

  bool get hasLoaded => counts != null;

  FlowCountsState copyWith({FlowQuery? query, Object? counts = _unset, bool? loading, Object? error = _unset}) =>
      FlowCountsState(
        query: query ?? this.query,
        counts: identical(counts, _unset) ? this.counts : counts as FlowCounts?,
        loading: loading ?? this.loading,
        error: identical(error, _unset) ? this.error : error,
      );
}

/// Controller for `/flows/counts` with stale-reply protection and failed-refresh retention.
class FlowCountsController extends ChangeNotifier {
  FlowCountsController({required this.fetch, this.onUnauthorized});

  final FlowCountsFetcher fetch;
  final VoidCallback? onUnauthorized;

  FlowCountsState _state = const FlowCountsState();
  int _generation = 0;
  bool _disposed = false;

  FlowCountsState get state => _state;

  void _emit(FlowCountsState next) {
    if (_disposed) return;
    _state = next;
    notifyListeners();
  }

  void _checkUnauthorized(Object e) {
    if (e is ApiException && e.status == 401) {
      onUnauthorized?.call();
    }
  }

  Future<void> load(FlowQuery query) async {
    if (_disposed) return;
    final gen = ++_generation;
    _emit(FlowCountsState(query: query, loading: true));
    try {
      final counts = await fetch(query);
      if (_disposed || gen != _generation) return;
      _emit(FlowCountsState(query: query, counts: counts));
    } on Object catch (e) {
      if (_disposed || gen != _generation) return;
      _checkUnauthorized(e);
      _emit(FlowCountsState(query: query, error: e));
    }
  }

  Future<void> refresh([FlowQuery? query]) async {
    if (_disposed) return;
    final target = query ?? _state.query;
    final gen = ++_generation;
    if (!_state.hasLoaded) {
      _emit(FlowCountsState(query: target, loading: true));
    } else {
      _emit(_state.copyWith(loading: true, error: null));
    }
    try {
      final counts = await fetch(target);
      if (_disposed || gen != _generation) return;
      _emit(FlowCountsState(query: target, counts: counts));
    } on Object catch (e) {
      if (_disposed || gen != _generation) return;
      _checkUnauthorized(e);
      if (!_state.hasLoaded) {
        _emit(FlowCountsState(query: target, error: e));
      } else {
        _emit(_state.copyWith(loading: false, error: e));
      }
    }
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}
