import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase/src/app.dart';
import 'package:opensase/src/data/core_state.dart';
import 'package:opensase/src/data/insights.dart';
import 'package:opensase/src/data/insights_store.dart';
import 'package:opensase/src/data/theme_mode_store.dart';
import 'package:opensase/src/data/user_layer_store.dart';
import 'package:opensase/src/engine/fake_engine.dart';
import 'package:opensase/src/l10n/app_localizations.dart';
import 'package:opensase/src/ui/charts.dart';
import 'package:opensase/src/ui/common.dart';
import 'package:opensase/src/ui/insights_screen.dart';
import 'package:opensase/src/ui/stats_screen.dart';
import 'package:opensase/src/ui/theme.dart';

final _fixedNow = DateTime.utc(2026, 6, 15, 14, 30);

Future<void> _pumpInsights(
  WidgetTester tester, {
  required Size size,
  required FakeEngine engine,
  required InMemoryInsightsStore store,
  Brightness brightness = Brightness.light,
  double textScale = 1.0,
  bool disableAnimations = false,
  Duration? localOffset = Duration.zero,
  bool settle = true,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);

  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        engineProvider.overrideWithValue(engine),
        userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
        insightsStoreProvider.overrideWithValue(store),
        insightsClockProvider.overrideWithValue(() => _fixedNow),
        insightsLocalOffsetProvider.overrideWithValue(localOffset),
        pollIntervalProvider.overrideWithValue(null),
      ],
      child: MaterialApp(
        theme: buildTheme(brightness),
        localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
        supportedLocales: AppLocalizations.supportedLocales,
        builder: (context, child) => MediaQuery(
          data: MediaQuery.of(context).copyWith(
            textScaler: TextScaler.linear(textScale),
            disableAnimations: disableAnimations,
          ),
          child: child!,
        ),
        home: InsightsScreen(onOpenApp: (_) {}),
      ),
    ),
  );
  if (settle) {
    await tester.pumpAndSettle();
  } else {
    await tester.pump();
  }
}

Finder _overviewScrollable() => find.descendant(
  of: find.byKey(const Key('insights_overview_list')),
  matching: find.byType(Scrollable),
);

Future<void> _scrollToCard(WidgetTester tester, Key key) async {
  await tester.scrollUntilVisible(
    find.byKey(key),
    250,
    maxScrolls: 30,
    scrollable: _overviewScrollable(),
  );
  await tester.pumpAndSettle();
}

Future<void> _scrollToBottomCard(WidgetTester tester) =>
    _scrollToCard(tester, const Key('insights_card_why_blocked'));

void main() {
  testWidgets('empty state shows empty messages on every card and privacy note', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: false, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(tester, size: const Size(360, 800), engine: engine, store: store);

    expect(find.byKey(const Key('insights_privacy_note')), findsOneWidget);
    expect(find.textContaining('stays on this device'), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_traffic'));
    expect(find.text('No traffic recorded in this period'), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_connections'));
    expect(find.text('No connections recorded in this period'), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_top_sites'));
    expect(find.text('No site traffic in recent connections'), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_most_blocked'));
    expect(find.text('No blocked sites in recent connections'), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_top_apps'));
    expect(find.text('No app traffic recorded yet'), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_why_blocked'));
    expect(find.text('No blocked connections in recent activity'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('renders charts, apps icons, coverage caption, and Apps tab with data', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(tester, size: const Size(1200, 900), engine: engine, store: store);

    expect(find.byType(TimeSeriesBarChart), findsNWidgets(2));
    expect(find.byKey(const Key('insights_recent_coverage')), findsOneWidget);

    // Tapping a bar displays its value readout.
    final trafficChart = find.byType(TimeSeriesBarChart).first;
    final trafficCustomPaint = find.descendant(of: trafficChart, matching: find.byType(CustomPaint));
    await tester.tapAt(tester.getCenter(trafficCustomPaint));
    await tester.pump();
    expect(find.descendant(of: trafficChart, matching: find.textContaining('–')), findsOneWidget);

    await _scrollToCard(tester, const Key('insights_card_top_sites'));
    expect(find.byType(HorizontalBarChart), findsNWidgets(3));
    expect(find.byType(AppIcon), findsWidgets);

    await _scrollToBottomCard(tester);
    expect(find.byType(DonutChart), findsOneWidget);

    // Switch to the second tab "Apps" to verify the existing per-app view and sorting remain reachable.
    await tester.tap(find.byKey(const Key('insights_tab_apps')));
    await tester.pumpAndSettle();
    expect(find.byType(StatsScreen), findsOneWidget);
    expect(find.text('Sort by'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('period selector switches totals between Last 24 hours and Last 7 days', (tester) async {
    final seeded = InsightsHistory.fromBuckets([
      HourlyBucket(
        hourUtc: _fixedNow.subtract(const Duration(days: 3)),
        bytesIn: 5 * 1024 * 1024,
        bytesOut: 1024 * 1024,
        allowed: 10,
        blocked: 2,
      ),
      HourlyBucket(
        hourUtc: _fixedNow.subtract(const Duration(hours: 2)),
        bytesIn: 1024 * 1024,
        bytesOut: 512 * 1024,
        allowed: 4,
        blocked: 1,
      ),
    ]);
    final store = InMemoryInsightsStore(seeded.toJsonString());
    final engine = FakeEngine(liveTraffic: false, enrolled: false, clock: () => _fixedNow);

    await _pumpInsights(tester, size: const Size(1200, 900), engine: engine, store: store);

    final connectionsCard = find.byKey(const Key('insights_summary_connections'));
    final blockedCard = find.byKey(const Key('insights_summary_blocked'));

    // Default Last 24 hours: only the bucket from 2 hours ago (4 + 1 = 5 connections, 1 blocked).
    expect(find.descendant(of: connectionsCard, matching: find.text('5')), findsOneWidget);
    expect(find.descendant(of: blockedCard, matching: find.text('1')), findsOneWidget);

    final selector = find.byKey(const Key('insights_period_selector'));
    await tester.tap(find.descendant(of: selector, matching: find.text('Last 7 days')));
    await tester.pumpAndSettle();

    // Last 7 days includes both buckets (5 + 12 = 17 connections, 1 + 2 = 3 blocked).
    expect(find.descendant(of: connectionsCard, matching: find.text('17')), findsOneWidget);
    expect(find.descendant(of: blockedCard, matching: find.text('3')), findsOneWidget);

    await tester.tap(find.descendant(of: selector, matching: find.text('Last 24 hours')));
    await tester.pumpAndSettle();
    expect(find.descendant(of: connectionsCard, matching: find.text('5')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('renders at 360 px wide without overflow', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(tester, size: const Size(360, 800), engine: engine, store: store);
    await _scrollToBottomCard(tester);

    expect(find.byType(DonutChart), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('renders at 1200 px wide without overflow', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(tester, size: const Size(1200, 900), engine: engine, store: store);
    await _scrollToBottomCard(tester);

    expect(find.byType(DonutChart), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('renders cleanly in dark theme', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(
      tester,
      size: const Size(360, 800),
      engine: engine,
      store: store,
      brightness: Brightness.dark,
    );
    await _scrollToBottomCard(tester);

    final theme = Theme.of(tester.element(find.byType(InsightsScreen)));
    expect(theme.brightness, Brightness.dark);
    expect(tester.takeException(), isNull);
  });

  testWidgets('renders at large text scale 2.0 on 360 px without overflow', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(
      tester,
      size: const Size(360, 800),
      engine: engine,
      store: store,
      textScale: 2.0,
      disableAnimations: true,
    );
    await _scrollToBottomCard(tester);

    // Also verify the Apps tab does not overflow at text scale 2.0.
    await tester.tap(find.byKey(const Key('insights_tab_apps')));
    await tester.pumpAndSettle();
    expect(find.byType(StatsScreen), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('clear data requires confirmation and deletes stored totals', (tester) async {
    final seeded = InsightsHistory.fromBuckets([
      HourlyBucket(hourUtc: _fixedNow, bytesIn: 8192, bytesOut: 2048, allowed: 8, blocked: 2),
    ], seen: const {42: 1});
    final store = InMemoryInsightsStore(seeded.toJsonString());
    final engine = FakeEngine(liveTraffic: false, enrolled: false, clock: () => _fixedNow);

    await _pumpInsights(tester, size: const Size(800, 900), engine: engine, store: store);

    final connectionsCard = find.byKey(const Key('insights_summary_connections'));
    expect(find.descendant(of: connectionsCard, matching: find.text('10')), findsOneWidget);
    expect(store.rawJson, isNotNull);

    // Cancel keeps stored totals untouched.
    await tester.tap(find.byKey(const Key('insights_clear_data')));
    await tester.pumpAndSettle();
    expect(find.text('Clear insights data?'), findsOneWidget);
    await tester.tap(find.byKey(const Key('insights_clear_cancel')));
    await tester.pumpAndSettle();

    expect(store.saveCount, 0);
    expect(store.clearCount, 0);
    expect((await store.load()).isEmpty, isFalse);
    expect(find.descendant(of: connectionsCard, matching: find.text('10')), findsOneWidget);

    // Confirm deletes stored totals while keeping fingerprints and clear floor.
    await tester.tap(find.byKey(const Key('insights_clear_data')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('insights_clear_confirm')));
    await tester.pumpAndSettle();

    expect(store.clearCount, 0);
    expect(store.saveCount, 1);
    final stored = await store.load();
    expect(stored.isEmpty, isTrue);
    expect(stored.seen, const {42: 1});
    expect(stored.clearedBeforeUtc, _fixedNow);
    expect(find.text('Insights data cleared'), findsOneWidget);
    expect(find.descendant(of: connectionsCard, matching: find.text('0')), findsOneWidget);
    expect(find.text('No traffic recorded in this period'), findsOneWidget);
    expect(find.text('No connections recorded in this period'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('app bar insights button navigates to InsightsScreen', (tester) async {
    tester.view.physicalSize = const Size(1200, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    const trayChannel = MethodChannel('tray_manager');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
      trayChannel,
      (_) async => true,
    );
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(trayChannel, null);
    });

    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          engineProvider.overrideWithValue(engine),
          userLayerStoreProvider.overrideWithValue(InMemoryUserLayerStore()),
          themeModeStoreProvider.overrideWithValue(InMemoryThemeModeStore()),
          insightsStoreProvider.overrideWithValue(InMemoryInsightsStore()),
          insightsClockProvider.overrideWithValue(() => _fixedNow),
          pollIntervalProvider.overrideWithValue(null),
        ],
        child: const OpenSaseApp(),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byIcon(Icons.insights));
    await tester.pumpAndSettle();

    expect(find.byType(InsightsScreen), findsOneWidget);
    expect(find.text('Insights'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('skips entry animations when disableAnimations is enabled', (tester) async {
    final engine = FakeEngine(liveTraffic: false, enrolled: true, clock: () => _fixedNow);
    final store = InMemoryInsightsStore();

    await _pumpInsights(
      tester,
      size: const Size(1200, 900),
      engine: engine,
      store: store,
      disableAnimations: true,
      settle: false,
    );
    // Let initial microtasks (CoreNotifier refreshAll + InsightsHistoryNotifier load) finish.
    await tester.pump();
    await tester.pump();

    expect(find.byType(TimeSeriesBarChart), findsNWidgets(2));
    // With entry animations skipped, settling requires no extra animation frames.
    expect(await tester.pumpAndSettle(), 1);
    expect(tester.takeException(), isNull);
  });
}
