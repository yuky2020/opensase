import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import 'data/core_state.dart';
import 'data/theme_mode_store.dart';
import 'l10n/app_localizations.dart';
import 'platform_info.dart';
import 'ui/activity_screen.dart';
import 'ui/app_detail_screen.dart';
import 'ui/apps_screen.dart';
import 'ui/common.dart';
import 'ui/dns_screen.dart';
import 'ui/home_screen.dart';
import 'ui/insights_screen.dart';
import 'ui/onboarding_screen.dart';
import 'ui/rules_screen.dart';
import 'ui/settings_screen.dart';
import 'ui/theme.dart';
import 'ui/tray.dart';

/// Release version, set by the release build (`--dart-define=OPENSASE_VERSION=...`).
const appVersion = String.fromEnvironment('OPENSASE_VERSION', defaultValue: 'dev');

/// Bridges Riverpod's enrolled flag to go_router's refreshListenable.
class _EnrolledListenable extends ChangeNotifier {
  bool? enrolled;
  void set(bool? v) {
    if (v != enrolled) {
      enrolled = v;
      notifyListeners();
    }
  }
}

final _enrolledListenable = Provider<_EnrolledListenable>((ref) {
  final l = _EnrolledListenable();
  ref.listen(coreProvider.select((s) => s.enrolled), (_, v) => l.set(v), fireImmediately: true);
  ref.onDispose(l.dispose);
  return l;
});

final routerProvider = Provider<GoRouter>((ref) {
  final enrolled = ref.watch(_enrolledListenable);
  final router = GoRouter(
    initialLocation: '/splash',
    refreshListenable: enrolled,
    redirect: (context, state) {
      final loc = state.matchedLocation;
      return switch (enrolled.enrolled) {
        null => loc == '/splash' ? null : '/splash',
        false => loc == '/onboarding' ? null : '/onboarding',
        true => (loc == '/onboarding' || loc == '/splash') ? '/home' : null,
      };
    },
    routes: [
      GoRoute(
        path: '/splash',
        builder: (_, _) => const Scaffold(body: Center(child: CircularProgressIndicator())),
      ),
      GoRoute(path: '/onboarding', builder: (_, _) => const OnboardingScreen()),
      StatefulShellRoute.indexedStack(
        builder: (context, state, shell) => AppShell(shell: shell),
        branches: [
          StatefulShellBranch(
            routes: [
              GoRoute(
                path: '/home',
                builder: (context, _) => HomeScreen(onOpenApp: (p) => context.push('/app/$p')),
              ),
            ],
          ),
          if (!isDesktop)
            StatefulShellBranch(
              routes: [
                GoRoute(
                  path: '/apps',
                  builder: (context, _) => AppsScreen(onOpen: (p) => context.push('/app/$p')),
                ),
              ],
            ),
          StatefulShellBranch(
            routes: [GoRoute(path: '/rules', builder: (_, _) => const RulesScreen())],
          ),
          StatefulShellBranch(
            routes: [GoRoute(path: '/dns', builder: (_, _) => const DnsScreen())],
          ),
          StatefulShellBranch(
            routes: [
              GoRoute(
                path: '/activity',
                builder: (context, _) => ActivityScreen(onOpenApp: (p) => context.push('/app/$p')),
              ),
            ],
          ),
        ],
      ),
      if (isDesktop)
        GoRoute(
          path: '/apps',
          builder: (context, _) => AppsScreen(onOpen: (p) => context.push('/app/$p')),
        ),
      GoRoute(
        path: '/app/:pkg',
        builder: (_, state) => AppDetailScreen(pkg: state.pathParameters['pkg']!),
      ),
      GoRoute(
        path: '/insights',
        builder: (context, _) => InsightsScreen(onOpenApp: (p) => context.push('/app/$p')),
      ),
      GoRoute(path: '/stats', redirect: (_, _) => '/insights'),
      GoRoute(
        path: '/settings',
        builder: (context, _) => _Page(
          title: context.l10n.navSettings,
          child: const SettingsScreen(appVersion: appVersion),
        ),
      ),
    ],
  );
  ref.onDispose(router.dispose);
  return router;
});

class OpenSaseApp extends ConsumerWidget {
  const OpenSaseApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    return MaterialApp.router(
      onGenerateTitle: (_) => 'OpenSASE',
      theme: buildTheme(Brightness.light),
      darkTheme: buildTheme(Brightness.dark),
      themeMode: ref.watch(themeModeProvider),
      routerConfig: ref.watch(routerProvider),
      localizationsDelegates: const [AppLocalizations.delegate, ...GlobalMaterialLocalizations.delegates],
      supportedLocales: AppLocalizations.supportedLocales,
      builder: (context, child) => DesktopTrayHost(child: child ?? const SizedBox.shrink()),
      debugShowCheckedModeBanner: false,
    );
  }
}

typedef _NavDestination = ({IconData icon, IconData selectedIcon, String label});

List<_NavDestination> _navDestinations(AppLocalizations l) => [
  (icon: Icons.home_outlined, selectedIcon: Icons.home, label: l.navHome),
  if (!isDesktop) (icon: Icons.apps_outlined, selectedIcon: Icons.apps, label: l.navApps),
  (icon: Icons.rule_outlined, selectedIcon: Icons.rule, label: l.navRules),
  (icon: Icons.dns_outlined, selectedIcon: Icons.dns, label: l.navDns),
  (icon: Icons.list_alt_outlined, selectedIcon: Icons.list_alt, label: l.navActivity),
];

/// Adaptive navigation shell (rail on wide windows, bottom bar on narrow); Insights and Settings in the app bar.
class AppShell extends StatelessWidget {
  const AppShell({super.key, required this.shell});
  final StatefulNavigationShell shell;

  static const _digitKeys = [
    LogicalKeyboardKey.digit1,
    LogicalKeyboardKey.digit2,
    LogicalKeyboardKey.digit3,
    LogicalKeyboardKey.digit4,
    LogicalKeyboardKey.digit5,
  ];

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final titles = ['OpenSASE', if (!isDesktop) l.navApps, l.navRules, l.navDns, l.navActivity];
    final destinations = _navDestinations(l);
    final width = MediaQuery.sizeOf(context).width;
    final wide = width >= 840;
    final extended = width >= 1200;
    void onSelect(int i) => shell.goBranch(i, initialLocation: i == shell.currentIndex);
    final content = ContentWidth(child: shell);

    return CallbackShortcuts(
      bindings: {
        for (var i = 0; i < destinations.length && i < _digitKeys.length; i++)
          SingleActivator(_digitKeys[i], control: true): () => shell.goBranch(i),
        const SingleActivator(LogicalKeyboardKey.comma, control: true): () => context.push('/settings'),
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            title: Text(titles[shell.currentIndex]),
            actions: [
              IconButton(
                icon: const Icon(Icons.insights),
                tooltip: l.navInsights,
                onPressed: () => context.push('/insights'),
              ),
              IconButton(
                icon: const Icon(Icons.settings),
                tooltip: l.navSettings,
                onPressed: () => context.push('/settings'),
              ),
            ],
          ),
          body: wide
              ? Row(
                  children: [
                    NavigationRail(
                      extended: extended,
                      labelType: extended ? NavigationRailLabelType.none : NavigationRailLabelType.all,
                      selectedIndex: shell.currentIndex,
                      onDestinationSelected: onSelect,
                      destinations: [
                        for (final d in destinations)
                          NavigationRailDestination(
                            icon: Icon(d.icon),
                            selectedIcon: Icon(d.selectedIcon),
                            label: Text(d.label),
                          ),
                      ],
                    ),
                    const VerticalDivider(width: 1),
                    Expanded(child: content),
                  ],
                )
              : content,
          bottomNavigationBar: wide
              ? null
              : NavigationBar(
                  selectedIndex: shell.currentIndex,
                  onDestinationSelected: onSelect,
                  destinations: [
                    for (final d in destinations)
                      NavigationDestination(icon: Icon(d.icon), selectedIcon: Icon(d.selectedIcon), label: d.label),
                  ],
                ),
        ),
      ),
    );
  }
}

class _Page extends StatelessWidget {
  const _Page({required this.title, required this.child});
  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(title)),
    body: ContentWidth(child: child),
  );
}
