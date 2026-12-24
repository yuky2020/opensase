import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/app.dart';
import 'package:opensase_admin/src/data/browser_storage.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/data/theme_mode.dart';
import 'package:opensase_admin/src/ui/overview_screen.dart';

import 'helpers.dart';

ProviderContainer _container(KeyValueStore store) {
  final c = ProviderContainer(overrides: [persistentStorageProvider.overrideWithValue(store)]);
  addTearDown(c.dispose);
  return c;
}

void main() {
  test('defaults to system when storage is empty', () {
    final c = _container(MemoryStore());
    expect(c.read(themeModeProvider), ThemeMode.system);
  });

  test('reads stored dark mode and falls back to system on unknown values', () {
    final darkStore = MemoryStore()..write(themeModeKey, 'dark');
    expect(_container(darkStore).read(themeModeProvider), ThemeMode.dark);

    final unknownStore = MemoryStore()..write(themeModeKey, 'sepia');
    expect(_container(unknownStore).read(themeModeProvider), ThemeMode.system);
  });

  test('cycle follows System -> Light -> Dark -> System and persists each step', () {
    final store = MemoryStore();
    final c = _container(store);
    final n = c.read(themeModeProvider.notifier);

    expect(c.read(themeModeProvider), ThemeMode.system);

    n.cycle();
    expect(c.read(themeModeProvider), ThemeMode.light);
    expect(store.read(themeModeKey), 'light');

    n.cycle();
    expect(c.read(themeModeProvider), ThemeMode.dark);
    expect(store.read(themeModeKey), 'dark');

    n.cycle();
    expect(c.read(themeModeProvider), ThemeMode.system);
    expect(store.read(themeModeKey), 'system');
  });

  test('set updates state and persists value', () {
    final store = MemoryStore();
    final c = _container(store);

    c.read(themeModeProvider.notifier).set(ThemeMode.dark);
    expect(c.read(themeModeProvider), ThemeMode.dark);
    expect(store.read(themeModeKey), 'dark');
  });

  testWidgets('AdminShell themeToggle cycles MaterialApp.themeMode and persists', (t) async {
    desktopView(t);
    final tab = MemoryStore()
      ..write(tokenKey, 'good-token')
      ..write(onboardingSessionKey, '1');
    final persistent = MemoryStore();
    final cp = FakeControlPlane()
      ..json('GET /v1/admin/whoami', {'role': 'super'})
      ..json('GET /v1/admin/tenants', [
        {'id': 'acme', 'name': 'Acme'},
      ])
      ..json('GET /v1/admin/edges', [])
      ..json('GET /v1/admin/tenants/acme/devices', [])
      ..json('GET /v1/admin/tenants/acme/connectors', [])
      ..json('GET /v1/admin/tenants/acme/flows', {'records': []})
      ..json('GET /v1/admin/tenants/acme/flows/counts', {'blocked': 0, 'kinds': {}});

    await t.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: overridesFor(cp, tab: tab, persistent: persistent),
        child: const AdminApp(),
      ),
    );
    await t.pumpAndSettle();

    ThemeMode? currentMode() => t.widget<MaterialApp>(find.byType(MaterialApp)).themeMode;

    expect(currentMode(), ThemeMode.system);
    expect(find.byKey(const Key('themeToggle')), findsOneWidget);

    await t.tap(find.byKey(const Key('themeToggle')));
    await t.pumpAndSettle();
    expect(currentMode(), ThemeMode.light);
    expect(persistent.read(themeModeKey), 'light');

    await t.tap(find.byKey(const Key('themeToggle')));
    await t.pumpAndSettle();
    expect(currentMode(), ThemeMode.dark);
    expect(persistent.read(themeModeKey), 'dark');

    await t.tap(find.byKey(const Key('themeToggle')));
    await t.pumpAndSettle();
    expect(currentMode(), ThemeMode.system);
    expect(persistent.read(themeModeKey), 'system');
  });
}
