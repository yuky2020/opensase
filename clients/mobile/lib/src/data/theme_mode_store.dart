import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Persists the user's chosen theme mode (system / light / dark).
abstract class ThemeModeStore {
  Future<ThemeMode> load();
  Future<void> save(ThemeMode m);
}

class InMemoryThemeModeStore implements ThemeModeStore {
  InMemoryThemeModeStore([this._value = ThemeMode.system]);
  ThemeMode _value;

  @override
  Future<ThemeMode> load() async => _value;

  @override
  Future<void> save(ThemeMode m) async => _value = m;
}

class PrefsThemeModeStore implements ThemeModeStore {
  static const _key = 'theme_mode';

  @override
  Future<ThemeMode> load() async {
    final s = (await SharedPreferences.getInstance()).getString(_key);
    return switch (s) {
      'light' => ThemeMode.light,
      'dark' => ThemeMode.dark,
      _ => ThemeMode.system,
    };
  }

  @override
  Future<void> save(ThemeMode m) async {
    final p = await SharedPreferences.getInstance();
    final value = switch (m) {
      ThemeMode.system => 'system',
      ThemeMode.light => 'light',
      ThemeMode.dark => 'dark',
    };
    await p.setString(_key, value);
  }
}

final themeModeStoreProvider = Provider<ThemeModeStore>((ref) => PrefsThemeModeStore());

class ThemeModeNotifier extends Notifier<ThemeMode> {
  var _generation = 0;

  @override
  ThemeMode build() {
    final gen = ++_generation;
    final store = ref.watch(themeModeStoreProvider);
    _load(store, gen);
    return ThemeMode.system;
  }

  Future<void> _load(ThemeModeStore store, int gen) async {
    try {
      final loaded = await store.load();
      if (ref.mounted && _generation == gen) {
        state = loaded;
      }
    } catch (_) {
      // Keep the current mode if loading fails.
    }
  }

  Future<void> set(ThemeMode m) async {
    _generation++;
    state = m;
    await ref.read(themeModeStoreProvider).save(m);
  }
}

final themeModeProvider = NotifierProvider<ThemeModeNotifier, ThemeMode>(ThemeModeNotifier.new);
