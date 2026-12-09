import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'session.dart';

const themeModeKey = 'opensase.themeMode';

/// Persisted theme preference (system / light / dark) kept in localStorage.
class ThemeModeNotifier extends Notifier<ThemeMode> {
  @override
  ThemeMode build() => _parse(ref.read(persistentStorageProvider).read(themeModeKey));

  void set(ThemeMode m) {
    ref.read(persistentStorageProvider).write(themeModeKey, _format(m));
    state = m;
  }

  void cycle() => set(switch (state) {
    ThemeMode.system => ThemeMode.light,
    ThemeMode.light => ThemeMode.dark,
    ThemeMode.dark => ThemeMode.system,
  });

  static ThemeMode _parse(String? raw) => switch (raw) {
    'light' => ThemeMode.light,
    'dark' => ThemeMode.dark,
    _ => ThemeMode.system,
  };

  static String _format(ThemeMode m) => switch (m) {
    ThemeMode.system => 'system',
    ThemeMode.light => 'light',
    ThemeMode.dark => 'dark',
  };
}

final themeModeProvider = NotifierProvider<ThemeModeNotifier, ThemeMode>(ThemeModeNotifier.new);
