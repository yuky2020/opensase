import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../engine/engine.dart';

/// Starts the desktop app hidden in the tray at login (Linux: XDG autostart entry; Windows: the
/// per-user Run registry key).
class Autostart {
  Autostart({
    this.home,
    Future<ProcessResult> Function(String, List<String>)? runProcess,
    bool? isLinux,
    bool? isWindows,
  }) : _runProcess = runProcess ?? Process.run,
       _isLinux = isLinux ?? (isWindows == true ? false : Platform.isLinux),
       _isWindows = isWindows ?? (isLinux == true ? false : Platform.isWindows);

  static const _linuxDesktopFileName = 'eu.opensase.opensase.desktop';
  static const _windowsRunKey = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run';
  static const _windowsValueName = 'OpenSASE';

  static const _desktopEntry = '''[Desktop Entry]
Type=Application
Name=OpenSASE
Comment=OpenSASE tray icon
Exec=/usr/bin/opensase-app --hidden
Icon=eu.opensase.opensase
Terminal=false
X-GNOME-Autostart-enabled=true
''';

  /// Home directory override for tests; when null, XDG_CONFIG_HOME or HOME is used.
  final String? home;
  final Future<ProcessResult> Function(String, List<String>) _runProcess;
  final bool _isLinux;
  final bool _isWindows;

  Future<bool> isEnabled() async {
    if (_isLinux) {
      try {
        return await _linuxDesktopFile().exists();
      } on EngineException {
        rethrow;
      } on FileSystemException catch (e) {
        throw EngineException('Failed to check autostart: ${e.message}');
      } catch (e) {
        throw EngineException('Failed to check autostart: $e');
      }
    }
    if (_isWindows) {
      try {
        final res = await _runProcess('reg', ['query', _windowsRunKey, '/v', _windowsValueName]);
        return res.exitCode == 0;
      } on ProcessException catch (e) {
        throw EngineException('Failed to check autostart: ${e.message}');
      } catch (e) {
        throw EngineException('Failed to check autostart: $e');
      }
    }
    return false;
  }

  Future<void> setEnabled(bool enabled) async {
    if (_isLinux) {
      try {
        final file = _linuxDesktopFile();
        if (enabled) {
          await file.parent.create(recursive: true);
          await file.writeAsString(_desktopEntry);
        } else if (await file.exists()) {
          try {
            await file.delete();
          } on PathNotFoundException {
            // Already removed.
          }
        }
      } on EngineException {
        rethrow;
      } on FileSystemException catch (e) {
        throw EngineException('Failed to update autostart: ${e.message}');
      } catch (e) {
        throw EngineException('Failed to update autostart: $e');
      }
      return;
    }
    if (_isWindows) {
      try {
        if (enabled) {
          final data = '"${Platform.resolvedExecutable}" --hidden';
          final res = await _runProcess('reg', [
            'add',
            _windowsRunKey,
            '/v',
            _windowsValueName,
            '/t',
            'REG_SZ',
            '/d',
            data,
            '/f',
          ]);
          if (res.exitCode != 0) {
            final detail = _processError(res);
            throw EngineException(
              detail.isEmpty ? 'Failed to enable autostart' : 'Failed to enable autostart: $detail',
            );
          }
        } else {
          final res = await _runProcess('reg', ['delete', _windowsRunKey, '/v', _windowsValueName, '/f']);
          if (res.exitCode != 0) {
            final detail = _processError(res);
            if (!_isNotFound(detail)) {
              throw EngineException(
                detail.isEmpty ? 'Failed to disable autostart' : 'Failed to disable autostart: $detail',
              );
            }
          }
        }
      } on EngineException {
        rethrow;
      } on ProcessException catch (e) {
        throw EngineException('Failed to update autostart: ${e.message}');
      } catch (e) {
        throw EngineException('Failed to update autostart: $e');
      }
      return;
    }
    throw UnsupportedError('Autostart is only supported on Linux and Windows');
  }

  File _linuxDesktopFile() {
    final String configDir;
    if (home != null) {
      configDir = '$home/.config';
    } else {
      final xdg = Platform.environment['XDG_CONFIG_HOME'];
      if (xdg != null && xdg.isNotEmpty) {
        configDir = xdg;
      } else {
        final envHome = Platform.environment['HOME'];
        if (envHome == null || envHome.isEmpty) {
          throw const EngineException('HOME environment variable is not set');
        }
        configDir = '$envHome/.config';
      }
    }
    return File('$configDir/autostart/$_linuxDesktopFileName');
  }

  static String _processError(ProcessResult res) {
    final err = (res.stderr ?? '').toString().trim();
    if (err.isNotEmpty) return err;
    return (res.stdout ?? '').toString().trim();
  }

  static bool _isNotFound(String output) {
    final lower = output.toLowerCase();
    return lower.contains('unable to find') || lower.contains('not found');
  }
}

final autostartProvider = Provider<Autostart>((ref) => Autostart());
