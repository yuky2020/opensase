import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:opensase/src/data/autostart.dart';
import 'package:opensase/src/engine/engine.dart';

void main() {
  group('Autostart (Linux)', () {
    test('creates and removes the XDG autostart desktop file', () async {
      final tempHome = Directory.systemTemp.createTempSync('opensase_autostart_test_');
      addTearDown(() {
        if (tempHome.existsSync()) tempHome.deleteSync(recursive: true);
      });

      final autostart = Autostart(home: tempHome.path, isLinux: true, isWindows: false);

      expect(await autostart.isEnabled(), isFalse);

      await autostart.setEnabled(true);
      expect(await autostart.isEnabled(), isTrue);

      final desktopFile = File('${tempHome.path}/.config/autostart/eu.opensase.opensase.desktop');
      expect(desktopFile.existsSync(), isTrue);
      final contents = desktopFile.readAsStringSync();
      expect(contents, contains('[Desktop Entry]'));
      expect(contents, contains('Exec=/usr/bin/opensase-app --hidden'));
      expect(contents, contains('Icon=eu.opensase.opensase'));
      expect(contents, contains('X-GNOME-Autostart-enabled=true'));

      await autostart.setEnabled(false);
      expect(await autostart.isEnabled(), isFalse);
      expect(desktopFile.existsSync(), isFalse);

      // Disabling twice must not throw.
      await autostart.setEnabled(false);
      expect(await autostart.isEnabled(), isFalse);
    });
  });

  group('Autostart (Windows)', () {
    const runKey = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run';

    test('enable runs reg add with OpenSASE value ending in --hidden', () async {
      final calls = <(String, List<String>)>[];
      final autostart = Autostart(
        isWindows: true,
        isLinux: false,
        runProcess: (exe, args) async {
          calls.add((exe, List<String>.from(args)));
          return ProcessResult(0, 0, '', '');
        },
      );

      await autostart.setEnabled(true);

      expect(calls, hasLength(1));
      final (exe, args) = calls.single;
      expect(exe, 'reg');
      expect(args.sublist(0, 6), ['add', runKey, '/v', 'OpenSASE', '/t', 'REG_SZ']);
      expect(args[6], '/d');
      expect(args[7], startsWith('"'));
      expect(args[7], endsWith('" --hidden'));
      expect(args[8], '/f');
    });

    test('isEnabled reflects reg query exit code', () async {
      var queryExitCode = 0;
      final calls = <(String, List<String>)>[];
      final autostart = Autostart(
        isWindows: true,
        isLinux: false,
        runProcess: (exe, args) async {
          calls.add((exe, List<String>.from(args)));
          return ProcessResult(0, queryExitCode, '', '');
        },
      );

      expect(await autostart.isEnabled(), isTrue);
      queryExitCode = 1;
      expect(await autostart.isEnabled(), isFalse);

      expect(calls, hasLength(2));
      for (final (exe, args) in calls) {
        expect(exe, 'reg');
        expect(args, ['query', runKey, '/v', 'OpenSASE']);
      }
    });

    test('disable runs reg delete and ignores not found', () async {
      final calls = <(String, List<String>)>[];
      var response = ProcessResult(0, 0, '', '');
      final autostart = Autostart(
        isWindows: true,
        isLinux: false,
        runProcess: (exe, args) async {
          calls.add((exe, List<String>.from(args)));
          return response;
        },
      );

      await autostart.setEnabled(false);
      final (exe, args) = calls.last;
      expect(exe, 'reg');
      expect(args, ['delete', runKey, '/v', 'OpenSASE', '/f']);

      response = ProcessResult(0, 1, '', 'ERROR: The system was unable to find the specified registry key or value.');
      await autostart.setEnabled(false);

      response = ProcessResult(0, 1, '', 'ERROR: Access is denied.');
      await expectLater(autostart.setEnabled(false), throwsA(isA<EngineException>()));
    });
  });

  group('Autostart (unsupported platform)', () {
    test('isEnabled returns false and setEnabled throws UnsupportedError', () async {
      final autostart = Autostart(isLinux: false, isWindows: false);

      expect(await autostart.isEnabled(), isFalse);
      await expectLater(autostart.setEnabled(true), throwsUnsupportedError);
    });
  });
}
