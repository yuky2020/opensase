import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:opensase/src/data/desktop_sso.dart';
import 'package:opensase/src/engine/engine.dart';

// Kept apart from the widget tests: testWidgets installs HTTP overrides that block the real
// loopback connections these tests make.

Future<(int statusCode, String body)> _get(HttpClient client, Uri uri) async {
  final req = await client.getUrl(uri);
  final resp = await req.close();
  final body = await resp.transform(utf8.decoder).join();
  return (resp.statusCode, body);
}

void main() {
  group('desktopReauth and parseReauthResult', () {
    test('parseReauthResult accepts ok/denied on opensase://reauth only', () {
      expect(parseReauthResult('opensase://reauth?result=ok'), 'ok');
      expect(parseReauthResult('opensase://reauth?result=denied'), 'denied');
      expect(parseReauthResult('opensase://reauth?result=other'), isNull);
      expect(parseReauthResult('opensase://enroll?result=ok'), isNull);
      expect(parseReauthResult('https://example.com?result=ok'), isNull);
    });

    test('desktopReauth listens on loopback, passes returnTo to startReauth, returns result', () async {
      final client = HttpClient();
      addTearDown(() => client.close(force: true));

      String? capturedReturnTo;
      int? badStatus;
      int? okStatus;
      String? okBody;

      final result = await desktopReauth(
        startReauth: (returnTo) async {
          capturedReturnTo = returnTo;
          return 'https://cp.example.com/v1/device/reauth/start?id=req-1';
        },
        openUrl: (url) async {
          expect(url, 'https://cp.example.com/v1/device/reauth/start?id=req-1');
          final returnUri = Uri.parse(capturedReturnTo!);

          final (stBad, _) = await _get(client, returnUri.replace(queryParameters: {'result': 'bogus'}));
          badStatus = stBad;

          final (stOk, body) = await _get(client, returnUri.replace(queryParameters: {'result': 'ok'}));
          okStatus = stOk;
          okBody = body;
        },
      );

      expect(capturedReturnTo, startsWith('http://127.0.0.1:'));
      expect(capturedReturnTo, endsWith('/callback'));
      expect(badStatus, HttpStatus.badRequest);
      expect(okStatus, HttpStatus.ok);
      expect(okBody, contains('Signed in.'));
      expect(result, 'ok');
    });

    test('desktopReauth returns denied result', () async {
      final client = HttpClient();
      addTearDown(() => client.close(force: true));

      String? capturedReturnTo;
      final result = await desktopReauth(
        startReauth: (returnTo) async {
          capturedReturnTo = returnTo;
          return 'https://cp.example.com/v1/device/reauth/start?id=req-2';
        },
        openUrl: (_) async {
          final returnUri = Uri.parse(capturedReturnTo!);
          await _get(client, returnUri.replace(queryParameters: {'result': 'denied'}));
        },
      );
      expect(result, 'denied');
    });

    test('desktopReauth throws EngineException on timeout', () async {
      await expectLater(
        () => desktopReauth(
          startReauth: (_) async => 'https://cp.example.com/v1/device/reauth/start?id=req-3',
          openUrl: (_) async {},
          timeout: const Duration(milliseconds: 150),
        ),
        throwsA(isA<EngineException>()),
      );
    });
  });
}
