import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:opensase/src/data/desktop_sso.dart';
import 'package:opensase/src/engine/engine.dart';

Future<(int statusCode, String body)> _get(HttpClient client, Uri uri) async {
  final req = await client.getUrl(uri);
  final resp = await req.close();
  final body = await resp.transform(utf8.decoder).join();
  return (resp.statusCode, body);
}

void main() {
  group('desktopSsoKey', () {
    test('returns provisioning key on valid callback and replies 200', () async {
      final client = HttpClient();
      addTearDown(() => client.close(force: true));

      int? callbackStatus;
      String? callbackBody;

      final key = await desktopSsoKey(
        controlUrl: 'https://cp.example.com:9443#sha256=abcdef',
        tenant: 'acme-corp',
        openUrl: (startUrl) async {
          final startUri = Uri.parse(startUrl);
          final returnTo = Uri.parse(startUri.queryParameters['return_to']!);
          final state = startUri.queryParameters['state']!;
          final callbackUri = returnTo.replace(queryParameters: {'state': state, 'code': 'K123'});
          final (status, body) = await _get(client, callbackUri);
          callbackStatus = status;
          callbackBody = body;
        },
      );

      expect(key, 'K123');
      expect(callbackStatus, HttpStatus.ok);
      expect(callbackBody, contains('Signed in. You can close this window and return to OpenSASE.'));
    });

    test('rejects wrong state with 400 and keeps waiting for valid callback', () async {
      final client = HttpClient();
      addTearDown(() => client.close(force: true));

      int? wrongStatus;
      int? rightStatus;

      final key = await desktopSsoKey(
        controlUrl: 'https://cp.example.com:9443',
        tenant: 'acme-corp',
        openUrl: (startUrl) async {
          final startUri = Uri.parse(startUrl);
          final returnTo = Uri.parse(startUri.queryParameters['return_to']!);
          final state = startUri.queryParameters['state']!;

          final wrongUri = returnTo.replace(queryParameters: {'state': 'wrong-state', 'code': 'BAD'});
          final (statusWrong, _) = await _get(client, wrongUri);
          wrongStatus = statusWrong;

          final rightUri = returnTo.replace(queryParameters: {'state': state, 'code': 'K456'});
          final (statusRight, _) = await _get(client, rightUri);
          rightStatus = statusRight;
        },
      );

      expect(wrongStatus, HttpStatus.badRequest);
      expect(rightStatus, HttpStatus.ok);
      expect(key, 'K456');
    });

    test('throws EngineException on timeout', () async {
      await expectLater(
        () => desktopSsoKey(
          controlUrl: 'https://cp.example.com:9443',
          tenant: 'acme-corp',
          openUrl: (_) async {},
          timeout: const Duration(milliseconds: 200),
        ),
        throwsA(isA<EngineException>()),
      );
    });

    test('throws EngineException when openUrl fails', () async {
      await expectLater(
        () => desktopSsoKey(
          controlUrl: 'https://cp.example.com:9443',
          tenant: 'acme-corp',
          openUrl: (_) async => throw Exception('browser failed'),
        ),
        throwsA(isA<EngineException>()),
      );
    });

    test('builds start URL with tenant path and loopback return_to', () async {
      final client = HttpClient();
      addTearDown(() => client.close(force: true));

      Uri? openedUri;

      await desktopSsoKey(
        controlUrl: 'https://cp.example.com:9443/#sha256=pin',
        tenant: 'acme-corp',
        openUrl: (startUrl) async {
          openedUri = Uri.parse(startUrl);
          final returnTo = Uri.parse(openedUri!.queryParameters['return_to']!);
          final state = openedUri!.queryParameters['state']!;
          await _get(client, returnTo.replace(queryParameters: {'state': state, 'code': 'K789'}));
        },
      );

      expect(openedUri, isNotNull);
      expect(openedUri!.scheme, 'https');
      expect(openedUri!.host, 'cp.example.com');
      expect(openedUri!.port, 9443);
      expect(openedUri!.path, '/v1/enroll/oidc/acme-corp/start');
      expect(openedUri!.hasFragment, isFalse);
      expect(openedUri!.queryParameters['return_to'], startsWith('http://127.0.0.1:'));
      expect(openedUri!.queryParameters['return_to'], endsWith('/callback'));
      expect(openedUri!.queryParameters['state'], isNotEmpty);
    });
  });
}
