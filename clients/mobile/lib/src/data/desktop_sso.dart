import 'dart:async';
import 'dart:io';

import '../engine/engine.dart';
import 'sso_pending.dart';

/// Runs the identity provider sign-in for desktop enrolment (issue #68), like `opensase enroll -sso`:
/// listens on a loopback port, opens the sign-in URL in the browser, and returns the single-use
/// provisioning key the Control Plane sends to the loopback callback.
Future<String> desktopSsoKey({
  required String controlUrl,
  required String tenant,
  required Future<void> Function(String url) openUrl,
  Duration timeout = const Duration(minutes: 5),
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final completer = Completer<String>();
  StreamSubscription<HttpRequest>? sub;
  try {
    final state = SsoPending.generateState();
    final returnTo = 'http://127.0.0.1:${server.port}/callback';
    final startUrl = buildSsoStartUrl(controlUrl, tenant, state, returnTo: returnTo);

    sub = server.listen((request) async {
      try {
        final code = request.uri.queryParameters['code'] ?? '';
        final reqState = request.uri.queryParameters['state'];
        if (request.method != 'GET' || request.uri.path != '/callback' || reqState != state || code.isEmpty) {
          request.response
            ..statusCode = HttpStatus.badRequest
            ..headers.contentType = ContentType.text
            ..persistentConnection = false
            ..write('unexpected request');
          await request.response.close();
          return;
        }
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.html
          ..persistentConnection = false
          ..write(
            '<!doctype html><title>OpenSASE</title>'
            '<p>Signed in. You can close this window and return to OpenSASE.</p>',
          );
        await request.response.close();
        if (!completer.isCompleted) {
          completer.complete(code);
        }
      } catch (_) {
        // Ignore broken client connections; keep waiting for a valid callback.
      }
    });

    try {
      await openUrl(startUrl);
    } catch (e) {
      throw EngineException('Could not open the browser: $e');
    }

    return await completer.future.timeout(
      timeout,
      onTimeout: () => throw const EngineException('Sign-in not completed in time'),
    );
  } finally {
    await sub?.cancel();
    await server.close(force: true);
  }
}
