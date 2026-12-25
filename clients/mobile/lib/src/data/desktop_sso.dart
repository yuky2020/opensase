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

/// Outcome of a browser re-authentication callback: `"ok"` or `"denied"`, with the optional
/// one-time [code] sent by the Control Plane on `"ok"`.
class ReauthResult {
  const ReauthResult(this.result, {this.code = ''});

  final String result;
  final String code;
}

/// Parses an `opensase://reauth` callback URI into a [ReauthResult] (`"ok"` or `"denied"`, plus
/// the optional `code` query parameter on `"ok"`). Returns null for unrelated or malformed URIs.
ReauthResult? parseReauthResult(String raw) {
  final uri = Uri.tryParse(raw.trim());
  if (uri == null || uri.scheme != 'opensase' || uri.host != 'reauth') return null;
  final res = uri.queryParameters['result'] ?? '';
  if (res != 'ok' && res != 'denied') return null;
  final code = res == 'ok' ? (uri.queryParameters['code'] ?? '') : '';
  return ReauthResult(res, code: code);
}

/// Runs the desktop step-up re-authentication flow (ADR-0048): listens on a loopback port,
/// calls [startReauth] with `http://127.0.0.1:<port>/callback`, opens the returned URL in the
/// browser, and resolves to a [ReauthResult] (`"ok"` with optional `code`, or `"denied"`) when
/// the Control Plane redirects back (or `null` if [cancel] completes first).
Future<ReauthResult?> desktopReauth({
  required Future<String> Function(String returnTo) startReauth,
  required Future<void> Function(String url) openUrl,
  Duration timeout = const Duration(minutes: 5),
  Future<void>? cancel,
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final completer = Completer<ReauthResult?>();
  StreamSubscription<HttpRequest>? sub;
  Timer? timer;
  try {
    final returnTo = 'http://127.0.0.1:${server.port}/callback';
    final startUrl = await startReauth(returnTo);

    sub = server.listen((request) async {
      try {
        final result = request.uri.queryParameters['result'] ?? '';
        if (request.method != 'GET' || request.uri.path != '/callback' || (result != 'ok' && result != 'denied')) {
          request.response
            ..statusCode = HttpStatus.badRequest
            ..headers.contentType = ContentType.text
            ..persistentConnection = false
            ..write('unexpected request');
          await request.response.close();
          return;
        }
        final code = result == 'ok' ? (request.uri.queryParameters['code'] ?? '') : '';
        final body = result == 'ok'
            ? '<!doctype html><title>OpenSASE</title>'
                  '<p>Signed in. You can close this window and return to OpenSASE.</p>'
            : '<!doctype html><title>OpenSASE</title>'
                  '<p>Sign-in did not match this device\'s user. You can close this window.</p>';
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.html
          ..persistentConnection = false
          ..write(body);
        await request.response.close();
        if (!completer.isCompleted) {
          completer.complete(ReauthResult(result, code: code));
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

    timer = Timer(timeout, () {
      if (!completer.isCompleted) {
        completer.completeError(const EngineException('Sign-in not completed in time'));
      }
    });
    if (cancel != null) {
      unawaited(
        cancel.then((_) {
          if (!completer.isCompleted) completer.complete(null);
        }),
      );
    }

    return await completer.future;
  } finally {
    timer?.cancel();
    await sub?.cancel();
    await server.close(force: true);
  }
}
