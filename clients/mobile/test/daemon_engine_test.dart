import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:opensase/src/engine/daemon_engine.dart';
import 'package:opensase/src/engine/daemon_transport.dart';
import 'package:opensase/src/engine/engine.dart';
import 'package:opensase/src/engine/http_parse.dart';

class FakeTransport implements DaemonTransport {
  final List<({String method, String path, String? body})> calls = [];
  final Map<String, DaemonResponse> responses = {};

  StreamController<String>? currentSseController;

  void emitSse(String event, String data) {
    currentSseController?.add(formatSseEvent(event: event, data: data));
  }

  void dropSse() {
    currentSseController?.close();
  }

  @override
  Future<DaemonResponse> request(String method, String path, {String? body}) async {
    calls.add((method: method, path: path, body: body));
    final key = '$method $path';
    if (responses.containsKey(key)) {
      return responses[key]!;
    }
    return const DaemonResponse(200, '{}');
  }

  @override
  Stream<String> sse(String path) {
    calls.add((method: 'GET', path: path, body: null));
    final controller = StreamController<String>();
    currentSseController = controller;
    return controller.stream;
  }
}

void main() {
  group('DaemonEngine', () {
    test('status and isEnrolled parsing', () async {
      final transport = FakeTransport();
      const statusJson =
          '{"enrolled":true,"connected":true,"state":"connected","edge":"edge-eu-south-1","snapshotVersion":4}';
      transport.responses['GET /v1/status'] = const DaemonResponse(200, statusJson);

      final engine = DaemonEngine(transport);
      expect(engine.name, 'daemon');

      final enrolled = await engine.isEnrolled();
      expect(enrolled, isTrue);

      final st = await engine.status();
      expect(st, statusJson);

      final vpn = await engine.vpnStatus();
      expect(vpn.phase, VpnPhase.running);
      expect(vpn.isOn, isTrue);

      expect(transport.calls.where((c) => c.path == '/v1/status').length, 3);
    });

    test('vpnStatus idle when disconnected', () async {
      final transport = FakeTransport();
      const statusJson = '{"enrolled":true,"connected":false,"state":"stopped"}';
      transport.responses['GET /v1/status'] = const DaemonResponse(200, statusJson);

      final engine = DaemonEngine(transport);
      final vpn = await engine.vpnStatus();
      expect(vpn.phase, VpnPhase.idle);
      expect(vpn.isOn, isFalse);
    });

    test('enroll error mapping 403 and 409', () async {
      final transport = FakeTransport();
      final engine = DaemonEngine(transport);

      // 403 Forbidden -> Administrator rights required
      transport.responses['POST /v1/enroll'] = const DaemonResponse(
        403,
        '{"error":"forbidden: administrator privileges required"}',
      );
      expect(
        () => engine.enroll('https://cp:8443', 'key-123', 'my-pc'),
        throwsA(
          isA<EngineException>().having(
            (e) => e.message,
            'message',
            'Administrator rights are needed to enroll this device',
          ),
        ),
      );

      // 409 Conflict -> Disconnect before enrolling
      transport.responses['POST /v1/enroll'] = const DaemonResponse(409, '{"error":"cannot enroll while connected"}');
      expect(
        () => engine.enroll('https://cp:8443', 'key-123', 'my-pc'),
        throwsA(isA<EngineException>().having((e) => e.message, 'message', 'Disconnect before enrolling')),
      );

      // 200 OK -> success
      transport.responses['POST /v1/enroll'] = const DaemonResponse(200, '{"enrolled":true}');
      await engine.enroll('https://cp:8443', 'key-123', 'my-pc');
      expect(transport.calls.last.body, contains('key-123'));
    });

    test('connect, disconnect, and unenroll call appropriate endpoints', () async {
      final transport = FakeTransport();
      final engine = DaemonEngine(transport);

      transport.responses['POST /v1/connect'] = const DaemonResponse(200, '{"connected":true}');
      await engine.connect();
      expect(transport.calls.last.path, '/v1/connect');

      transport.responses['POST /v1/disconnect'] = const DaemonResponse(200, '{"connected":false}');
      await engine.disconnect();
      expect(transport.calls.last.path, '/v1/disconnect');

      transport.responses['POST /v1/unenroll'] = const DaemonResponse(200, '{"enrolled":false}');
      await engine.unenroll();
      expect(transport.calls.last.path, '/v1/unenroll');
    });

    test('recentFlows calls /v1/flows with limit parameter', () async {
      final transport = FakeTransport();
      transport.responses['GET /v1/flows?limit=25'] = const DaemonResponse(200, '[{"id":"flow-1"}]');

      final engine = DaemonEngine(transport);
      final flows = await engine.recentFlows(25);
      expect(flows, '[{"id":"flow-1"}]');
      expect(transport.calls.last.path, '/v1/flows?limit=25');
    });

    test('snapshot returns the policy, and nothing when there is none or the service is older', () async {
      final transport = FakeTransport();
      final engine = DaemonEngine(transport);
      transport.responses['GET /v1/snapshot'] = const DaemonResponse(200, '{"version":3}');
      expect(await engine.snapshot(), '{"version":3}');
      for (final code in [204, 404]) {
        transport.responses['GET /v1/snapshot'] = DaemonResponse(code, 'x');
        expect(await engine.snapshot(), '');
      }
    });

    test('desktop no-op methods behave as expected', () async {
      final transport = FakeTransport();
      final engine = DaemonEngine(transport);

      expect(engine.supportsUserRules, isFalse);
      expect(await engine.connectOnBoot(), isTrue);
      expect(await engine.prepareVpn(), isTrue);
      expect(await engine.installedApps(), isEmpty);
      expect(await engine.appStats(), '[]');
      expect(await engine.takeEnrollLink(), isNull);
      expect(() => engine.setAppPolicy('pkg', 'wifi', 'cellular', 'roaming'), throwsUnsupportedError);
      expect(() => engine.setUserRules('{}'), throwsA(isA<EngineException>()));
    });

    test('appStats returns the latest stats event, not an empty list', () async {
      final transport = FakeTransport();
      final engine = DaemonEngine(transport);
      final sub = engine.events.listen((_) {});
      addTearDown(() async {
        await sub.cancel();
        await engine.dispose();
      });
      await Future<void>.delayed(const Duration(milliseconds: 10));

      const payload = '[{"app":"","allowed":31,"blocked":1,"dnsBlocked":4}]';
      transport.emitSse('stats', payload);
      await Future<void>.delayed(const Duration(milliseconds: 10));

      expect(await engine.appStats(), payload);
    });

    test('events reconnect emits "daemon" disconnected event then resumes', () async {
      final transport = FakeTransport();
      final engine = DaemonEngine(
        transport,
        initialBackoff: const Duration(milliseconds: 20),
        maxBackoff: const Duration(milliseconds: 50),
      );

      final receivedEvents = <EngineEvent>[];
      final sub = engine.events.listen(receivedEvents.add);
      addTearDown(() async {
        await sub.cancel();
        await engine.dispose();
      });

      // Wait for SSE connection to open
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(transport.calls.any((c) => c.path == '/v1/events'), isTrue);

      // Emit normal state event
      transport.emitSse('state', '{"state":"connected"}');
      await Future<void>.delayed(const Duration(milliseconds: 10));

      expect(receivedEvents.any((e) => e.kind == 'state' && e.payload == '{"state":"connected"}'), isTrue);

      // Drop the SSE connection
      transport.dropSse();
      await Future<void>.delayed(const Duration(milliseconds: 10));

      // Should emit daemon disconnected event
      final daemonEvents = receivedEvents.where((e) => e.kind == EngineEvent.daemon).toList();
      expect(daemonEvents, isNotEmpty);
      expect(daemonEvents.last.payload, '{"connected": false}');

      // Wait for backoff reconnect (20 ms)
      await Future<void>.delayed(const Duration(milliseconds: 35));

      // New SSE connection established, emit new event
      transport.emitSse('state', '{"state":"reconnected"}');
      await Future<void>.delayed(const Duration(milliseconds: 10));

      // Verifies resume
      expect(receivedEvents.any((e) => e.kind == 'state' && e.payload == '{"state":"reconnected"}'), isTrue);
    });

    test('openBrowser invokes xdg-open on Linux and throws on non-zero exit code', () async {
      final transport = FakeTransport();
      final launched = <({String executable, List<String> args})>[];
      var exitCode = 0;

      final engine = DaemonEngine(
        transport,
        runProcess: (executable, args) async {
          launched.add((executable: executable, args: args));
          return ProcessResult(0, exitCode, '', '');
        },
      );

      const url = 'https://cp.example.com/v1/enroll/oidc/acme/start';
      await engine.openBrowser(url);
      expect(launched, hasLength(1));
      expect(launched.single.executable, 'xdg-open');
      expect(launched.single.args, [url]);

      exitCode = 1;
      await expectLater(
        () => engine.openBrowser(url),
        throwsA(isA<EngineException>().having((e) => e.message, 'message', 'Could not open the browser')),
      );
    }, skip: !Platform.isLinux);

    test('startReauth calls POST /v1/reauth and maps errors', () async {
      final transport = FakeTransport();
      transport.responses['POST /v1/reauth'] = const DaemonResponse(
        200,
        '{"url":"https://cp.example.com/v1/device/reauth/start?id=abc"}',
      );
      final engine = DaemonEngine(transport);

      final url = await engine.startReauth('http://127.0.0.1:53111/callback');
      expect(url, 'https://cp.example.com/v1/device/reauth/start?id=abc');
      final call = transport.calls.single;
      expect(call.method, 'POST');
      expect(call.path, '/v1/reauth');
      expect(call.body, '{"returnTo":"http://127.0.0.1:53111/callback"}');

      transport.responses['POST /v1/reauth'] = const DaemonResponse(409, '{"error":"no identity provider"}');
      await expectLater(
        () => engine.startReauth('http://127.0.0.1:53111/callback'),
        throwsA(isA<EngineException>().having((e) => e.message, 'message', 'no identity provider')),
      );
    });

    test('completeReauth calls POST /v1/reauth/complete and maps errors', () async {
      final transport = FakeTransport();
      transport.responses['POST /v1/reauth/complete'] = const DaemonResponse(204, '');
      final engine = DaemonEngine(transport);

      await engine.completeReauth('code-123');
      final call = transport.calls.single;
      expect(call.method, 'POST');
      expect(call.path, '/v1/reauth/complete');
      expect(call.body, '{"code":"code-123"}');

      transport.responses['POST /v1/reauth/complete'] = const DaemonResponse(403, '{"error":"reauth code expired"}');
      await expectLater(
        () => engine.completeReauth('code-123'),
        throwsA(isA<EngineException>().having((e) => e.message, 'message', 'reauth code expired')),
      );
    });
  });
}
