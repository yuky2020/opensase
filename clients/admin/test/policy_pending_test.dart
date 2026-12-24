import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/api/admin_api.dart';
import 'package:opensase_admin/src/api/admin_models.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/policy_history.dart';
import 'package:opensase_admin/src/ui/policy_pending.dart';
import 'package:opensase_admin/src/ui/policy_screen.dart';

import 'helpers.dart';
import 'models_test.dart' show tenantPolicyJson;

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Map<String, dynamic> _versionJson(
  int version, {
  String at = '2026-12-20T10:00:00Z',
  String actor = 'super',
  String note = '',
  String origin = 'save',
  int restoredFrom = 0,
  bool current = false,
}) => <String, dynamic>{
  'version': version,
  'at': at,
  if (actor.isNotEmpty) 'actor': actor,
  if (note.isNotEmpty) 'note': note,
  'origin': origin,
  if (restoredFrom > 0) 'restoredFrom': restoredFrom,
  'sha256': 'a' * 64,
  if (current) 'current': true,
};

Future<void> _flush(WidgetTester t, [int count = 8]) async {
  for (var i = 0; i < count; i++) {
    await t.pump();
  }
}

Future<void> _pumpApp(WidgetTester t, FakeControlPlane cp, Widget home, {Size size = const Size(1600, 1200)}) async {
  t.view.physicalSize = size;
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.reset);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(home),
    ),
  );
  await _flush(t);
}

void main() {
  group('PolicyPending model and AdminApi requests', () {
    test('PolicyPending parses leniently and treats version 0 as not waiting', () {
      final empty = PolicyPending.fromJson(<String, dynamic>{});
      expect(empty.version, 0);
      expect(empty.revertTo, 0);
      expect(empty.seconds, 0);
      expect(empty.actor, '');
      expect(empty.note, '');
      expect(empty.isPending, isFalse);

      final odd = PolicyPending.fromJson(<String, dynamic>{
        'version': 'bad',
        'revertTo': null,
        'seconds': -5,
        'actor': 42,
        'note': true,
        'deadline': '2026-12-24T21:00:00Z',
      });
      expect(odd.version, 0);
      expect(odd.revertTo, 0);
      expect(odd.seconds, 0);
      expect(odd.actor, '');
      expect(odd.note, '');
      expect(odd.isPending, isFalse);

      final waiting = PolicyPending.fromJson(<String, dynamic>{
        'version': 7,
        'revertTo': 6,
        'seconds': 540,
        'actor': 'super',
        'note': 'tighten egress',
        'deadline': '2026-12-24T21:00:00Z',
      });
      expect(waiting.version, 7);
      expect(waiting.revertTo, 6);
      expect(waiting.seconds, 540);
      expect(waiting.actor, 'super');
      expect(waiting.note, 'tighten egress');
      expect(waiting.isPending, isTrue);
    });

    test('policyPending, confirmPolicy, revertPolicy, putPolicy and restorePolicy send expected requests', () async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants/acme/policy/pending', {
          'version': 5,
          'revertTo': 4,
          'seconds': 300,
          'actor': 'super',
          'note': 'rollout',
        })
        ..json(
          'POST /v1/admin/tenants/acme/policy/versions/5/revert',
          _versionJson(6, origin: 'revert', restoredFrom: 4, current: true),
        )
        ..json(
          'POST /v1/admin/tenants/acme/policy/versions/3/restore',
          _versionJson(7, origin: 'restore', restoredFrom: 3, current: true),
        );
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/5/confirm'] = (_) => http204();
      cp.routes['PUT /v1/admin/tenants/acme/policy'] = (_) => http204(headers: {'etag': '"v8"'});

      final api = AdminApi(token: 'good-token', client: cp.client, base: Uri.parse('https://cp.test:9443/admin/'));

      final pending = await api.policyPending('acme');
      expect(pending.version, 5);
      expect(pending.revertTo, 4);
      expect(pending.seconds, 300);
      expect(pending.note, 'rollout');
      expect(cp.requests.last.method, 'GET');
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/pending');

      await api.confirmPolicy('acme', 5);
      expect(cp.requests.last.method, 'POST');
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/versions/5/confirm');

      final reverted = await api.revertPolicy('acme', 5);
      expect(reverted.version, 6);
      expect(reverted.origin, PolicyVersion.originRevert);
      expect(reverted.restoredFrom, 4);
      expect(cp.requests.last.method, 'POST');
      expect(cp.requests.last.url.path, '/v1/admin/tenants/acme/policy/versions/5/revert');

      final policy = TenantPolicy(defaultAction: 'allow')..etag = '"v6"';
      await api.putPolicy('acme', policy, confirmWithin: 0);
      expect(cp.requests.last.url.queryParameters, isEmpty);

      policy.etag = '"v7"';
      await api.putPolicy('acme', policy, note: 'safe change', confirmWithin: 600);
      expect(cp.requests.last.url.queryParameters, {'note': 'safe change', 'confirmWithin': '600'});

      await api.restorePolicy('acme', 3, etag: '"v7"', confirmWithin: 0);
      expect(jsonDecode(cp.requests.last.body), <String, dynamic>{});

      await api.restorePolicy('acme', 3, note: 'restore safely', etag: '"v7"', confirmWithin: 600);
      expect(jsonDecode(cp.requests.last.body), {'note': 'restore safely', 'confirmWithin': 600});
    });
  });

  group('PolicyPendingBanner behavior', () {
    testWidgets('hidden without the policy-confirm feature and makes no pending request', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.5.0',
          'features': ['policy-history'],
        });

      await _pumpApp(t, cp, PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) {}));
      await t.pump(const Duration(seconds: 20));
      await _flush(t);

      expect(find.byKey(const Key('policy_pending_banner')), findsNothing);
      expect(cp.requests.where((r) => r.url.path.endsWith('/policy/pending')), isEmpty);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('updates countdown text after pumped seconds and keeps a stable semantics label', (t) async {
      final semantics = t.ensureSemantics();

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/policy/pending', {
          'version': 5,
          'revertTo': 4,
          'seconds': 125,
          'actor': 'super',
          'note': 'tighten rules',
        });

      await _pumpApp(t, cp, PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) {}));

      expect(find.text('Version 5 is undone in 2:05 unless it is confirmed'), findsOneWidget);
      expect(find.text('tighten rules'), findsOneWidget);

      final beforeLabel = t.getSemantics(find.byKey(const Key('policy_pending_countdown_semantics'))).label;
      expect(beforeLabel, 'Version 5 waits for confirmation');

      await t.pump(const Duration(seconds: 7));
      expect(find.text('Version 5 is undone in 1:58 unless it is confirmed'), findsOneWidget);

      final afterLabel = t.getSemantics(find.byKey(const Key('policy_pending_countdown_semantics'))).label;
      expect(afterLabel, beforeLabel);

      await t.pumpWidget(const SizedBox());
      semantics.dispose();
    });

    testWidgets('Confirm settles the pending change, shows snack and calls onSettled(reverted: false)', (t) async {
      final settled = <bool>[];
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/policy/pending', {
          'version': 5,
          'revertTo': 4,
          'seconds': 300,
          'actor': 'super',
        });
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/5/confirm'] = (_) => http204();

      await _pumpApp(
        t,
        cp,
        PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) => settled.add(reverted)),
      );

      expect(find.byKey(const Key('policy_pending_confirm')), findsOneWidget);
      await t.tap(find.byKey(const Key('policy_pending_confirm')));
      await _flush(t);

      expect(cp.requests.where((r) => r.url.path.endsWith('/versions/5/confirm')), hasLength(1));
      expect(find.byKey(const Key('policy_pending_banner')), findsNothing);
      expect(find.text('Version 5 confirmed'), findsOneWidget);
      expect(settled, [false]);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('Undo now reverts the policy and refreshes a clean editor', (t) async {
      var revertedOnServer = false;
      final initialPolicy = Map<String, dynamic>.from(jsonDecode(tenantPolicyJson) as Map<String, dynamic>)
        ..['lockdown'] = false;
      final previousPolicy = Map<String, dynamic>.from(jsonDecode(tenantPolicyJson) as Map<String, dynamic>)
        ..['lockdown'] = true;

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[]);
      cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) => http.Response(
        jsonEncode(revertedOnServer ? previousPolicy : initialPolicy),
        200,
        headers: {'content-type': 'application/json', 'etag': revertedOnServer ? '"v6"' : '"v5"'},
      );
      cp.routes['GET /v1/admin/tenants/acme/policy/pending'] = (_) => http.Response(
        jsonEncode(revertedOnServer ? {'version': 0} : {'version': 5, 'revertTo': 4, 'seconds': 300, 'actor': 'super'}),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/5/revert'] = (_) {
        revertedOnServer = true;
        return http.Response(
          jsonEncode(_versionJson(6, origin: 'revert', restoredFrom: 4, current: true)),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpApp(t, cp, const PolicyScreen());

      expect(find.text('Version 5 is undone in 5:00 unless it is confirmed'), findsOneWidget);
      expect(t.widget<SwitchListTile>(find.byKey(const Key('lockdown'))).value, isFalse);

      await t.tap(find.byKey(const Key('policy_pending_revert')));
      await _flush(t);

      expect(find.text('Version 5 undone'), findsOneWidget);
      expect(find.byKey(const Key('policy_pending_banner')), findsNothing);
      expect(t.widget<SwitchListTile>(find.byKey(const Key('lockdown'))).value, isTrue);
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_save'))).onPressed, isNotNull);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('Undo now keeps unsaved edits in the editor without reloading', (t) async {
      var policyGets = 0;
      final initialPolicy = Map<String, dynamic>.from(jsonDecode(tenantPolicyJson) as Map<String, dynamic>)
        ..['lockdown'] = false;

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy/pending', {'version': 5, 'revertTo': 4, 'seconds': 300})
        ..json(
          'POST /v1/admin/tenants/acme/policy/versions/5/revert',
          _versionJson(6, origin: 'revert', restoredFrom: 4, current: true),
        );
      cp.routes['GET /v1/admin/tenants/acme/policy'] = (_) {
        policyGets++;
        return http.Response(
          jsonEncode(initialPolicy),
          200,
          headers: {'content-type': 'application/json', 'etag': '"v5"'},
        );
      };

      await _pumpApp(t, cp, const PolicyScreen());
      expect(policyGets, 1);

      await t.tap(find.byKey(const Key('allow_user_rules')));
      await _flush(t);
      expect(find.text('Unsaved changes'), findsOneWidget);

      await t.tap(find.byKey(const Key('policy_pending_revert')));
      await _flush(t);

      expect(policyGets, 1);
      expect(find.text('Unsaved changes'), findsOneWidget);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('detects server undo at 0 on the next 3-second load', (t) async {
      var serverReverted = false;
      final settled = <bool>[];
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'});
      cp.routes['GET /v1/admin/tenants/acme/policy/pending'] = (_) => http.Response(
        jsonEncode(serverReverted ? {'version': 0} : {'version': 5, 'revertTo': 4, 'seconds': 2, 'actor': 'super'}),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['GET /v1/admin/tenants/acme/policy/versions'] = (_) => http.Response(
        jsonEncode({
          'versions': [
            _versionJson(6, origin: 'revert', restoredFrom: 4, current: true),
            _versionJson(5),
            _versionJson(4),
          ],
          'next': 0,
        }),
        200,
        headers: {'content-type': 'application/json'},
      );

      await _pumpApp(
        t,
        cp,
        PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) => settled.add(reverted)),
      );

      expect(find.text('Version 5 is undone in 0:02 unless it is confirmed'), findsOneWidget);

      // Reach 0:00: text changes and buttons are disabled.
      await t.pump(const Duration(seconds: 2));
      expect(find.text('Version 5 is being undone'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_pending_confirm'))).onPressed, isNull);
      expect(t.widget<OutlinedButton>(find.byKey(const Key('policy_pending_revert'))).onPressed, isNull);

      // Server finishes reverting; the 3-second poll detects it and checks versions.
      serverReverted = true;
      await t.pump(const Duration(seconds: 3));
      await _flush(t);

      expect(find.byKey(const Key('policy_pending_banner')), findsNothing);
      expect(find.text('Version 5 was undone'), findsOneWidget);
      expect(settled, [true]);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('409 reloads pending state and shows already settled snack', (t) async {
      var settledOnServer = false;
      final settled = <bool>[];
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [_versionJson(5, current: true), _versionJson(4)],
          'next': 0,
        });
      cp.routes['GET /v1/admin/tenants/acme/policy/pending'] = (_) => http.Response(
        jsonEncode(settledOnServer ? {'version': 0} : {'version': 5, 'revertTo': 4, 'seconds': 200}),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/5/confirm'] = (_) {
        settledOnServer = true;
        return http.Response(jsonEncode({'error': 'already settled'}), 409);
      };

      await _pumpApp(
        t,
        cp,
        PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) => settled.add(reverted)),
      );

      final beforeLoads = cp.requests.where((r) => r.url.path.endsWith('/policy/pending')).length;
      await t.tap(find.byKey(const Key('policy_pending_confirm')));
      await _flush(t);

      expect(cp.requests.where((r) => r.url.path.endsWith('/policy/pending')).length, beforeLoads + 1);
      expect(find.text('This change was already confirmed or undone'), findsOneWidget);
      expect(find.byKey(const Key('policy_pending_banner')), findsNothing);
      expect(settled, [false]);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('viewer role sees the waiting message but no Confirm or Undo buttons', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'tenant', 'tenantId': 'acme', 'tokenId': 'v1', 'tenantRole': 'viewer'})
        ..json('GET /v1/admin/tenants/acme/policy/pending', {
          'version': 5,
          'revertTo': 4,
          'seconds': 180,
          'note': 'pending review',
        });

      await _pumpApp(t, cp, PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) {}));

      expect(find.text('Version 5 is undone in 3:00 unless it is confirmed'), findsOneWidget);
      expect(find.text('pending review'), findsOneWidget);
      expect(find.byKey(const Key('policy_pending_confirm')), findsNothing);
      expect(find.byKey(const Key('policy_pending_revert')), findsNothing);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('failed poll keeps the banner shown and retries at the next tick', (t) async {
      var failNext = false;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'});
      cp.routes['GET /v1/admin/tenants/acme/policy/pending'] = (_) {
        if (failNext) {
          return http.Response(jsonEncode({'error': 'temporary outage'}), 503);
        }
        return http.Response(
          jsonEncode({'version': 5, 'revertTo': 4, 'seconds': 200}),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpApp(t, cp, PolicyPendingBanner(tenant: 'acme', onSettled: ({required reverted}) {}));
      expect(find.text('Version 5 is undone in 3:20 unless it is confirmed'), findsOneWidget);

      failNext = true;
      await t.pump(const Duration(seconds: 15));
      await _flush(t);
      expect(find.text('Version 5 is undone in 3:05 unless it is confirmed'), findsOneWidget);

      failNext = false;
      await t.pump(const Duration(seconds: 15));
      await _flush(t);
      expect(find.text('Version 5 is undone in 3:20 unless it is confirmed'), findsOneWidget);

      await t.pumpWidget(const SizedBox());
    });
  });

  group('PolicyScreen and PolicyHistoryScreen integration', () {
    testWidgets('Save and its menu are disabled with tooltip while a change waits', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v5"'})
        ..json('GET /v1/admin/tenants/acme/policy/pending', {'version': 5, 'revertTo': 4, 'seconds': 600});
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/5/confirm'] = (_) => http204();

      await _pumpApp(t, cp, const PolicyScreen());

      expect(t.widget<FilledButton>(find.byKey(const Key('policy_save'))).onPressed, isNull);
      expect(t.widget<PopupMenuButton<String>>(find.byKey(const Key('policy_save_note'))).enabled, isFalse);
      expect(find.byTooltip('Confirm or undo the change that waits first'), findsWidgets);

      await t.tap(find.byKey(const Key('policy_pending_confirm')));
      await _flush(t);

      expect(t.widget<FilledButton>(find.byKey(const Key('policy_save'))).onPressed, isNotNull);
      expect(t.widget<PopupMenuButton<String>>(find.byKey(const Key('policy_save_note'))).enabled, isTrue);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('save dialog sends note and confirmWithin=600 and loads the banner at once', (t) async {
      var pendingActive = false;
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/tenants', [
          {'id': 'acme', 'name': 'Acme'},
        ])
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/sites', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v4"'});
      cp.routes['GET /v1/admin/tenants/acme/policy/pending'] = (_) => http.Response(
        jsonEncode(
          pendingActive ? {'version': 5, 'revertTo': 4, 'seconds': 600, 'note': 'risky edit'} : {'version': 0},
        ),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['PUT /v1/admin/tenants/acme/policy'] = (_) {
        pendingActive = true;
        return http204(headers: {'etag': '"v5"'});
      };

      await _pumpApp(t, cp, const PolicyScreen());
      expect(find.byKey(const Key('policy_pending_banner')), findsNothing);

      await t.tap(find.byKey(const Key('policy_save_note')));
      await t.pumpAndSettle(); // nothing waits yet
      expect(find.text('Save with options'), findsOneWidget);

      await t.tap(find.byKey(const Key('policy_save_note_item')));
      await t.pump(const Duration(milliseconds: 300));
      await _flush(t);

      expect(find.byKey(const Key('policy_save_note_dialog')), findsOneWidget);
      expect(t.widget<SwitchListTile>(find.byKey(const Key('policy_confirm_switch'))).value, isFalse);
      expect(find.text('Undo unless I confirm within 10 minutes'), findsOneWidget);
      expect(find.text('If the change cuts off access, the previous policy comes back by itself.'), findsOneWidget);

      await t.enterText(find.byKey(const Key('policy_save_note_field')), 'risky edit');
      await t.tap(find.byKey(const Key('policy_confirm_switch')));
      await _flush(t);
      expect(t.widget<SwitchListTile>(find.byKey(const Key('policy_confirm_switch'))).value, isTrue);

      await t.tap(find.byKey(const Key('policy_save_note_confirm')));
      await t.pump(const Duration(milliseconds: 300));
      await _flush(t);

      final putReq = cp.requests.lastWhere((r) => r.method == 'PUT');
      expect(putReq.url.queryParameters, {'note': 'risky edit', 'confirmWithin': '600'});
      expect(find.text('Version 5 is undone in 10:00 unless it is confirmed'), findsOneWidget);
      expect(find.text('risky edit'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_save'))).onPressed, isNull);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('restore dialog sends confirmWithin=600, disables Restore while waiting, and shows revert origin', (
      t,
    ) async {
      var pendingActive = false;
      var reverted = false;
      var onRestoredCount = 0;

      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/admin-tokens', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy', jsonDecode(tenantPolicyJson) as Object, headers: {'etag': '"v3"'});
      cp.routes['GET /v1/admin/tenants/acme/policy/pending'] = (_) => http.Response(
        jsonEncode(
          pendingActive ? {'version': 4, 'revertTo': 3, 'seconds': 600, 'note': 'restore safely'} : {'version': 0},
        ),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['GET /v1/admin/tenants/acme/policy/versions'] = (_) => http.Response(
        jsonEncode({
          'versions': [
            if (reverted) _versionJson(5, origin: 'revert', restoredFrom: 3, current: true),
            if (pendingActive || reverted)
              _versionJson(4, origin: 'restore', restoredFrom: 1, note: 'restore safely', current: pendingActive),
            _versionJson(3, origin: 'revert', restoredFrom: 1, current: !pendingActive && !reverted),
            _versionJson(2, origin: 'save'),
            _versionJson(1, origin: 'baseline'),
          ],
          'next': 0,
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['GET /v1/admin/tenants/acme/policy/diff'] = (r) => http.Response(
        jsonEncode({
          'from': int.parse(r.url.queryParameters['from']!),
          'to': int.parse(r.url.queryParameters['to']!),
          'changes': [
            {'section': 'lockdown', 'kind': 'changed', 'old': true},
          ],
        }),
        200,
        headers: {'content-type': 'application/json'},
      );
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/1/restore'] = (_) {
        pendingActive = true;
        return http.Response(
          jsonEncode(_versionJson(4, origin: 'restore', restoredFrom: 1, note: 'restore safely', current: true)),
          200,
          headers: {'content-type': 'application/json'},
        );
      };
      cp.routes['POST /v1/admin/tenants/acme/policy/versions/4/revert'] = (_) {
        pendingActive = false;
        reverted = true;
        return http.Response(
          jsonEncode(_versionJson(5, origin: 'revert', restoredFrom: 3, current: true)),
          200,
          headers: {'content-type': 'application/json'},
        );
      };

      await _pumpApp(t, cp, PolicyHistoryScreen(tenant: 'acme', onRestored: () => onRestoredCount++));

      expect(find.text('Undone, back to version 1'), findsOneWidget);

      await t.tap(find.byKey(const Key('policy_version_1')));
      await _flush(t);
      await t.tap(find.byKey(const Key('policy_history_restore')));
      await t.pump(const Duration(milliseconds: 300));
      await _flush(t);

      expect(find.byKey(const Key('policy_restore_dialog')), findsOneWidget);
      expect(t.widget<SwitchListTile>(find.byKey(const Key('policy_confirm_switch'))).value, isFalse);

      await t.enterText(find.byKey(const Key('policy_restore_note')), 'restore safely');
      final sw = find.byKey(const Key('policy_confirm_switch'));
      await t.ensureVisible(sw);
      await t.tap(sw);
      await _flush(t);
      expect(t.widget<SwitchListTile>(sw).value, isTrue);

      await t.tap(find.byKey(const Key('policy_restore_confirm')));
      await t.pump(const Duration(milliseconds: 300));
      await _flush(t);

      final restoreReq = cp.requests.lastWhere((r) => r.url.path.endsWith('/versions/1/restore'));
      expect(jsonDecode(restoreReq.body), {'note': 'restore safely', 'confirmWithin': 600});
      expect(find.text('Version 4 is undone in 10:00 unless it is confirmed'), findsOneWidget);
      expect(onRestoredCount, 1);

      // While version 4 waits, Restore is disabled on another version.
      await t.tap(find.byKey(const Key('policy_version_1')));
      await _flush(t);
      expect(t.widget<FilledButton>(find.byKey(const Key('policy_history_restore'))).onPressed, isNull);

      // Undoing version 4 reloads the history list and calls onRestored again.
      await t.tap(find.byKey(const Key('policy_pending_revert')));
      await _flush(t);
      expect(onRestoredCount, 2);
      expect(find.text('Undone, back to version 3'), findsOneWidget);

      await t.pumpWidget(const SizedBox());
    });

    testWidgets('renders at 360 px width without overflow and puts buttons below the text', (t) async {
      final cp = FakeControlPlane()
        ..json('GET /v1/admin/info', {
          'version': '1.6.0',
          'features': ['policy-history', 'policy-confirm'],
        })
        ..json('GET /v1/admin/whoami', {'role': 'super'})
        ..json('GET /v1/admin/tenants/acme/admin-tokens', <Object>[])
        ..json('GET /v1/admin/tenants/acme/policy/versions', {
          'versions': [_versionJson(5, current: true), _versionJson(4)],
          'next': 0,
        })
        ..json('GET /v1/admin/tenants/acme/policy/pending', {
          'version': 5,
          'revertTo': 4,
          'seconds': 420,
          'note': 'A long note explaining why this policy change needs confirmation before it stays',
        });

      await _pumpApp(t, cp, const PolicyHistoryScreen(tenant: 'acme'), size: const Size(360, 800));

      final countdownFinder = find.text('Version 5 is undone in 7:00 unless it is confirmed');
      final confirmFinder = find.byKey(const Key('policy_pending_confirm'));
      final revertFinder = find.byKey(const Key('policy_pending_revert'));

      expect(countdownFinder, findsOneWidget);
      expect(confirmFinder, findsOneWidget);
      expect(revertFinder, findsOneWidget);
      expect(t.getTopLeft(confirmFinder).dy, greaterThanOrEqualTo(t.getBottomLeft(countdownFinder).dy));
      expect(t.takeException(), isNull);

      await t.pumpWidget(const SizedBox());
    });
  });
}
