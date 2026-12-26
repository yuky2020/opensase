import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:opensase_admin/src/data/session.dart';
import 'package:opensase_admin/src/ui/web_screen.dart';

import 'helpers.dart';

class _SignedIn extends SessionNotifier {
  @override
  String? build() => 'good-token';
}

Future<void> _pump(WidgetTester t, FakeControlPlane cp) async {
  desktopView(t);
  cp.json('GET /v1/admin/tenants', [
    {'id': 'acme', 'name': 'Acme'},
  ]);
  await t.pumpWidget(
    ProviderScope(
      retry: (_, _) => null,
      overrides: [...overridesFor(cp), sessionProvider.overrideWith(_SignedIn.new)],
      child: testApp(const WebScreen()),
    ),
  );
  await t.pumpAndSettle();
}

FakeControlPlane _cp({
  required Map<String, Object?> web,
  List<Map<String, Object?>> edges = const [
    {
      'edgeId': 'edge-1',
      'region': 'eu',
      'reporting': true,
      'features': ['mcp'],
    },
  ],
  bool edgeFeaturesError = false,
}) {
  final cp = FakeControlPlane()
    ..json('GET /v1/admin/whoami', {'role': 'super'})
    ..json('GET /v1/admin/tenants/acme/isolation', {'available': false, 'sessions': 0, 'oldClients': 0})
    ..json(
      'GET /v1/admin/tenants/acme/policy',
      {'defaultAction': 'allow', 'decideDefault': 'allow', 'web': web},
      headers: {'etag': '"v1"'},
    );
  if (edgeFeaturesError) {
    cp.json('GET /v1/admin/tenants/acme/edge-features', {'error': 'unavailable'}, status: 500);
  } else {
    cp.json('GET /v1/admin/tenants/acme/edge-features', {'edges': edges});
  }
  return cp;
}

Future<void> _reveal(WidgetTester t, Finder finder) async {
  await t.scrollUntilVisible(finder, 300, scrollable: find.byType(Scrollable).first);
  await t.pumpAndSettle();
}

void main() {
  testWidgets('add a server and save with mode log', (t) async {
    Object? put;
    final cp = _cp(web: {'inspect': true});
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      put = jsonDecode(r.body);
      return http204();
    };
    await _pump(t, cp);

    await _reveal(t, find.byKey(const Key('web_add_mcp')));
    await t.tap(find.byKey(const Key('web_add_mcp')));
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const Key('field_id')), 'code');
    await t.enterText(find.byKey(const Key('field_domains')), 'mcp.example.com');
    await t.enterText(find.byKey(const Key('field_paths')), '/mcp');
    await t.tap(find.byKey(const Key('dialog_submit')));
    await t.pumpAndSettle();

    expect(find.byKey(const Key('web_mcp_code')), findsOneWidget);
    expect(find.text('Log only'), findsOneWidget);

    await t.tap(find.byKey(const Key('web_save')));
    await t.pumpAndSettle();

    final web = (put! as Map)['web'] as Map;
    expect(web['mcp'], [
      {
        'id': 'code',
        'domains': ['mcp.example.com'],
        'mode': 'log',
        'default': 'block',
        'pathPrefixes': ['/mcp'],
      },
    ]);
  });

  testWidgets('enforce switch asks first; cancel keeps log; confirm and save PUTs enforce', (t) async {
    Object? put;
    final cp = _cp(
      web: {
        'inspect': true,
        'mcp': [
          {
            'id': 'code',
            'domains': ['mcp.example.com'],
            'mode': 'log',
            'default': 'block',
          },
        ],
      },
    );
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      put = jsonDecode(r.body);
      return http204();
    };
    await _pump(t, cp);

    final sw = find.byKey(const Key('web_mcp_enforce_code'));
    await _reveal(t, sw);
    await t.tap(sw);
    await t.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.text('Start blocking?'), findsOneWidget);
    await t.tap(find.descendant(of: find.byType(AlertDialog), matching: find.text('Cancel')));
    await t.pumpAndSettle();

    expect(find.byType(AlertDialog), findsNothing);
    expect(t.widget<Switch>(sw).value, isFalse);
    expect(find.text('Log only'), findsOneWidget);

    await t.tap(sw);
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('web_mcp_enforce_confirm')));
    await t.pumpAndSettle();

    expect(t.widget<Switch>(sw).value, isTrue);
    expect(find.text('Enforced'), findsOneWidget);

    await t.tap(find.byKey(const Key('web_save')));
    await t.pumpAndSettle();

    final mcp = ((put! as Map)['web'] as Map)['mcp'] as List;
    expect((mcp.single as Map)['mode'], 'enforce');
  });

  testWidgets('moving a tool rule up changes the order in the PUT body', (t) async {
    Object? put;
    final cp = _cp(
      web: {
        'inspect': true,
        'mcp': [
          {
            'id': 'code',
            'domains': ['mcp.example.com'],
            'mode': 'log',
            'default': 'block',
            'tools': [
              {
                'id': 'read',
                'names': ['get_*'],
                'action': 'allow',
              },
              {
                'id': 'del',
                'names': ['delete_repo'],
                'action': 'block',
              },
            ],
          },
        ],
      },
    );
    cp.routes['PUT /v1/admin/tenants/acme/policy'] = (r) {
      put = jsonDecode(r.body);
      return http204();
    };
    await _pump(t, cp);

    final moveDelUp = find.byKey(const Key('web_mcp_up_code_del'));
    await _reveal(t, moveDelUp);
    expect(t.widget<IconButton>(find.byKey(const Key('web_mcp_up_code_read'))).onPressed, isNull);

    await t.tap(moveDelUp);
    await t.pumpAndSettle();

    await t.tap(find.byKey(const Key('web_save')));
    await t.pumpAndSettle();

    final mcp = ((put! as Map)['web'] as Map)['mcp'] as List;
    final tools = (mcp.single as Map)['tools'] as List;
    expect([for (final r in tools) (r as Map)['id']], ['del', 'read']);
  });

  testWidgets('an old reporting Edge shows the notice, a non-reporting one does not', (t) async {
    final cp = _cp(
      web: {
        'inspect': true,
        'mcp': [
          {
            'id': 'code',
            'domains': ['mcp.example.com'],
          },
        ],
      },
      edges: [
        {'edgeId': 'edge-old', 'region': 'eu', 'reporting': true, 'features': <String>[]},
        {'edgeId': 'edge-silent', 'region': 'us', 'reporting': false, 'features': <String>[]},
        {
          'edgeId': 'edge-new',
          'region': 'eu',
          'reporting': true,
          'features': ['mcp'],
        },
      ],
    );
    await _pump(t, cp);

    await _reveal(t, find.byKey(const Key('web_mcp_old_edge_edge-old')));
    expect(find.byKey(const Key('web_mcp_old_edge_edge-old')), findsOneWidget);
    expect(find.textContaining('Edge edge-old cannot apply these rules'), findsOneWidget);
    expect(find.byKey(const Key('web_mcp_old_edge_edge-silent')), findsNothing);
    expect(find.byKey(const Key('web_mcp_old_edge_edge-new')), findsNothing);
  });

  testWidgets('an invalid tool name is refused', (t) async {
    final cp = _cp(
      web: {
        'inspect': true,
        'mcp': [
          {
            'id': 'code',
            'domains': ['mcp.example.com'],
          },
        ],
      },
    );
    await _pump(t, cp);

    final addTool = find.byKey(const Key('web_mcp_add_tool_code'));
    await _reveal(t, addTool);
    await t.tap(addTool);
    await t.pumpAndSettle();

    await t.enterText(find.byKey(const Key('field_id')), 'bad');
    await t.enterText(find.byKey(const Key('field_names')), 'a*b');
    await t.tap(find.byKey(const Key('dialog_submit')));
    await t.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.text('Names of 1 to 128 characters, * only at the end'), findsOneWidget);
    expect(find.byKey(const Key('web_mcp_tool_code_bad')), findsNothing);
  });

  testWidgets('edge-features error shows unknown notice', (t) async {
    final cp = _cp(
      web: {
        'inspect': true,
        'mcp': [
          {
            'id': 'code',
            'domains': ['mcp.example.com'],
          },
        ],
      },
      edgeFeaturesError: true,
    );
    await _pump(t, cp);

    await _reveal(t, find.byKey(const Key('web_mcp_edges_unknown')));
    expect(find.byKey(const Key('web_mcp_edges_unknown')), findsOneWidget);
  });

  testWidgets('inspection off with no servers disables add button and explains why', (t) async {
    final cp = _cp(web: {'inspect': false});
    await _pump(t, cp);

    final add = find.byKey(const Key('web_add_mcp'));
    await _reveal(t, add);
    expect(t.widget<ButtonStyleButton>(add).onPressed, isNull);
    expect(find.text('Turn on TLS inspection first.'), findsOneWidget);
  });
}
