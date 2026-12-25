import 'package:flutter_test/flutter_test.dart';
import 'package:opensase_admin/src/api/admin_models.dart';

void main() {
  test('WebPolicy MCP full round trip', () {
    final json = <String, dynamic>{
      'inspect': true,
      'mcp': [
        {
          'id': 'code',
          'domains': ['mcp.example.com', '*.ai.example'],
          'mode': 'enforce',
          'default': 'allow',
          'pathPrefixes': ['/mcp', '/v1/mcp'],
          'tools': [
            {
              'id': 'read',
              'names': ['get_*', 'read_file'],
              'action': 'allow',
            },
            {
              'id': 'del',
              'names': ['delete_*'],
              'action': 'block',
            },
          ],
        },
        {
          'id': 'other',
          'domains': ['other.example.com'],
          'mode': 'log',
          'default': 'block',
        },
      ],
    };

    final p = WebPolicy.fromJson(json);
    expect(p.inspect, isTrue);
    expect(p.isEmpty, isFalse);
    expect(p.mcp, hasLength(2));

    final first = p.mcp[0];
    expect(first.id, 'code');
    expect(first.domains, ['mcp.example.com', '*.ai.example']);
    expect(first.pathPrefixes, ['/mcp', '/v1/mcp']);
    expect(first.mode, 'enforce');
    expect(first.enforce, isTrue);
    expect(first.defaultAction, 'allow');
    expect(first.tools, hasLength(2));
    expect(first.tools[0].id, 'read');
    expect(first.tools[0].names, ['get_*', 'read_file']);
    expect(first.tools[0].action, 'allow');
    expect(first.tools[1].id, 'del');
    expect(first.tools[1].names, ['delete_*']);
    expect(first.tools[1].action, 'block');

    final second = p.mcp[1];
    expect(second.id, 'other');
    expect(second.enforce, isFalse);
    expect(second.defaultAction, 'block');
    expect(second.pathPrefixes, isEmpty);
    expect(second.tools, isEmpty);

    expect(p.toJson(), equals(json));
    expect(p.copyWith(inspect: true).toJson(), equals(json));
  });

  test('McpServer defaults missing and empty mode and default', () {
    final omitted = McpServer.fromJson({
      'id': 'srv',
      'domains': ['mcp.example.com'],
    });
    expect(omitted.mode, 'log');
    expect(omitted.enforce, isFalse);
    expect(omitted.defaultAction, 'block');
    expect(omitted.pathPrefixes, isEmpty);
    expect(omitted.tools, isEmpty);
    expect(omitted.toJson(), {
      'id': 'srv',
      'domains': ['mcp.example.com'],
      'mode': 'log',
      'default': 'block',
    });

    final empty = McpServer.fromJson({
      'id': 'srv',
      'domains': ['mcp.example.com'],
      'mode': '',
      'default': '',
    });
    expect(empty.mode, 'log');
    expect(empty.defaultAction, 'block');
  });

  test('WebPolicy with only mcp is not empty', () {
    final p = WebPolicy(
      mcp: [
        McpServer(id: 'only-mcp', domains: ['mcp.example.com']),
      ],
    );
    expect(p.isEmpty, isFalse);
    expect(p.toJson(), {
      'mcp': [
        {
          'id': 'only-mcp',
          'domains': ['mcp.example.com'],
          'mode': 'log',
          'default': 'block',
        },
      ],
    });
  });

  test('WebPolicy without mcp omits the mcp key from toJson', () {
    final empty = WebPolicy();
    expect(empty.isEmpty, isTrue);
    expect(empty.toJson().containsKey('mcp'), isFalse);

    final inspectOnly = WebPolicy.fromJson({'inspect': true});
    expect(inspectOnly.mcp, isEmpty);
    expect(inspectOnly.toJson(), {'inspect': true});
    expect(inspectOnly.toJson().containsKey('mcp'), isFalse);
  });

  test('EdgeFeatures.tooOldForMcp', () {
    expect(EdgeFeatures.fromJson({'edgeId': 'e1', 'reporting': true, 'features': <String>[]}).tooOldForMcp, isTrue);
    expect(
      EdgeFeatures.fromJson({
        'edgeId': 'e2',
        'reporting': true,
        'features': ['mcp'],
      }).tooOldForMcp,
      isFalse,
    );
    expect(EdgeFeatures.fromJson({'edgeId': 'e3', 'reporting': false, 'features': <String>[]}).tooOldForMcp, isFalse);
  });
}
