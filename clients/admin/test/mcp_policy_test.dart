import 'package:flutter_test/flutter_test.dart';
import 'package:opensase_admin/src/api/admin_models.dart';

void main() {
  test('WebPolicy preserves raw mcp rules across fromJson, copyWith and toJson', () {
    final json = <String, dynamic>{
      'inspect': true,
      'mcp': [
        {
          'id': 'mcp-1',
          'domains': ['mcp.example.com'],
          'tools': {
            'allow': ['search', 'read_file'],
            'block': ['delete_*'],
          },
          'action': 'allow',
        },
        {
          'id': 'mcp-2',
          'domains': ['other.example.com'],
          'action': 'block',
        },
      ],
    };

    final p = WebPolicy.fromJson(json);
    expect(p.inspect, isTrue);
    expect(p.isEmpty, isFalse);
    expect(p.copyWith(inspect: true).toJson(), equals(json));
  });

  test('WebPolicy with only mcp is not empty', () {
    final p = WebPolicy.fromJson({
      'mcp': [
        {
          'id': 'only-mcp',
          'match': {'method': 'tools/call'},
        },
      ],
    });
    expect(p.isEmpty, isFalse);
    expect(p.toJson(), {
      'mcp': [
        {
          'id': 'only-mcp',
          'match': {'method': 'tools/call'},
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

    final invalidMcp = WebPolicy.fromJson({'inspect': true, 'mcp': 'not-a-list'});
    expect(invalidMcp.mcp, isEmpty);
    expect(invalidMcp.toJson().containsKey('mcp'), isFalse);
  });
}
