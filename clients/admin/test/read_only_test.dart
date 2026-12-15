import 'package:flutter_test/flutter_test.dart';
import 'package:opensase_admin/src/api/admin_models.dart';

void main() {
  test('WebPolicy readOnly round trip', () {
    final json = <String, dynamic>{
      'inspect': true,
      'readOnly': {
        'domains': ['a.example'],
        'categories': ['gambling'],
        'except': ['b.example'],
        'failOpen': true,
      },
    };
    final p = WebPolicy.fromJson(json);
    expect(p.inspect, isTrue);
    expect(p.readOnly.domains, ['a.example']);
    expect(p.readOnly.categories, ['gambling']);
    expect(p.readOnly.exceptDomains, ['b.example']);
    expect(p.readOnly.failOpen, isTrue);
    expect(p.readOnly.isEmpty, isFalse);
    expect(p.isEmpty, isFalse);
    expect(p.toJson(), equals(json));
  });

  test('empty WebPolicy omits readOnly and non-empty readOnly marks WebPolicy non-empty', () {
    final empty = WebPolicy();
    expect(empty.isEmpty, isTrue);
    expect(empty.readOnly.isEmpty, isTrue);
    expect(empty.toJson().containsKey('readOnly'), isFalse);

    final withDomain = WebPolicy(readOnly: ReadOnlyPolicy(domains: ['news.example']));
    expect(withDomain.readOnly.isEmpty, isFalse);
    expect(withDomain.isEmpty, isFalse);
    expect(withDomain.toJson(), {
      'readOnly': {
        'domains': ['news.example'],
      },
    });
  });
}
