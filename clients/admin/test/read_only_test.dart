import 'package:flutter_test/flutter_test.dart';
import 'package:opensase_admin/src/api/admin_models.dart';

void main() {
  test('WebPolicy read-only outcome round trip', () {
    final json = <String, dynamic>{
      'inspect': true,
      'rules': [
        {
          'id': 'ro',
          'domains': ['a.example'],
          'action': 'readonly',
        },
      ],
      'categoryRules': [
        {'category': 'gambling', 'action': 'readonly'},
      ],
      'failOpenUninspected': true,
    };
    final p = WebPolicy.fromJson(json);
    expect(p.inspect, isTrue);
    expect(p.rules.single.action, 'readonly');
    expect(p.readOnlyCategories, ['gambling']);
    expect(p.failOpenUninspected, isTrue);
    expect(p.usesReadOnly, isTrue);
    expect(p.isEmpty, isFalse);
    expect(p.toJson(), equals(json));
  });

  test('empty WebPolicy omits the new fields; each one alone marks it non-empty', () {
    final empty = WebPolicy();
    expect(empty.isEmpty, isTrue);
    expect(empty.usesReadOnly, isFalse);
    expect(empty.toJson(), isEmpty);

    final cat = WebPolicy(categoryRules: [CategoryRule(category: 'news')]);
    expect(cat.isEmpty, isFalse);
    expect(cat.usesReadOnly, isTrue);
    expect(cat.toJson(), {
      'categoryRules': [
        {'category': 'news', 'action': 'readonly'},
      ],
    });

    final failOpen = WebPolicy(failOpenUninspected: true);
    expect(failOpen.isEmpty, isFalse);
    expect(failOpen.usesReadOnly, isFalse);
    expect(failOpen.toJson(), {'failOpenUninspected': true});
  });

  test('copyWith keeps and replaces the new fields', () {
    final p = WebPolicy(categoryRules: [CategoryRule(category: 'news')], failOpenUninspected: true);
    final kept = p.copyWith(inspect: true);
    expect(kept.readOnlyCategories, ['news']);
    expect(kept.failOpenUninspected, isTrue);
    final changed = p.copyWith(categoryRules: [], failOpenUninspected: false);
    expect(changed.categoryRules, isEmpty);
    expect(changed.failOpenUninspected, isFalse);
  });
}
