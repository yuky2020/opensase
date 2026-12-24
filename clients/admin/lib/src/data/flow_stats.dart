import '../api/admin_models.dart';

/// Local filters applied to the loaded records of the Activity screen. Empty string = any.
class FlowFilter {
  const FlowFilter({this.layer = '', this.where = '', this.text = ''});

  final String layer;
  final String where;
  final String text;

  FlowFilter copyWith({String? layer, String? where, String? text}) =>
      FlowFilter(layer: layer ?? this.layer, where: where ?? this.where, text: text ?? this.text);

  bool matches(FlowRecord r) {
    if (layer.isNotEmpty && r.decision.layer != layer) return false;
    if (where.isNotEmpty && r.where != where) return false;
    if (text.isNotEmpty) {
      final q = text.toLowerCase();
      final f = r.flow;
      final hay = [
        f.domain,
        f.dstIp,
        '${f.dstPort}',
        f.app,
        f.protocol,
        r.decision.ruleId,
        r.deviceId,
        if (r.alert != null) ...[r.alert!.signature, r.alert!.category],
      ].join(' ').toLowerCase();
      if (!hay.contains(q)) return false;
    }
    return true;
  }
}

List<FlowRecord> filterFlows(List<FlowRecord> flows, FlowFilter f) => [
  for (final r in flows)
    if (f.matches(r)) r,
];

/// Counts of verdicts per decision layer.
class LayerCounts {
  int allow = 0;
  int block = 0;
  int other = 0;
}

/// Verdict counts by layer, layers in first-seen order.
Map<String, LayerCounts> verdictsByLayer(Iterable<FlowRecord> flows) {
  final out = <String, LayerCounts>{};
  for (final r in flows) {
    final c = out.putIfAbsent(r.decision.layer.isEmpty ? '?' : r.decision.layer, LayerCounts.new);
    switch (r.decision.action) {
      case 'allow':
        c.allow++;
      case 'block':
        c.block++;
      default:
        c.other++;
    }
  }
  return out;
}
