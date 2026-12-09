import '../api/policy_models.dart';

/// Splits on newlines and commas, trims, drops empty entries.
List<String> parseList(String s) => [
  for (final p in s.split(RegExp(r'[\n,]')))
    if (p.trim().isNotEmpty) p.trim(),
];

/// Parses "443, 8000-8080" into port ranges. Throws [FormatException] on bad input.
List<PortRange> parsePorts(String s) {
  final out = <PortRange>[];
  for (final part in parseList(s)) {
    final m = RegExp(r'^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$').firstMatch(part);
    if (m == null) throw FormatException('invalid port or range "$part"');
    final from = int.parse(m.group(1)!);
    final to = m.group(2) == null ? 0 : int.parse(m.group(2)!);
    if (from < 1 || from > 65535 || to > 65535) throw FormatException('port out of range in "$part"');
    if (to != 0 && to < from) throw FormatException('range "$part" ends before it starts');
    out.add(PortRange(from: from, to: to == from ? 0 : to));
  }
  return out;
}

String formatPorts(List<PortRange> ports) => ports.map((p) => p.toString()).join(', ');

/// Same identifier rule as pkg/pki.ValidID (tenant, device, edge, app IDs).
bool validId(String id) => RegExp(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$').hasMatch(id) && id != '.' && id != '..';

/// Checks a domain pattern like pkg/policy normalizePattern: "example.com" or "*.example.com".
/// Returns null if valid, else the reason.
String? domainError(String pattern) {
  var p = pattern.toLowerCase();
  if (p.endsWith('.')) p = p.substring(0, p.length - 1);
  if (p.startsWith('*.')) p = p.substring(2);
  if (p.isEmpty) return 'empty domain';
  if (p.length > 253) return 'domain longer than 253 characters';
  for (final label in p.split('.')) {
    if (label.isEmpty) return 'empty label in "$p"';
    if (label.length > 63) return 'label longer than 63 characters in "$p"';
    if (!RegExp(r'^[a-z0-9_-]+$').hasMatch(label)) return 'invalid character in "$p"';
    if (label.startsWith('-') || label.endsWith('-')) return "label starts or ends with '-' in \"$p\"";
  }
  return null;
}

/// Checks a prefix ("10.0.0.0/8", "fd00::/8") or a bare address, like pkg/policy parsePrefix.
String? cidrError(String s) {
  final slash = s.indexOf('/');
  final addr = slash < 0 ? s : s.substring(0, slash);
  final isV6 = addr.contains(':');
  try {
    isV6 ? Uri.parseIPv6Address(addr) : Uri.parseIPv4Address(addr);
  } on FormatException {
    return 'invalid address "$addr"';
  }
  if (slash >= 0) {
    final bits = int.tryParse(s.substring(slash + 1));
    if (bits == null || bits < 0 || bits > (isV6 ? 128 : 32)) return 'invalid prefix length in "$s"';
  }
  return null;
}

/// Parsed IPv4 or IPv6 CIDR prefix.
class CidrPrefix {
  const CidrPrefix(this.bytes, this.bits, {required this.isV6});

  final List<int> bytes;
  final int bits;
  final bool isV6;

  /// True for IPv4-mapped IPv6 prefixes (::ffff:0:0/96).
  bool get is4In6 {
    if (!isV6) return false;
    for (var i = 0; i < 10; i++) {
      if (bytes[i] != 0) return false;
    }
    return bytes[10] == 0xff && bytes[11] == 0xff;
  }

  /// Returns this prefix with all host bits zeroed.
  CidrPrefix masked() {
    final out = List<int>.filled(bytes.length, 0);
    final full = bits ~/ 8;
    for (var i = 0; i < full; i++) {
      out[i] = bytes[i];
    }
    final rem = bits % 8;
    if (rem > 0 && full < bytes.length) {
      final mask = (0xff << (8 - rem)) & 0xff;
      out[full] = bytes[full] & mask;
    }
    return CidrPrefix(out, bits, isV6: isV6);
  }

  /// Canonical CIDR notation (RFC 5952 for IPv6).
  String get canonical => '${isV6 ? _formatIPv6(bytes) : bytes.join('.')}/$bits';

  /// Whether [other] lies completely inside this prefix.
  bool contains(CidrPrefix other) {
    if (isV6 != other.isV6 || bits > other.bits) return false;
    final full = bits ~/ 8;
    for (var i = 0; i < full; i++) {
      if (bytes[i] != other.bytes[i]) return false;
    }
    final rem = bits % 8;
    if (rem > 0 && full < bytes.length) {
      final mask = (0xff << (8 - rem)) & 0xff;
      if ((bytes[full] & mask) != (other.bytes[full] & mask)) return false;
    }
    return true;
  }
}

/// Parses a CIDR prefix ("10.0.0.0/8", "fe80::/10"); returns null on invalid input.
CidrPrefix? parseCidr(String s) {
  final slash = s.indexOf('/');
  if (slash <= 0 || s.indexOf('/', slash + 1) >= 0) return null;
  final addr = s.substring(0, slash);
  if (addr.contains('%')) return null;
  final bitsStr = s.substring(slash + 1);
  if (!RegExp(r'^\d+$').hasMatch(bitsStr)) return null;
  final isV6 = addr.contains(':');
  final List<int> bytes;
  try {
    bytes = isV6 ? Uri.parseIPv6Address(addr) : Uri.parseIPv4Address(addr);
  } on FormatException {
    return null;
  }
  final bits = int.tryParse(bitsStr);
  if (bits == null || bits < 0 || bits > (isV6 ? 128 : 32)) return null;
  return CidrPrefix(bytes, bits, isV6: isV6);
}

String _formatIPv6(List<int> b) {
  final g = [for (var i = 0; i < 8; i++) (b[2 * i] << 8) | b[2 * i + 1]];
  var bestStart = -1;
  var bestLen = 0;
  var curStart = -1;
  var curLen = 0;
  for (var i = 0; i < 8; i++) {
    if (g[i] == 0) {
      if (curStart < 0) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return [for (final x in g) x.toRadixString(16)].join(':');
  final left = [for (var i = 0; i < bestStart; i++) g[i].toRadixString(16)].join(':');
  final right = [for (var i = bestStart + bestLen; i < 8; i++) g[i].toRadixString(16)].join(':');
  return '$left::$right';
}

/// Maximum valid 32-bit autonomous system number (ADR-0044).
const maxAsn = 4294967295;

/// Splits comma- or whitespace-separated ISO 3166-1 alpha-2 country codes, upper-cased and deduplicated.
List<String> parseCountries(String s) {
  final out = <String>[];
  for (final part in s.split(RegExp(r'[\s,]+'))) {
    final cc = part.trim().toUpperCase();
    if (cc.isNotEmpty && !out.contains(cc)) out.add(cc);
  }
  return out;
}

/// Checks a two-letter upper-case ISO 3166-1 alpha-2 country code.
String? countryError(String code) {
  if (!RegExp(r'^[A-Z]{2}$').hasMatch(code)) {
    return 'invalid country code "$code" (ISO 3166-1 alpha-2, upper case)';
  }
  return null;
}

/// Parses comma- or whitespace-separated ASN numbers (1..4294967295). Throws [FormatException] on bad input.
List<int> parseAsns(String s) {
  final out = <int>[];
  for (final part in s.split(RegExp(r'[\s,]+'))) {
    final p = part.trim();
    if (p.isEmpty) continue;
    if (!RegExp(r'^\d+$').hasMatch(p)) throw FormatException('invalid ASN "$p"');
    final n = int.tryParse(p);
    if (n == null || n < 1 || n > maxAsn) throw FormatException('ASN "$p" out of range (1..$maxAsn)');
    if (!out.contains(n)) out.add(n);
  }
  return out;
}

/// Checks an autonomous system number (1..4294967295).
String? asnError(int asn) => asn < 1 || asn > maxAsn ? 'ASN must be between 1 and $maxAsn' : null;
