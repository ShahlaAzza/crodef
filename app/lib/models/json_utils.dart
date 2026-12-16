/// Small JSON helpers used by the typed `crodef-ffi` models.
library;

Map<String, dynamic> asJsonMap(Object? raw) {
  if (raw is Map<String, dynamic>) return raw;
  if (raw is Map) {
    return raw.map((k, v) => MapEntry(k.toString(), v));
  }
  throw FormatException('Expected JSON object, got ${raw.runtimeType}');
}

List<Object?> asJsonList(Object? raw) {
  if (raw == null) return const [];
  if (raw is List) return raw.cast<Object?>();
  throw FormatException('Expected JSON array, got ${raw.runtimeType}');
}

String jsonString(Map<String, dynamic> m, String key, [String fallback = '']) {
  final v = m[key];
  if (v == null) return fallback;
  return v is String ? v : v.toString();
}

String? jsonStringOrNull(Map<String, dynamic> m, String key) {
  final v = m[key];
  if (v == null) return null;
  return v is String ? v : v.toString();
}

int jsonInt(Map<String, dynamic> m, String key, [int fallback = 0]) {
  final v = m[key];
  if (v is int) return v;
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? fallback;
  return fallback;
}

int? jsonIntOrNull(Map<String, dynamic> m, String key) {
  final v = m[key];
  if (v is int) return v;
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v);
  return null;
}

bool jsonBool(Map<String, dynamic> m, String key, [bool fallback = false]) {
  final v = m[key];
  return v is bool ? v : fallback;
}

List<String> jsonStringList(Map<String, dynamic> m, String key) =>
    asJsonList(m[key]).map((e) => e?.toString() ?? '').toList(growable: false);

List<T> jsonObjectList<T>(
  Map<String, dynamic> m,
  String key,
  T Function(Map<String, dynamic>) parse,
) =>
    asJsonList(m[key]).map((e) => parse(asJsonMap(e))).toList(growable: false);
