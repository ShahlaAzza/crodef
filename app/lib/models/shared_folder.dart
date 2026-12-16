import 'access_level.dart';
import 'json_utils.dart';

/// Kind of storage backing a shared folder.
enum ShareBackendKind { posixPath, androidSaf }

/// Backend of a shared folder: `{"posix_path":"/x"}` or `{"android_saf":{"tree_uri":"content://..."}}`.
class ShareBackend {
  const ShareBackend.posix(String this.path)
      : kind = ShareBackendKind.posixPath,
        treeUri = null;

  const ShareBackend.saf(String this.treeUri)
      : kind = ShareBackendKind.androidSaf,
        path = null;

  factory ShareBackend.fromJson(Object? raw) {
    final m = asJsonMap(raw);
    if (m.containsKey('posix_path')) {
      return ShareBackend.posix(m['posix_path']?.toString() ?? '');
    }
    if (m.containsKey('android_saf')) {
      final saf = asJsonMap(m['android_saf']);
      return ShareBackend.saf(jsonString(saf, 'tree_uri'));
    }
    throw FormatException('Unknown share backend: $raw');
  }

  final ShareBackendKind kind;
  final String? path;
  final String? treeUri;

  /// Human-readable location string.
  String get location => path ?? treeUri ?? '';

  Map<String, dynamic> toJson() => switch (kind) {
        ShareBackendKind.posixPath => {'posix_path': path},
        ShareBackendKind.androidSaf => {
            'android_saf': {'tree_uri': treeUri},
          },
      };
}

/// A local folder exposed by this host (`crodef_types::SharedFolder`).
class SharedFolder {
  const SharedFolder({
    required this.id,
    required this.name,
    required this.backend,
    this.defaultAccess = AccessLevel.none,
    this.perDeviceAccess = const {},
    this.enabled = true,
  });

  factory SharedFolder.fromJson(Map<String, dynamic> json) => SharedFolder(
        id: jsonString(json, 'id'),
        name: jsonString(json, 'name'),
        backend: ShareBackend.fromJson(json['backend']),
        defaultAccess: AccessLevel.fromWire(json['default_access']),
        perDeviceAccess: (json['per_device_access'] is Map)
            ? asJsonMap(json['per_device_access'])
                .map((k, v) => MapEntry(k, AccessLevel.fromWire(v)))
            : const {},
        enabled: jsonBool(json, 'enabled', true),
      );

  final String id;

  /// Alias shown to peers as `/<alias>` in their virtual root.
  final String name;
  final ShareBackend backend;
  final AccessLevel defaultAccess;
  final Map<String, AccessLevel> perDeviceAccess;
  final bool enabled;

  /// Effective access for [deviceId] (override > default; disabled => none).
  AccessLevel effectiveAccessFor(String deviceId) {
    if (!enabled) return AccessLevel.none;
    return perDeviceAccess[deviceId] ?? defaultAccess;
  }

  /// JSON accepted by `crodef_add_share` (upsert when [upsert] is true).
  Map<String, dynamic> toAddShareJson({bool upsert = false}) => {
        'id': id,
        'name': name,
        'backend': backend.toJson(),
        'default_access': defaultAccess.wire,
        'per_device_access':
            perDeviceAccess.map((k, v) => MapEntry(k, v.wire)),
        'enabled': enabled,
        'upsert': upsert,
      };

  SharedFolder copyWith({
    String? name,
    AccessLevel? defaultAccess,
    Map<String, AccessLevel>? perDeviceAccess,
    bool? enabled,
  }) =>
      SharedFolder(
        id: id,
        name: name ?? this.name,
        backend: backend,
        defaultAccess: defaultAccess ?? this.defaultAccess,
        perDeviceAccess: perDeviceAccess ?? this.perDeviceAccess,
        enabled: enabled ?? this.enabled,
      );
}

/// A new share request passed to `crodef_add_share`.
class NewShareRequest {
  const NewShareRequest({
    required this.name,
    this.path,
    this.treeUri,
    this.defaultAccess = AccessLevel.none,
  }) : assert(path != null || treeUri != null);

  final String name;
  final String? path;
  final String? treeUri;
  final AccessLevel defaultAccess;

  Map<String, dynamic> toJson() => {
        'name': name,
        if (path != null) 'path': path,
        if (path == null && treeUri != null) 'tree_uri': treeUri,
        'default_access': defaultAccess.wire,
      };
}
