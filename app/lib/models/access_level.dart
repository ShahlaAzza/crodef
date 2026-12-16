/// Per-device / per-share access level (`none`, `read_only`, `read_write`).
enum AccessLevel {
  none('none', 'None'),
  readOnly('read_only', 'ReadOnly'),
  readWrite('read_write', 'ReadWrite');

  const AccessLevel(this.wire, this.label);

  /// Wire value used by `crodef-ffi` JSON and `crodef_set_share_access`.
  final String wire;

  /// Short UI label.
  final String label;

  bool get canRead => this != AccessLevel.none;

  bool get canWrite => this == AccessLevel.readWrite;

  static AccessLevel fromWire(Object? raw) {
    final s = (raw is String ? raw : '').trim().toLowerCase();
    switch (s) {
      case 'ro':
      case 'read':
      case 'read-only':
      case 'read_only':
      case 'readonly':
        return AccessLevel.readOnly;
      case 'rw':
      case 'write':
      case 'read-write':
      case 'read_write':
      case 'readwrite':
        return AccessLevel.readWrite;
      default:
        return AccessLevel.none;
    }
  }
}

/// Operating system reported by a Crodef device (`linux`, `windows`, `android`, `mac_os`).
enum OsType {
  linux('linux', 'Linux'),
  windows('windows', 'Windows'),
  android('android', 'Android'),
  macOs('mac_os', 'macOS'),
  unknown('unknown', 'Unknown');

  const OsType(this.wire, this.label);

  final String wire;
  final String label;

  static OsType fromWire(Object? raw) {
    final s = (raw is String ? raw : '').trim().toLowerCase();
    switch (s) {
      case 'linux':
        return OsType.linux;
      case 'windows':
        return OsType.windows;
      case 'android':
        return OsType.android;
      case 'mac_os':
      case 'macos':
      case 'darwin':
        return OsType.macOs;
      default:
        return OsType.unknown;
    }
  }
}
