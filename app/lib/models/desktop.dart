import 'json_utils.dart';

/// Linux FUSE3 / Windows WinFsp environment status (`crodef_desktop_env_status`).
class DesktopEnvStatus {
  const DesktopEnvStatus({
    required this.os,
    this.fuseSupported = false,
    this.devFuseAvailable = false,
    this.fusermount3Available = false,
    this.fusermount3Path,
    this.winfspSupported = false,
    this.winfspInstalled = false,
    this.winfspVersion,
    this.firewallRuleCommand = '',
  });

  factory DesktopEnvStatus.fromJson(Map<String, dynamic> json) =>
      DesktopEnvStatus(
        os: jsonString(json, 'os'),
        fuseSupported: jsonBool(json, 'fuse_supported'),
        devFuseAvailable: jsonBool(json, 'dev_fuse_available'),
        fusermount3Available: jsonBool(json, 'fusermount3_available'),
        fusermount3Path: jsonStringOrNull(json, 'fusermount3_path'),
        winfspSupported: jsonBool(json, 'winfsp_supported'),
        winfspInstalled: jsonBool(json, 'winfsp_installed'),
        winfspVersion: jsonStringOrNull(json, 'winfsp_version'),
        firewallRuleCommand: jsonString(json, 'firewall_rule_command'),
      );

  final String os;
  final bool fuseSupported;
  final bool devFuseAvailable;
  final bool fusermount3Available;
  final String? fusermount3Path;
  final bool winfspSupported;
  final bool winfspInstalled;
  final String? winfspVersion;
  final String firewallRuleCommand;

  /// `true` when Linux FUSE3 mounts can be created right now.
  bool get fuseReady => fuseSupported && devFuseAvailable && fusermount3Available;
}

/// Builds a WebDAV URL with `Uri.encodeComponent(user):Uri.encodeComponent(pass)@`
/// embedded when both credentials are non-empty.
String? buildWebDavAuthenticatedUrl(
  String? rawUrl,
  String? username,
  String? password,
) {
  if (rawUrl == null || rawUrl.isEmpty) return null;
  if (username == null ||
      username.isEmpty ||
      password == null ||
      password.isEmpty) {
    return rawUrl;
  }
  final encodedAuth =
      '${Uri.encodeComponent(username)}:${Uri.encodeComponent(password)}';
  final schemeEnd = rawUrl.indexOf('://');
  if (schemeEnd < 0) return rawUrl;
  final prefix = rawUrl.substring(0, schemeEnd + 3);
  final rest = rawUrl.substring(schemeEnd + 3);
  final slashIdx = rest.indexOf('/');
  final authority = slashIdx >= 0 ? rest.substring(0, slashIdx) : rest;
  final suffix = slashIdx >= 0 ? rest.substring(slashIdx) : '';
  final atIdx = authority.lastIndexOf('@');
  final hostPort = atIdx >= 0 ? authority.substring(atIdx + 1) : authority;
  if (hostPort.isEmpty) return rawUrl;
  return '$prefix$encodedAuth@$hostPort$suffix';
}

/// Active peer mount (`MountInfo`: desktop FUSE3/WinFsp or Android WebDAV).
class MountInfo {
  const MountInfo({
    required this.deviceId,
    required this.deviceName,
    required this.location,
    required this.mounted,
    this.driveLetter,
    this.mountKind,
    this.webdavUrl,
    this.webdavUsername,
    this.webdavPassword,
  });

  factory MountInfo.fromJson(Map<String, dynamic> json) => MountInfo(
        deviceId: jsonString(json, 'device_id'),
        deviceName: jsonString(json, 'device_name'),
        location: jsonString(json, 'location'),
        mounted: jsonBool(json, 'mounted'),
        driveLetter: jsonStringOrNull(json, 'drive_letter'),
        mountKind: jsonStringOrNull(json, 'mount_kind'),
        webdavUrl: jsonStringOrNull(json, 'webdav_url'),
        webdavUsername: jsonStringOrNull(json, 'webdav_username'),
        webdavPassword: jsonStringOrNull(json, 'webdav_password'),
      );

  final String deviceId;
  final String deviceName;

  /// `~/Crodef/<Device>` on Linux, `\\crodef\<Device>` on Windows, or localhost WebDAV URL on Android.
  final String location;
  final bool mounted;
  final String? driveLetter;
  final String? mountKind;
  final String? webdavUrl;
  final String? webdavUsername;
  final String? webdavPassword;

  /// `true` when this mount uses Android's localhost WebDAV bridge.
  bool get isAndroidWebDav =>
      mountKind == 'android_webdav' ||
      (webdavUrl != null && webdavUrl!.isNotEmpty);

  /// Localhost WebDAV URL with `Uri.encodeComponent(username):Uri.encodeComponent(password)@`
  /// embedded when both credentials are non-empty.
  String? get webdavAuthenticatedUrl =>
      buildWebDavAuthenticatedUrl(webdavUrl, webdavUsername, webdavPassword);
}

/// Persistent Android localhost WebDAV Hub status (`WebDavHubInfo`).
class WebDavHubInfo {
  const WebDavHubInfo({
    this.active = false,
    this.url = 'http://127.0.0.1:22448/',
    this.port = 22448,
    this.authRequired = true,
    this.username,
    this.password,
    this.mountedDevices = const [],
  });

  factory WebDavHubInfo.fromJson(Map<String, dynamic> json) => WebDavHubInfo(
        active: jsonBool(json, 'active'),
        url: jsonString(json, 'url', 'http://127.0.0.1:22448/'),
        port: jsonInt(json, 'port', 22448),
        authRequired: jsonBool(json, 'auth_required', true),
        username: jsonStringOrNull(json, 'username'),
        password: jsonStringOrNull(json, 'password'),
        mountedDevices: jsonStringList(json, 'mounted_devices'),
      );

  final bool active;
  final String url;
  final int port;
  final bool authRequired;
  final String? username;
  final String? password;
  final List<String> mountedDevices;

  /// Hub URL with embedded HTTP Basic credentials when both are non-empty.
  String? get authenticatedUrl =>
      buildWebDavAuthenticatedUrl(url, username, password);
}

/// Sync direction for local folder mirrors (`crodef_sync::MirrorMode`).
enum MirrorMode {
  pullOnly('pull_only', 'Pull Only'),
  twoWay('two_way', 'Two-Way');

  const MirrorMode(this.wire, this.label);

  /// Wire string (`"pull_only"` or `"two_way"`).
  final String wire;

  /// Short UI badge label (`"Pull Only"` or `"Two-Way"`).
  final String label;

  static MirrorMode fromWire(Object? raw) {
    final s = (raw is String ? raw : '').trim().toLowerCase();
    switch (s) {
      case 'two_way':
      case 'two-way':
      case 'twoway':
        return MirrorMode.twoWay;
      default:
        return MirrorMode.pullOnly;
    }
  }
}

/// Mirror configuration payload passed to `crodef_configure_mirror`.
class MirrorConfigInput {
  const MirrorConfigInput({
    required this.deviceId,
    required this.localDir,
    this.remoteShares = const [],
    this.mode = MirrorMode.pullOnly,
    this.maxFileSizeMb = 100,
    this.enabled = true,
    this.autoSyncIntervalSecs = 30,
  });

  final String deviceId;
  final String localDir;
  final List<String> remoteShares;
  final MirrorMode mode;
  final int maxFileSizeMb;
  final bool enabled;
  final int autoSyncIntervalSecs;

  Map<String, dynamic> toJson() => {
        'device_id': deviceId,
        'local_dir': localDir,
        'remote_shares': remoteShares,
        'mode': mode.wire,
        'max_file_size_mb': maxFileSizeMb,
        'enabled': enabled,
        'auto_sync_interval_secs': autoSyncIntervalSecs,
      };
}

/// Mirror state and last sync counters (`crodef_sync::MirrorStatus`).
class MirrorStatus {
  const MirrorStatus({
    required this.deviceId,
    required this.deviceName,
    required this.localDir,
    this.remoteShares = const [],
    this.mode = MirrorMode.pullOnly,
    this.maxFileSizeMb = 100,
    this.enabled = true,
    this.autoSyncIntervalSecs = 30,
    this.syncing = false,
    this.lastSyncUnix,
    this.filesSynced = 0,
    this.bytesSynced = 0,
    this.skippedOversized = 0,
    this.skippedReadonly = 0,
    this.conflicts = 0,
    this.lastError,
    this.touchedLocalPaths = const [],
  });

  factory MirrorStatus.fromJson(Map<String, dynamic> json) => MirrorStatus(
        deviceId: jsonString(json, 'device_id'),
        deviceName: jsonString(json, 'device_name'),
        localDir: jsonString(json, 'local_dir'),
        remoteShares: jsonStringList(json, 'remote_shares'),
        mode: MirrorMode.fromWire(json['mode']),
        maxFileSizeMb: jsonInt(json, 'max_file_size_mb', 100),
        enabled: jsonBool(json, 'enabled', true),
        autoSyncIntervalSecs: jsonInt(json, 'auto_sync_interval_secs', 30),
        syncing: jsonBool(json, 'syncing'),
        lastSyncUnix: jsonIntOrNull(json, 'last_sync_unix'),
        filesSynced: jsonInt(json, 'files_synced'),
        bytesSynced: jsonInt(json, 'bytes_synced'),
        skippedOversized: jsonInt(json, 'skipped_oversized'),
        skippedReadonly: jsonInt(json, 'skipped_readonly'),
        conflicts: jsonInt(json, 'conflicts'),
        lastError: jsonStringOrNull(json, 'last_error'),
        touchedLocalPaths: jsonStringList(json, 'touched_local_paths'),
      );

  final String deviceId;
  final String deviceName;
  final String localDir;
  final List<String> remoteShares;
  final MirrorMode mode;
  final int maxFileSizeMb;
  final bool enabled;
  final int autoSyncIntervalSecs;
  final bool syncing;
  final int? lastSyncUnix;
  final int filesSynced;
  final int bytesSynced;
  final int skippedOversized;
  final int skippedReadonly;
  final int conflicts;
  final String? lastError;
  final List<String> touchedLocalPaths;

  MirrorStatus copyWith({
    String? deviceName,
    String? localDir,
    List<String>? remoteShares,
    MirrorMode? mode,
    int? maxFileSizeMb,
    bool? enabled,
    int? autoSyncIntervalSecs,
    bool? syncing,
    int? lastSyncUnix,
    int? filesSynced,
    int? bytesSynced,
    int? skippedOversized,
    int? skippedReadonly,
    int? conflicts,
    String? lastError,
    bool clearLastError = false,
    List<String>? touchedLocalPaths,
  }) =>
      MirrorStatus(
        deviceId: deviceId,
        deviceName: deviceName ?? this.deviceName,
        localDir: localDir ?? this.localDir,
        remoteShares: remoteShares ?? this.remoteShares,
        mode: mode ?? this.mode,
        maxFileSizeMb: maxFileSizeMb ?? this.maxFileSizeMb,
        enabled: enabled ?? this.enabled,
        autoSyncIntervalSecs:
            autoSyncIntervalSecs ?? this.autoSyncIntervalSecs,
        syncing: syncing ?? this.syncing,
        lastSyncUnix: lastSyncUnix ?? this.lastSyncUnix,
        filesSynced: filesSynced ?? this.filesSynced,
        bytesSynced: bytesSynced ?? this.bytesSynced,
        skippedOversized: skippedOversized ?? this.skippedOversized,
        skippedReadonly: skippedReadonly ?? this.skippedReadonly,
        conflicts: conflicts ?? this.conflicts,
        lastError: clearLastError ? null : (lastError ?? this.lastError),
        touchedLocalPaths: touchedLocalPaths ?? this.touchedLocalPaths,
      );
}

/// Mount options for `crodef_mount_device`.
class MountOptions {
  const MountOptions({
    this.mountpoint,
    this.fsName,
    this.driveLetter,
    this.volumePrefix,
    this.webdavPort,
    this.webdavAuthRequired,
  });

  final String? mountpoint;
  final String? fsName;
  final String? driveLetter;
  final String? volumePrefix;
  final int? webdavPort;
  final bool? webdavAuthRequired;

  bool get isEmpty =>
      mountpoint == null &&
      fsName == null &&
      driveLetter == null &&
      volumePrefix == null &&
      webdavPort == null &&
      webdavAuthRequired == null;

  Map<String, dynamic> toJson() => {
        if (mountpoint != null) 'mountpoint': mountpoint,
        if (fsName != null) 'fs_name': fsName,
        if (driveLetter != null) 'drive_letter': driveLetter,
        if (volumePrefix != null) 'volume_prefix': volumePrefix,
        if (webdavPort != null) 'webdav_port': webdavPort,
        if (webdavAuthRequired != null)
          'webdav_auth_required': webdavAuthRequired,
      };
}

/// Result of `crodef_start_host`.
class HostInfo {
  const HostInfo({
    required this.addr,
    required this.port,
    required this.deviceId,
  });

  factory HostInfo.fromJson(Map<String, dynamic> json) => HostInfo(
        addr: jsonString(json, 'addr'),
        port: jsonInt(json, 'port'),
        deviceId: jsonString(json, 'device_id'),
      );

  final String addr;
  final int port;
  final String deviceId;
}

/// Outbound SFTP client connection state (`ClientConnInfo`).
class ClientConnection {
  const ClientConnection({
    required this.deviceId,
    required this.state,
    this.activeAddr,
  });

  factory ClientConnection.fromJson(Map<String, dynamic> json) =>
      ClientConnection(
        deviceId: jsonString(json, 'device_id'),
        state: jsonString(json, 'state'),
        activeAddr: jsonStringOrNull(json, 'active_addr'),
      );

  final String deviceId;

  /// `Connected`, `Connecting`, `Reconnecting`, `Disconnected`, ...
  final String state;
  final String? activeAddr;

  bool get isConnected => state.toLowerCase() == 'connected';
}

/// Active incoming authenticated peer session (`ActiveSessionInfo`).
class ActiveSession {
  const ActiveSession({
    required this.deviceId,
    this.deviceName = '',
    this.remoteAddr = '',
    this.connectedAtUnix = 0,
    this.bytesRead = 0,
    this.bytesWritten = 0,
  });

  factory ActiveSession.fromJson(Map<String, dynamic> json) => ActiveSession(
        deviceId: jsonString(json, 'device_id'),
        deviceName: jsonString(json, 'device_name'),
        remoteAddr: jsonString(json, 'remote_addr'),
        connectedAtUnix: jsonInt(json, 'connected_at_unix'),
        bytesRead: jsonInt(json, 'bytes_read'),
        bytesWritten: jsonInt(json, 'bytes_written'),
      );

  final String deviceId;
  final String deviceName;
  final String remoteAddr;
  final int connectedAtUnix;
  final int bytesRead;
  final int bytesWritten;

  String get displayName => deviceName.isNotEmpty ? deviceName : deviceId;
}

/// Formats a byte count into a human-readable string (e.g. `1.5 MB`).
String formatBytes(int bytes) {
  if (bytes < 0) return '0 B';
  if (bytes < 1024) return '$bytes B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  var value = bytes / 1024;
  var unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex++;
  }
  final formatted =
      value >= 10 ? value.toStringAsFixed(0) : value.toStringAsFixed(1);
  return '$formatted ${units[unitIndex]}';
}

/// Remote VFS node kind.
enum VfsNodeKind { file, directory, symlink }

/// Remote file metadata (`VfsMetadata`).
class VfsMetadata {
  const VfsMetadata({
    required this.kind,
    required this.size,
    required this.permissions,
    required this.modifiedUnix,
    this.accessedUnix,
    this.createdUnix,
    this.readonly = false,
  });

  factory VfsMetadata.fromJson(Map<String, dynamic> json) => VfsMetadata(
        kind: switch (jsonString(json, 'kind')) {
          'directory' => VfsNodeKind.directory,
          'symlink' => VfsNodeKind.symlink,
          _ => VfsNodeKind.file,
        },
        size: jsonInt(json, 'size'),
        permissions: jsonInt(json, 'permissions'),
        modifiedUnix: jsonInt(json, 'modified_unix'),
        accessedUnix: jsonIntOrNull(json, 'accessed_unix'),
        createdUnix: jsonIntOrNull(json, 'created_unix'),
        readonly: jsonBool(json, 'readonly'),
      );

  final VfsNodeKind kind;
  final int size;
  final int permissions;
  final int modifiedUnix;
  final int? accessedUnix;
  final int? createdUnix;
  final bool readonly;
}

/// Remote directory entry (`VfsDirEntry`).
class VfsDirEntry {
  const VfsDirEntry({required this.name, required this.metadata});

  factory VfsDirEntry.fromJson(Map<String, dynamic> json) => VfsDirEntry(
        name: jsonString(json, 'name'),
        metadata: VfsMetadata.fromJson(asJsonMap(json['metadata'])),
      );

  final String name;
  final VfsMetadata metadata;
}
