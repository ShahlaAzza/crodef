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
  String? get webdavAuthenticatedUrl {
    final rawUrl = webdavUrl;
    if (rawUrl == null || rawUrl.isEmpty) return null;
    final user = webdavUsername;
    final pass = webdavPassword;
    if (user == null || user.isEmpty || pass == null || pass.isEmpty) {
      return rawUrl;
    }
    final encodedAuth =
        '${Uri.encodeComponent(user)}:${Uri.encodeComponent(pass)}';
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
