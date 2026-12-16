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

/// Active desktop mount (`MountInfo`).
class MountInfo {
  const MountInfo({
    required this.deviceId,
    required this.deviceName,
    required this.location,
    required this.mounted,
    this.driveLetter,
  });

  factory MountInfo.fromJson(Map<String, dynamic> json) => MountInfo(
        deviceId: jsonString(json, 'device_id'),
        deviceName: jsonString(json, 'device_name'),
        location: jsonString(json, 'location'),
        mounted: jsonBool(json, 'mounted'),
        driveLetter: jsonStringOrNull(json, 'drive_letter'),
      );

  final String deviceId;
  final String deviceName;

  /// `~/Crodef/<Device>` on Linux or `\\crodef\<Device>` on Windows.
  final String location;
  final bool mounted;
  final String? driveLetter;
}

/// Desktop mount options for `crodef_mount_device`.
class MountOptions {
  const MountOptions({
    this.mountpoint,
    this.fsName,
    this.driveLetter,
    this.volumePrefix,
  });

  final String? mountpoint;
  final String? fsName;
  final String? driveLetter;
  final String? volumePrefix;

  bool get isEmpty =>
      mountpoint == null &&
      fsName == null &&
      driveLetter == null &&
      volumePrefix == null;

  Map<String, dynamic> toJson() => {
        if (mountpoint != null) 'mountpoint': mountpoint,
        if (fsName != null) 'fs_name': fsName,
        if (driveLetter != null) 'drive_letter': driveLetter,
        if (volumePrefix != null) 'volume_prefix': volumePrefix,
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
