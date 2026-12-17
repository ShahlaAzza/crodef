import 'dart:typed_data';

import '../models/models.dart';

/// Initialization config passed (as JSON) to `crodef_init`.
class CrodefInitConfig {
  const CrodefInitConfig({
    this.dataDir,
    this.deviceName,
    this.os,
    this.bindIp,
    this.advertiseIp,
    this.sftpPort,
    this.pairPort,
    this.enableMdns,
    this.autoStartHost,
    this.androidHostBackend,
  });

  final String? dataDir;
  final String? deviceName;
  final OsType? os;
  final String? bindIp;
  final String? advertiseIp;
  final int? sftpPort;
  final int? pairPort;
  final bool? enableMdns;
  final bool? autoStartHost;

  /// `saf` (default) or `all_files`.
  final String? androidHostBackend;

  Map<String, dynamic> toJson() => {
        if (dataDir != null) 'data_dir': dataDir,
        if (deviceName != null) 'device_name': deviceName,
        if (os != null) 'os': os!.wire,
        if (bindIp != null) 'bind_ip': bindIp,
        if (advertiseIp != null) 'advertise_ip': advertiseIp,
        if (sftpPort != null) 'sftp_port': sftpPort,
        if (pairPort != null) 'pair_port': pairPort,
        if (enableMdns != null) 'enable_mdns': enableMdns,
        if (autoStartHost != null) 'auto_start_host': autoStartHost,
        if (androidHostBackend != null)
          'android_host_backend': androidHostBackend,
      };
}

/// Target for `crodef_start_sas_pairing`: listener/responder mode or initiator/connect mode.
class SasTarget {
  const SasTarget._(this._json);

  /// Responder mode: open a pairing listener and wait for a peer.
  const SasTarget.listen() : _json = const {'mode': 'listen'};

  /// Initiator mode towards a manual `IP:Port`.
  factory SasTarget.address(String ip, int port) =>
      SasTarget._({'ip': ip, 'port': port});

  /// Initiator mode towards a discovered peer (`device_id`).
  factory SasTarget.device(String deviceId, {int? port}) =>
      SasTarget._({'device_id': deviceId, 'port': ?port});

  final Map<String, Object?> _json;

  bool get isListen => _json['mode'] == 'listen';

  Map<String, Object?> toJson() => Map.unmodifiable(_json);
}

/// Bytes read from a remote file via `crodef_client_read_at`.
class ClientReadResult {
  const ClientReadResult(this.bytes);

  final Uint8List bytes;

  int get bytesRead => bytes.length;
}

/// Abstract Crodef engine API.
///
/// Implemented by [CrodefFfiBackend] (live `dart:ffi` binding to `libcrodef_ffi`)
/// and by fake backends in widget tests.
abstract class CrodefBackend {
  /// Whether this backend talks to the real native engine.
  bool get isNative;

  // ---- Lifecycle & state ----------------------------------------------------
  Future<CrodefResult<CrodefState>> init([
    CrodefInitConfig config = const CrodefInitConfig(),
  ]);
  Future<CrodefResult<bool>> shutdown();
  Future<CrodefResult<CrodefState>> getState();
  Future<CrodefResult<CrodefState>> setDeviceName(String name);

  // ---- Host & shares --------------------------------------------------------
  Future<CrodefResult<HostInfo>> startHost();
  Future<CrodefResult<bool>> stopHost();

  /// Adds a share from a raw `share_json` payload (see `crodef_add_share`).
  Future<CrodefResult<SharedFolder>> addShareJson(Map<String, dynamic> json);

  Future<CrodefResult<SharedFolder>> addShare(NewShareRequest request) =>
      addShareJson(request.toJson());

  /// Upserts an existing share (alias / access edits).
  Future<CrodefResult<SharedFolder>> updateShare(SharedFolder share) =>
      addShareJson(share.toAddShareJson(upsert: true));

  Future<CrodefResult<bool>> removeShare(String shareId);

  /// Sets the default access (when [deviceId] is `null`) or a per-device override.
  Future<CrodefResult<bool>> setShareAccess(
    String shareId,
    String? deviceId,
    AccessLevel level,
  );

  // ---- Pairing --------------------------------------------------------------
  Future<CrodefResult<PairingQrSession>> startQrPairing({int port = 0});
  Future<CrodefResult<TrustedDevice>> joinQrPairing(String qrUri);
  Future<CrodefResult<PairingSasSession>> startSasPairing(SasTarget target);
  Future<CrodefResult<SasApproveResult>> approveSasPairing(
    String sessionId,
    bool approve,
  );

  // ---- Discovery & trust ----------------------------------------------------
  Future<CrodefResult<List<DiscoveredPeer>>> listDiscoveredPeers();
  Future<CrodefResult<DiscoveredPeer>> injectDiscoveredPeer(
    Map<String, dynamic> peerJson,
  );
  Future<CrodefResult<bool>> removeDiscoveredPeer(String deviceId);
  Future<CrodefResult<List<TrustedDevice>>> listTrustedDevices();
  Future<CrodefResult<bool>> revokeDevice(String deviceId);

  /// Whether this backend exposes an explicit `disconnectPeer` operation.
  bool get supportsDisconnectPeer => false;

  /// Disconnects active incoming peer sessions for [deviceId] without revoking trust.
  /// Returns the number of closed sessions.
  Future<CrodefResult<int>> disconnectPeer(String deviceId) async =>
      const CrodefResult.err(
        CrodefError('ENOSYS', 'disconnectPeer is not supported by this backend'),
      );

  // ---- Desktop mounts -------------------------------------------------------
  Future<CrodefResult<MountInfo>> mountDevice(
    String deviceId, [
    MountOptions? options,
  ]);
  Future<CrodefResult<bool>> unmountDevice(String deviceId);
  Future<CrodefResult<DesktopEnvStatus>> desktopEnvStatus();

  // ---- Local folder mirrors & WebDAV Hub ------------------------------------
  Future<CrodefResult<MirrorStatus>> configureMirror(MirrorConfigInput config);
  Future<CrodefResult<bool>> removeMirror(
    String deviceId, {
    bool deleteLocalFiles = false,
  });
  Future<CrodefResult<MirrorStatus>> syncMirrorNow(String deviceId);
  Future<CrodefResult<List<MirrorStatus>>> listMirrors();
  Future<CrodefResult<WebDavHubInfo>> rotateWebdavPassword();

  // ---- Client FS ------------------------------------------------------------
  Future<CrodefResult<VfsMetadata>> clientStat(String deviceId, String vpath);
  Future<CrodefResult<List<VfsDirEntry>>> clientReaddir(
    String deviceId,
    String vpath,
  );
  Future<CrodefResult<ClientReadResult>> clientReadAt(
    String deviceId,
    String vpath,
    int offset,
    int length,
  );
  Future<CrodefResult<int>> clientWriteAt(
    String deviceId,
    String vpath,
    int offset,
    Uint8List data,
  );
  Future<CrodefResult<bool>> clientCreate(
    String deviceId,
    String vpath, {
    required bool isDir,
  });
  Future<CrodefResult<bool>> clientMkdir(String deviceId, String vpath);
  Future<CrodefResult<bool>> clientRename(
    String deviceId,
    String oldVpath,
    String newVpath,
  );
  Future<CrodefResult<bool>> clientDelete(
    String deviceId,
    String vpath, {
    bool recursive = false,
  });
}
