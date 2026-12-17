import 'access_level.dart';
import 'desktop.dart';
import 'device.dart';
import 'json_utils.dart';
import 'pairing.dart';
import 'shared_folder.dart';

/// Full node state snapshot returned by `crodef_init` / `crodef_get_state_json` /
/// `crodef_set_device_name` (`NodeStateSnapshot`).
class CrodefState {
  const CrodefState({
    required this.deviceId,
    required this.fingerprint,
    required this.deviceName,
    required this.os,
    this.initialized = true,
    this.dataDir = '',
    this.bindIp = '0.0.0.0',
    this.sftpPort = 22440,
    this.pairPort = 22441,
    this.hostRunning = false,
    this.hostAddr,
    this.connectedDevices = const [],
    this.shares = const [],
    this.trustedDevices = const [],
    this.discoveredPeers = const [],
    this.activePairing,
    this.pendingSas = const [],
    this.lastPairingOutcome,
    this.clientConnections = const [],
    this.activeSessions = const [],
    this.mounts = const [],
    this.mirrors = const [],
    this.webdavHub,
    this.androidHostBackend = 'saf',
  });

  factory CrodefState.fromJson(Map<String, dynamic> json) => CrodefState(
        initialized: jsonBool(json, 'initialized', true),
        dataDir: jsonString(json, 'data_dir'),
        deviceId: jsonString(json, 'device_id'),
        fingerprint: jsonString(json, 'fingerprint'),
        deviceName: jsonString(json, 'device_name'),
        os: OsType.fromWire(json['os']),
        bindIp: jsonString(json, 'bind_ip', '0.0.0.0'),
        sftpPort: jsonInt(json, 'sftp_port', 22440),
        pairPort: jsonInt(json, 'pair_port', 22441),
        hostRunning: jsonBool(json, 'host_running'),
        hostAddr: jsonStringOrNull(json, 'host_addr'),
        connectedDevices: jsonStringList(json, 'connected_devices'),
        shares: jsonObjectList(json, 'shares', SharedFolder.fromJson),
        trustedDevices:
            jsonObjectList(json, 'trusted_devices', TrustedDevice.fromJson),
        discoveredPeers:
            jsonObjectList(json, 'discovered_peers', DiscoveredPeer.fromJson),
        activePairing: json['active_pairing'] == null
            ? null
            : ActivePairing.fromJson(asJsonMap(json['active_pairing'])),
        pendingSas:
            jsonObjectList(json, 'pending_sas', PendingSasPrompt.fromJson),
        lastPairingOutcome: json['last_pairing_outcome'] == null
            ? null
            : PairingOutcome.fromJson(asJsonMap(json['last_pairing_outcome'])),
        clientConnections: jsonObjectList(
          json,
          'client_connections',
          ClientConnection.fromJson,
        ),
        activeSessions: jsonObjectList(
          json,
          'active_sessions',
          ActiveSession.fromJson,
        ),
        mounts: jsonObjectList(json, 'mounts', MountInfo.fromJson),
        mirrors: jsonObjectList(json, 'mirrors', MirrorStatus.fromJson),
        webdavHub: json['webdav_hub'] == null
            ? null
            : WebDavHubInfo.fromJson(asJsonMap(json['webdav_hub'])),
        androidHostBackend: jsonString(json, 'android_host_backend', 'saf'),
      );

  final bool initialized;
  final String dataDir;
  final String deviceId;
  final String fingerprint;
  final String deviceName;
  final OsType os;
  final String bindIp;
  final int sftpPort;
  final int pairPort;
  final bool hostRunning;
  final String? hostAddr;
  final List<String> connectedDevices;
  final List<SharedFolder> shares;
  final List<TrustedDevice> trustedDevices;
  final List<DiscoveredPeer> discoveredPeers;
  final ActivePairing? activePairing;
  final List<PendingSasPrompt> pendingSas;
  final PairingOutcome? lastPairingOutcome;
  final List<ClientConnection> clientConnections;
  final List<ActiveSession> activeSessions;
  final List<MountInfo> mounts;
  final List<MirrorStatus> mirrors;
  final WebDavHubInfo? webdavHub;

  /// `saf` (default) or `all_files`.
  final String androidHostBackend;

  /// Trusted devices that have not been revoked.
  List<TrustedDevice> get activeTrustedDevices =>
      trustedDevices.where((d) => !d.revoked).toList(growable: false);

  MountInfo? mountFor(String deviceId) {
    for (final m in mounts) {
      if (m.deviceId == deviceId) return m;
    }
    return null;
  }

  MirrorStatus? mirrorFor(String deviceId) {
    for (final m in mirrors) {
      if (m.deviceId == deviceId) return m;
    }
    return null;
  }

  DiscoveredPeer? discoveredPeerFor(String deviceId) {
    for (final p in discoveredPeers) {
      if (p.deviceId == deviceId) return p;
    }
    return null;
  }

  ClientConnection? clientConnectionFor(String deviceId) {
    for (final c in clientConnections) {
      if (c.deviceId == deviceId) return c;
    }
    return null;
  }

  /// A trusted device is "online" when visible on the LAN, connected inbound to our
  /// host, or connected outbound via an SFTP client session.
  bool isDeviceOnline(String deviceId) =>
      discoveredPeerFor(deviceId) != null ||
      connectedDevices.contains(deviceId) ||
      (clientConnectionFor(deviceId)?.isConnected ?? false);

  /// Best-known `IP:port` endpoint for [device].
  String? endpointFor(TrustedDevice device) {
    final peer = discoveredPeerFor(device.id);
    if (peer != null && peer.addrs.isNotEmpty) {
      return _hostPort(peer.addrs.first, peer.sftpPort);
    }
    final conn = clientConnectionFor(device.id);
    if (conn?.activeAddr != null) return conn!.activeAddr;
    if (device.lastAddrs.isNotEmpty) {
      return _hostPort(device.lastAddrs.first, 22440);
    }
    return null;
  }

  static String _hostPort(String ip, int port) =>
      ip.contains(':') ? '[$ip]:$port' : '$ip:$port';

  CrodefState copyWith({
    String? deviceName,
    bool? hostRunning,
    List<SharedFolder>? shares,
    List<TrustedDevice>? trustedDevices,
    List<DiscoveredPeer>? discoveredPeers,
    List<PendingSasPrompt>? pendingSas,
    List<MountInfo>? mounts,
    List<MirrorStatus>? mirrors,
    WebDavHubInfo? webdavHub,
    bool clearWebdavHub = false,
    List<String>? connectedDevices,
    List<ActiveSession>? activeSessions,
    String? androidHostBackend,
    ActivePairing? activePairing,
    bool clearActivePairing = false,
  }) =>
      CrodefState(
        initialized: initialized,
        dataDir: dataDir,
        deviceId: deviceId,
        fingerprint: fingerprint,
        deviceName: deviceName ?? this.deviceName,
        os: os,
        bindIp: bindIp,
        sftpPort: sftpPort,
        pairPort: pairPort,
        hostRunning: hostRunning ?? this.hostRunning,
        hostAddr: hostAddr,
        connectedDevices: connectedDevices ?? this.connectedDevices,
        shares: shares ?? this.shares,
        trustedDevices: trustedDevices ?? this.trustedDevices,
        discoveredPeers: discoveredPeers ?? this.discoveredPeers,
        activePairing:
            clearActivePairing ? null : (activePairing ?? this.activePairing),
        pendingSas: pendingSas ?? this.pendingSas,
        lastPairingOutcome: lastPairingOutcome,
        clientConnections: clientConnections,
        activeSessions: activeSessions ?? this.activeSessions,
        mounts: mounts ?? this.mounts,
        mirrors: mirrors ?? this.mirrors,
        webdavHub: clearWebdavHub ? null : (webdavHub ?? this.webdavHub),
        androidHostBackend: androidHostBackend ?? this.androidHostBackend,
      );
}
