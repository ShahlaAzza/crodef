import 'package:crodef/models/models.dart';
import 'package:crodef/services/crodef_backend.dart';
import 'package:crodef/services/platform_bridge.dart';
import 'package:crodef/services/tray_service.dart';
import 'package:flutter/services.dart';
import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

/// In-memory fake [CrodefBackend] for deterministic controller and widget tests.
class FakeCrodefBackend extends CrodefBackend {
  FakeCrodefBackend({
    CrodefState? initialState,
    DesktopEnvStatus? initialDesktopEnv,
  })  : state = initialState ?? defaultState(),
        desktopEnv = initialDesktopEnv ??
            const DesktopEnvStatus(
              os: 'linux',
              fuseSupported: true,
              devFuseAvailable: true,
              fusermount3Available: true,
              fusermount3Path: '/usr/bin/fusermount3',
              winfspSupported: false,
              winfspInstalled: false,
              firewallRuleCommand:
                  'New-NetFirewallRule -DisplayName "Crodef" -Profile Private -Protocol TCP -LocalPort 22440,22441 -Action Allow',
            );

  static CrodefState defaultState() => CrodefState(
        deviceId: 'dev-local-1',
        fingerprint: 'AAAA-BBBB-CCCC-DDDD',
        deviceName: 'MyLaptop',
        os: OsType.linux,
        hostRunning: true,
        hostAddr: '0.0.0.0:22440',
        connectedDevices: const ['dev-phone-1'],
        trustedDevices: const [
          TrustedDevice(
            id: 'dev-phone-1',
            name: 'Pixel-9',
            os: OsType.android,
            fingerprint: '1111-2222-3333-4444',
            lastAddrs: ['192.168.1.44'],
          ),
          TrustedDevice(
            id: 'dev-win-1',
            name: 'Workstation',
            os: OsType.windows,
            fingerprint: '5555-6666-7777-8888',
            lastAddrs: ['192.168.1.88'],
          ),
        ],
        discoveredPeers: const [
          DiscoveredPeer(
            deviceId: 'dev-phone-1',
            name: 'Pixel-9',
            os: OsType.android,
            addrs: ['192.168.1.44'],
            sftpPort: 22440,
            pairPort: 22441,
          ),
          DiscoveredPeer(
            deviceId: 'dev-lan-new',
            name: 'SteamDeck',
            os: OsType.linux,
            addrs: ['192.168.1.99'],
            sftpPort: 22440,
            pairPort: 22441,
          ),
        ],
        shares: const [
          SharedFolder(
            id: 'share-docs',
            name: 'Documents',
            backend: ShareBackend.posix('/home/user/Documents'),
            defaultAccess: AccessLevel.readOnly,
            perDeviceAccess: {'dev-phone-1': AccessLevel.readWrite},
          ),
        ],
      );

  CrodefState state;
  DesktopEnvStatus desktopEnv;

  int initCalls = 0;
  int shutdownCalls = 0;
  int startHostCalls = 0;
  int stopHostCalls = 0;
  final List<String> setDeviceNameCalls = [];
  final List<Map<String, dynamic>> addShareCalls = [];
  final List<(String, String?, AccessLevel)> setShareAccessCalls = [];
  final List<String> removeShareCalls = [];
  int startQrCalls = 0;
  final List<String> joinQrCalls = [];
  final List<SasTarget> startSasCalls = [];
  final List<(String, bool)> approveSasCalls = [];
  final List<String> revokeCalls = [];
  final List<String> disconnectCalls = [];
  final List<String> mountCalls = [];
  final List<(String, MountOptions?)> mountOptionCalls = [];
  final List<String> unmountCalls = [];
  final List<MirrorConfigInput> configureMirrorCalls = [];
  final List<(String, bool)> removeMirrorCalls = [];
  final List<String> syncMirrorNowCalls = [];
  int listMirrorsCalls = 0;
  int rotateWebdavPasswordCalls = 0;
  final Map<String, List<VfsDirEntry>> remoteDirs = {};
  final Map<String, Uint8List> remoteFiles = {};

  int _shareSeq = 1;
  int _sasSeq = 1;
  int _hubPassSeq = 1;
  String hubPassword = 'testpass1234abcd';
  int nextSyncFilesDelta = 2;
  int nextSyncBytesDelta = 2048;
  int nextSyncSkippedOversized = 0;
  int nextSyncSkippedReadonly = 0;
  int nextSyncConflicts = 0;
  String nextSasCode = '482910';

  @override
  bool get isNative => false;

  @override
  Future<CrodefResult<CrodefState>> init([
    CrodefInitConfig config = const CrodefInitConfig(),
  ]) async {
    initCalls++;
    return CrodefResult.ok(state);
  }

  @override
  Future<CrodefResult<bool>> shutdown() async {
    shutdownCalls++;
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<CrodefState>> getState() async => CrodefResult.ok(state);

  @override
  Future<CrodefResult<CrodefState>> setDeviceName(String name) async {
    setDeviceNameCalls.add(name);
    state = state.copyWith(deviceName: name);
    return CrodefResult.ok(state);
  }

  @override
  Future<CrodefResult<HostInfo>> startHost() async {
    startHostCalls++;
    state = state.copyWith(hostRunning: true);
    return CrodefResult.ok(
      HostInfo(addr: '0.0.0.0:22440', port: 22440, deviceId: state.deviceId),
    );
  }

  @override
  Future<CrodefResult<bool>> stopHost() async {
    stopHostCalls++;
    state = state.copyWith(hostRunning: false);
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<SharedFolder>> addShareJson(
    Map<String, dynamic> json,
  ) async {
    addShareCalls.add(json);
    final shares = List<SharedFolder>.from(state.shares);
    final existingId = json['id'] as String?;
    final upsert = json['upsert'] == true;
    final idx = existingId == null
        ? -1
        : shares.indexWhere((s) => s.id == existingId);
    final ShareBackend backend;
    if (json['backend'] != null) {
      backend = ShareBackend.fromJson(json['backend']);
    } else if (json['path'] != null) {
      backend = ShareBackend.posix(json['path'] as String);
    } else {
      backend = ShareBackend.saf(json['tree_uri'] as String);
    }
    final perDevice = <String, AccessLevel>{};
    if (json['per_device_access'] is Map) {
      (json['per_device_access'] as Map).forEach((k, v) {
        perDevice[k.toString()] = AccessLevel.fromWire(v);
      });
    }
    final folder = SharedFolder(
      id: (existingId != null && existingId.isNotEmpty)
          ? existingId
          : 'share-${_shareSeq++}',
      name: json['name'] as String,
      backend: backend,
      defaultAccess: AccessLevel.fromWire(json['default_access']),
      perDeviceAccess: perDevice,
      enabled: json['enabled'] as bool? ?? true,
    );
    if (upsert && idx >= 0) {
      shares[idx] = folder;
    } else {
      shares.add(folder);
    }
    state = state.copyWith(shares: shares);
    return CrodefResult.ok(folder);
  }

  @override
  Future<CrodefResult<bool>> removeShare(String shareId) async {
    removeShareCalls.add(shareId);
    state = state.copyWith(
      shares: state.shares.where((s) => s.id != shareId).toList(),
    );
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<bool>> setShareAccess(
    String shareId,
    String? deviceId,
    AccessLevel level,
  ) async {
    setShareAccessCalls.add((shareId, deviceId, level));
    final shares = [
      for (final s in state.shares)
        if (s.id != shareId)
          s
        else if (deviceId == null)
          s.copyWith(defaultAccess: level)
        else
          s.copyWith(
            perDeviceAccess: {...s.perDeviceAccess, deviceId: level},
          ),
    ];
    state = state.copyWith(shares: shares);
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<PairingQrSession>> startQrPairing({int port = 0}) async {
    startQrCalls++;
    final exp = DateTime.now().millisecondsSinceEpoch ~/ 1000 + 120;
    const uri =
        'crodef://pair?v=1&ip=192.168.1.10&port=22441&fp=AAAA-BBBB-CCCC-DDDD&tok=deadbeef&name=MyLaptop';
    return CrodefResult.ok(
      PairingQrSession(
        sessionId: 'pair_1',
        qrUri: uri,
        port: port == 0 ? 22441 : port,
        expiresAtUnix: exp,
        fingerprint: state.fingerprint,
      ),
    );
  }

  @override
  Future<CrodefResult<TrustedDevice>> joinQrPairing(String qrUri) async {
    joinQrCalls.add(qrUri);
    final preview = PairingUriPreview.tryParse(qrUri);
    if (preview == null) {
      return const CrodefResult.err(CrodefError('EINVAL', 'Invalid QR URI'));
    }
    final dev = TrustedDevice(
      id: 'dev-qr-joined',
      name: preview.deviceName,
      os: preview.os ?? OsType.linux,
      fingerprint: preview.fingerprint,
      lastAddrs: [preview.ip],
    );
    state = state.copyWith(trustedDevices: [...state.trustedDevices, dev]);
    return CrodefResult.ok(dev);
  }

  @override
  Future<CrodefResult<PairingSasSession>> startSasPairing(
    SasTarget target,
  ) async {
    startSasCalls.add(target);
    final sid = 'sas_${_sasSeq++}';
    if (target.isListen) {
      return CrodefResult.ok(
        PairingSasSession(
          sessionId: sid,
          mode: 'listen',
          status: 'listening',
          port: 22441,
        ),
      );
    }
    final prompt = PendingSasPrompt(
      sessionId: sid,
      sasCode: nextSasCode,
      peerDeviceId: 'dev-lan-new',
      peerName: 'SteamDeck',
      peerOs: OsType.linux,
      peerFingerprint: '9999-8888-7777-6666',
      role: 'initiator',
    );
    state = state.copyWith(pendingSas: [prompt]);
    return CrodefResult.ok(
      PairingSasSession(
        sessionId: sid,
        mode: 'connect',
        status: 'awaiting_approval',
        port: 22441,
        prompt: prompt,
      ),
    );
  }

  @override
  Future<CrodefResult<SasApproveResult>> approveSasPairing(
    String sessionId,
    bool approve,
  ) async {
    approveSasCalls.add((sessionId, approve));
    final prompt = state.pendingSas
        .where((p) => p.sessionId == sessionId)
        .firstOrNull;
    final remaining =
        state.pendingSas.where((p) => p.sessionId != sessionId).toList();
    var trusted = state.trustedDevices;
    if (approve && prompt != null) {
      trusted = [
        ...trusted,
        TrustedDevice(
          id: prompt.peerDeviceId,
          name: prompt.peerName,
          os: prompt.peerOs,
          fingerprint: prompt.peerFingerprint,
        ),
      ];
    }
    state = state.copyWith(pendingSas: remaining, trustedDevices: trusted);
    return CrodefResult.ok(
      SasApproveResult(sessionId: sessionId, approved: approve),
    );
  }

  @override
  Future<CrodefResult<List<DiscoveredPeer>>> listDiscoveredPeers() async =>
      CrodefResult.ok(state.discoveredPeers);

  @override
  Future<CrodefResult<DiscoveredPeer>> injectDiscoveredPeer(
    Map<String, dynamic> peerJson,
  ) async {
    final peer = DiscoveredPeer.fromJson(peerJson);
    state = state.copyWith(discoveredPeers: [...state.discoveredPeers, peer]);
    return CrodefResult.ok(peer);
  }

  @override
  Future<CrodefResult<bool>> removeDiscoveredPeer(String deviceId) async {
    state = state.copyWith(
      discoveredPeers:
          state.discoveredPeers.where((p) => p.deviceId != deviceId).toList(),
    );
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<List<TrustedDevice>>> listTrustedDevices() async =>
      CrodefResult.ok(state.trustedDevices);

  @override
  Future<CrodefResult<bool>> revokeDevice(String deviceId) async {
    revokeCalls.add(deviceId);
    final nextMounts = state.mounts.where((m) => m.deviceId != deviceId).toList();
    final nextMirrors = state.mirrors.where((m) => m.deviceId != deviceId).toList();
    final hub = state.webdavHub;
    final nextHubDevices =
        (hub?.mountedDevices ?? const <String>[]).where((id) => id != deviceId).toList();
    state = state.copyWith(
      trustedDevices: [
        for (final d in state.trustedDevices)
          d.id == deviceId ? d.copyWith(revoked: true) : d,
      ],
      mounts: nextMounts,
      mirrors: nextMirrors,
      webdavHub: hub == null
          ? null
          : WebDavHubInfo(
              active: nextHubDevices.isNotEmpty,
              url: hub.url,
              port: hub.port,
              authRequired: hub.authRequired,
              username: hub.username,
              password: hub.password,
              mountedDevices: nextHubDevices,
            ),
      activeSessions:
          state.activeSessions.where((s) => s.deviceId != deviceId).toList(),
    );
    return const CrodefResult.ok(true);
  }

  @override
  bool get supportsDisconnectPeer => true;

  @override
  Future<CrodefResult<int>> disconnectPeer(String deviceId) async {
    disconnectCalls.add(deviceId);
    final before = state.activeSessions.length;
    final remaining =
        state.activeSessions.where((s) => s.deviceId != deviceId).toList();
    state = state.copyWith(activeSessions: remaining);
    return CrodefResult.ok(before - remaining.length);
  }

  @override
  Future<CrodefResult<MountInfo>> mountDevice(
    String deviceId, [
    MountOptions? options,
  ]) async {
    mountCalls.add(deviceId);
    mountOptionCalls.add((deviceId, options));
    final dev = state.trustedDevices.firstWhere((d) => d.id == deviceId);
    final isAndroidMount = state.os == OsType.android ||
        options?.webdavAuthRequired != null ||
        options?.webdavPort != null;
    final MountInfo info;
    if (isAndroidMount) {
      final port = (options?.webdavPort != null && options!.webdavPort! > 0)
          ? options.webdavPort!
          : 22448;
      final hubUrl = 'http://127.0.0.1:$port/';
      final folder = Uri.encodeComponent(sanitizeMountName(dev.name));
      final url = '$hubUrl$folder/';
      final authRequired = options?.webdavAuthRequired ?? true;
      final user = authRequired ? 'crodef' : null;
      final pass = authRequired ? hubPassword : null;
      info = MountInfo(
        deviceId: deviceId,
        deviceName: dev.name,
        location: url,
        mounted: true,
        mountKind: 'android_webdav',
        webdavUrl: url,
        webdavUsername: user,
        webdavPassword: pass,
      );
      final mountedIds = [
        ...(state.webdavHub?.mountedDevices ?? const <String>[])
            .where((id) => id != deviceId),
        deviceId,
      ];
      state = state.copyWith(
        mounts: [
          ...state.mounts.where((m) => m.deviceId != deviceId),
          info,
        ],
        webdavHub: WebDavHubInfo(
          active: true,
          url: hubUrl,
          port: port,
          authRequired: authRequired,
          username: user,
          password: pass,
          mountedDevices: mountedIds,
        ),
      );
      return CrodefResult.ok(info);
    } else {
      info = MountInfo(
        deviceId: deviceId,
        deviceName: dev.name,
        location: '/home/user/Crodef/${dev.name}',
        mounted: true,
        mountKind: 'fuse3',
      );
    }
    state = state.copyWith(
      mounts: [
        ...state.mounts.where((m) => m.deviceId != deviceId),
        info,
      ],
    );
    return CrodefResult.ok(info);
  }

  @override
  Future<CrodefResult<bool>> unmountDevice(String deviceId) async {
    unmountCalls.add(deviceId);
    final hub = state.webdavHub;
    final nextHubDevices =
        (hub?.mountedDevices ?? const <String>[]).where((id) => id != deviceId).toList();
    state = state.copyWith(
      mounts: state.mounts.where((m) => m.deviceId != deviceId).toList(),
      webdavHub: hub == null
          ? null
          : WebDavHubInfo(
              active: nextHubDevices.isNotEmpty,
              url: hub.url,
              port: hub.port,
              authRequired: hub.authRequired,
              username: hub.username,
              password: hub.password,
              mountedDevices: nextHubDevices,
            ),
    );
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<DesktopEnvStatus>> desktopEnvStatus() async =>
      CrodefResult.ok(desktopEnv);

  @override
  Future<CrodefResult<MirrorStatus>> configureMirror(
    MirrorConfigInput config,
  ) async {
    configureMirrorCalls.add(config);
    final dev = state.trustedDevices.firstWhere((d) => d.id == config.deviceId);
    final prev = state.mirrorFor(config.deviceId);
    final status = MirrorStatus(
      deviceId: config.deviceId,
      deviceName: dev.name,
      localDir: config.localDir,
      remoteShares: config.remoteShares,
      mode: config.mode,
      maxFileSizeMb: config.maxFileSizeMb,
      enabled: config.enabled,
      autoSyncIntervalSecs: config.autoSyncIntervalSecs,
      lastSyncUnix: prev?.lastSyncUnix,
      filesSynced: prev?.filesSynced ?? 0,
      bytesSynced: prev?.bytesSynced ?? 0,
      skippedOversized: prev?.skippedOversized ?? 0,
      skippedReadonly: prev?.skippedReadonly ?? 0,
      conflicts: prev?.conflicts ?? 0,
      touchedLocalPaths: prev?.touchedLocalPaths ?? const [],
    );
    state = state.copyWith(
      mirrors: [
        ...state.mirrors.where((m) => m.deviceId != config.deviceId),
        status,
      ],
    );
    return CrodefResult.ok(status);
  }

  @override
  Future<CrodefResult<bool>> removeMirror(
    String deviceId, {
    bool deleteLocalFiles = false,
  }) async {
    removeMirrorCalls.add((deviceId, deleteLocalFiles));
    state = state.copyWith(
      mirrors: state.mirrors.where((m) => m.deviceId != deviceId).toList(),
    );
    return const CrodefResult.ok(true);
  }

  @override
  Future<CrodefResult<MirrorStatus>> syncMirrorNow(String deviceId) async {
    syncMirrorNowCalls.add(deviceId);
    final existing = state.mirrorFor(deviceId);
    if (existing == null) {
      return const CrodefResult.err(
        CrodefError('ENOENT', 'Mirror not configured'),
      );
    }
    final touched = ['${existing.localDir}/notes.txt'];
    final updated = existing.copyWith(
      lastSyncUnix: 1700001000,
      filesSynced: existing.filesSynced + nextSyncFilesDelta,
      bytesSynced: existing.bytesSynced + nextSyncBytesDelta,
      skippedOversized: existing.skippedOversized + nextSyncSkippedOversized,
      skippedReadonly: existing.skippedReadonly + nextSyncSkippedReadonly,
      conflicts: existing.conflicts + nextSyncConflicts,
      clearLastError: true,
      touchedLocalPaths: touched,
    );
    state = state.copyWith(
      mirrors: [
        ...state.mirrors.where((m) => m.deviceId != deviceId),
        updated,
      ],
    );
    return CrodefResult.ok(updated);
  }

  @override
  Future<CrodefResult<List<MirrorStatus>>> listMirrors() async {
    listMirrorsCalls++;
    return CrodefResult.ok(state.mirrors);
  }

  @override
  Future<CrodefResult<WebDavHubInfo>> rotateWebdavPassword() async {
    rotateWebdavPasswordCalls++;
    hubPassword = 'rotatedpass_${_hubPassSeq++}';
    final prev = state.webdavHub;
    final port = prev?.port ?? 22448;
    final authRequired = prev?.authRequired ?? true;
    final hub = WebDavHubInfo(
      active: prev?.active ?? false,
      url: prev?.url ?? 'http://127.0.0.1:$port/',
      port: port,
      authRequired: authRequired,
      username: authRequired ? 'crodef' : null,
      password: authRequired ? hubPassword : null,
      mountedDevices: prev?.mountedDevices ?? const [],
    );
    final updatedMounts = [
      for (final m in state.mounts)
        m.isAndroidWebDav && authRequired
            ? MountInfo(
                deviceId: m.deviceId,
                deviceName: m.deviceName,
                location: m.location,
                mounted: m.mounted,
                driveLetter: m.driveLetter,
                mountKind: m.mountKind,
                webdavUrl: m.webdavUrl,
                webdavUsername: 'crodef',
                webdavPassword: hubPassword,
              )
            : m,
    ];
    state = state.copyWith(webdavHub: hub, mounts: updatedMounts);
    return CrodefResult.ok(hub);
  }

  @override
  Future<CrodefResult<VfsMetadata>> clientStat(
    String deviceId,
    String vpath,
  ) async {
    final fileBytes = remoteFiles[vpath];
    if (fileBytes != null) {
      return CrodefResult.ok(
        VfsMetadata(
          kind: VfsNodeKind.file,
          size: fileBytes.length,
          permissions: 0x1a4,
          modifiedUnix: 1700000000,
        ),
      );
    }
    return const CrodefResult.ok(
      VfsMetadata(
        kind: VfsNodeKind.directory,
        size: 0,
        permissions: 0x1ed,
        modifiedUnix: 0,
      ),
    );
  }

  @override
  Future<CrodefResult<List<VfsDirEntry>>> clientReaddir(
    String deviceId,
    String vpath,
  ) async =>
      CrodefResult.ok(remoteDirs[vpath] ?? const []);

  @override
  Future<CrodefResult<ClientReadResult>> clientReadAt(
    String deviceId,
    String vpath,
    int offset,
    int length,
  ) async {
    final data = remoteFiles[vpath];
    if (data == null || offset >= data.length) {
      return CrodefResult.ok(ClientReadResult(Uint8List(0)));
    }
    final end = (offset + length) > data.length ? data.length : offset + length;
    return CrodefResult.ok(
      ClientReadResult(Uint8List.sublistView(data, offset, end)),
    );
  }

  @override
  Future<CrodefResult<int>> clientWriteAt(
    String deviceId,
    String vpath,
    int offset,
    Uint8List data,
  ) async =>
      CrodefResult.ok(data.length);

  @override
  Future<CrodefResult<bool>> clientCreate(
    String deviceId,
    String vpath, {
    required bool isDir,
  }) async =>
      const CrodefResult.ok(true);

  @override
  Future<CrodefResult<bool>> clientMkdir(String deviceId, String vpath) async =>
      const CrodefResult.ok(true);

  @override
  Future<CrodefResult<bool>> clientRename(
    String deviceId,
    String oldVpath,
    String newVpath,
  ) async =>
      const CrodefResult.ok(true);

  @override
  Future<CrodefResult<bool>> clientDelete(
    String deviceId,
    String vpath, {
    bool recursive = false,
  }) async =>
      const CrodefResult.ok(true);
}

/// Configurable fake [PlatformBridge] simulating Linux, Windows, or Android.
class FakePlatformBridge extends PlatformBridge {
  FakePlatformBridge({
    this.simulatedPlatform = CrodefPlatform.linux,
    this.pickedFolder = const PickedFolder(
      displayName: 'Photos',
      path: '/home/user/Photos',
    ),
    this.allFilesAccess = false,
    this.backgroundServiceSupported = true,
    this.backgroundServiceEnabled = false,
    bool? backgroundServiceActive,
    this.androidOnlyShowMounted = true,
    this.androidWebdavAuthRequired = true,
    this.pinShortcutResult = true,
  }) : backgroundServiceActive =
            backgroundServiceActive ?? backgroundServiceEnabled;

  final CrodefPlatform simulatedPlatform;
  PickedFolder? pickedFolder;
  bool allFilesAccess;
  bool backgroundServiceSupported;
  bool backgroundServiceEnabled;
  bool backgroundServiceActive;
  bool androidOnlyShowMounted;
  bool androidWebdavAuthRequired;
  bool pinShortcutResult;
  final List<bool> setBackgroundServiceCalls = [];
  int restartBackgroundServiceCalls = 0;
  int stopBackgroundServiceCalls = 0;
  final List<String> openedTargets = [];
  final List<String> openedLocalFiles = [];
  int startHostServiceCalls = 0;
  int? lastIdleTimeoutMs;
  int stopHostServiceCalls = 0;
  int requestAllFilesCalls = 0;
  int firewallLaunchCalls = 0;
  final List<int> notifyMountsChangedCalls = [];
  int getAndroidMountPrefsCalls = 0;
  final List<(bool?, bool?)> setAndroidMountPrefsCalls = [];
  final List<(String, String)> pinDeviceShortcutCalls = [];
  String defaultMirrorRoot = '/storage/emulated/0/Crodef';
  int getDefaultMirrorRootCalls = 0;
  final List<String> openedLocalMirrorFolders = [];
  final List<List<String>> scanLocalMirrorCalls = [];

  @override
  CrodefPlatform get platform => simulatedPlatform;

  @override
  String get fileManagerName => switch (simulatedPlatform) {
        CrodefPlatform.android => 'System Files',
        CrodefPlatform.windows => 'Explorer',
        _ => 'Files',
      };

  @override
  String get mountRoot => switch (simulatedPlatform) {
        CrodefPlatform.android => 'dev.crodef.app.documents',
        CrodefPlatform.windows => r'\\crodef',
        _ => '/home/user/Crodef',
      };

  @override
  String mountLocationFor(String deviceName) => switch (simulatedPlatform) {
        CrodefPlatform.android => 'System Files › $deviceName',
        CrodefPlatform.windows => '$mountRoot\\$deviceName',
        _ => '$mountRoot/$deviceName',
      };

  @override
  Future<PickedFolder?> pickFolder() async => pickedFolder;

  @override
  Future<bool> hasAllFilesAccess() async => allFilesAccess;

  @override
  Future<bool> requestAllFilesAccess() async {
    requestAllFilesCalls++;
    allFilesAccess = true;
    return true;
  }

  @override
  Future<bool> openDeviceFiles({
    required String deviceId,
    required String deviceName,
    String? mountLocation,
  }) async {
    openedTargets.add(mountLocation ?? mountLocationFor(deviceName));
    return true;
  }

  @override
  Future<bool> openMountRoot() async {
    openedTargets.add(mountRoot);
    return true;
  }

  @override
  Future<bool> openLocalFile(String filePath) async {
    openedLocalFiles.add(filePath);
    return true;
  }

  @override
  Future<bool> startHostService({int idleTimeoutMs = 0}) async {
    startHostServiceCalls++;
    lastIdleTimeoutMs = idleTimeoutMs;
    return true;
  }

  @override
  Future<bool> stopHostService() async {
    stopHostServiceCalls++;
    return true;
  }

  @override
  Future<bool> startDiscovery() async => true;

  @override
  Future<bool> stopDiscovery() async => true;

  @override
  Future<bool> notifyMountsChanged(int mountedCount) async {
    notifyMountsChangedCalls.add(mountedCount);
    return true;
  }

  @override
  Future<AndroidMountPrefs> getAndroidMountPrefs() async {
    getAndroidMountPrefsCalls++;
    return AndroidMountPrefs(
      onlyShowMounted: androidOnlyShowMounted,
      webdavAuthRequired: androidWebdavAuthRequired,
    );
  }

  @override
  Future<AndroidMountPrefs> setAndroidMountPrefs({
    bool? onlyShowMounted,
    bool? webdavAuthRequired,
  }) async {
    setAndroidMountPrefsCalls.add((onlyShowMounted, webdavAuthRequired));
    if (onlyShowMounted != null) {
      androidOnlyShowMounted = onlyShowMounted;
    }
    if (webdavAuthRequired != null) {
      androidWebdavAuthRequired = webdavAuthRequired;
    }
    return AndroidMountPrefs(
      onlyShowMounted: androidOnlyShowMounted,
      webdavAuthRequired: androidWebdavAuthRequired,
    );
  }

  @override
  Future<bool> pinDeviceShortcut({
    required String deviceId,
    required String deviceName,
  }) async {
    pinDeviceShortcutCalls.add((deviceId, deviceName));
    return pinShortcutResult;
  }

  @override
  Future<String?> getDefaultMirrorRoot() async {
    getDefaultMirrorRootCalls++;
    return defaultMirrorRoot;
  }

  @override
  Future<bool> openLocalMirrorFolder(String path) async {
    openedLocalMirrorFolders.add(path);
    return true;
  }

  @override
  Future<bool> scanLocalMirror(List<String> paths) async {
    scanLocalMirrorCalls.add(List<String>.from(paths));
    return true;
  }

  @override
  Future<bool> launchFirewallHelper(String command) async {
    firewallLaunchCalls++;
    return true;
  }

  @override
  Future<BackgroundServiceStatus> getBackgroundServiceStatus() async {
    if ((simulatedPlatform != CrodefPlatform.linux &&
            simulatedPlatform != CrodefPlatform.windows) ||
        !backgroundServiceSupported) {
      return const BackgroundServiceStatus.unsupported();
    }
    return BackgroundServiceStatus(
      supported: true,
      enabled: backgroundServiceEnabled,
      active: backgroundServiceActive,
      lingerEnabled:
          simulatedPlatform == CrodefPlatform.linux && backgroundServiceEnabled,
    );
  }

  @override
  Future<bool> setBackgroundServiceEnabled(bool enable) async {
    setBackgroundServiceCalls.add(enable);
    if (!backgroundServiceSupported) return false;
    backgroundServiceEnabled = enable;
    backgroundServiceActive = enable;
    return true;
  }

  @override
  Future<bool> restartBackgroundService() async {
    restartBackgroundServiceCalls++;
    return backgroundServiceActive;
  }

  @override
  Future<bool> stopBackgroundService() async {
    stopBackgroundServiceCalls++;
    if (!backgroundServiceSupported) return false;
    backgroundServiceActive = false;
    return true;
  }
}

/// Fake [DesktopTrayAdapter] for unit testing [TrayService].
class FakeDesktopTrayAdapter implements DesktopTrayAdapter {
  bool windowInitialized = false;
  bool windowVisible = true;
  bool windowDestroyed = false;
  bool trayDestroyed = false;
  bool throwOnSetToolTip = false;
  int setMenuCalls = 0;
  String? iconPath;
  String? tooltip;
  Menu? lastMenu;

  @override
  Future<void> initWindow({
    required String title,
    bool startHidden = false,
  }) async {
    windowInitialized = true;
    windowVisible = !startHidden;
  }

  @override
  Future<void> showWindow() async => windowVisible = true;

  @override
  Future<void> hideWindow() async => windowVisible = false;

  @override
  Future<void> destroyWindow() async => windowDestroyed = true;

  @override
  Future<void> setTrayIcon(String assetPath) async => iconPath = assetPath;

  @override
  Future<void> setTrayToolTip(String toolTip) async {
    if (throwOnSetToolTip) {
      throw MissingPluginException('setToolTip not implemented');
    }
    tooltip = toolTip;
  }

  @override
  Future<void> setTrayMenu(Menu menu) async {
    setMenuCalls++;
    lastMenu = menu;
  }

  @override
  Future<void> popUpTrayMenu() async {}

  @override
  Future<void> destroyTray() async => trayDestroyed = true;

  @override
  void addListeners(TrayListener trayListener, WindowListener windowListener) {}

  @override
  void removeListeners(
    TrayListener trayListener,
    WindowListener windowListener,
  ) {}
}
