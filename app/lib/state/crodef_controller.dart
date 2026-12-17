import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

import '../models/models.dart';
import '../services/crodef_backend.dart';
import '../services/platform_bridge.dart';
import '../services/tray_service.dart';

/// Reactive application controller bridging [CrodefBackend], [PlatformBridge],
/// and [TrayService].
class CrodefController extends ChangeNotifier {
  CrodefController({
    required this.backend,
    PlatformBridge? platform,
    this.trayService,
    this.pollInterval = const Duration(seconds: 2),
  }) : platform = platform ?? PlatformBridge.forCurrentPlatform();

  final CrodefBackend backend;
  final PlatformBridge platform;
  final TrayService? trayService;
  final Duration pollInterval;

  CrodefState? _state;
  DesktopEnvStatus? _desktopEnv;
  bool _loading = false;
  bool _busy = false;
  String? _errorMessage;
  String? _statusMessage;

  bool _hasAllFilesAccess = false;
  int _androidIdleTimeoutMinutes = 15;
  bool _androidOnlyShowMounted = true;
  bool _androidWebdavAuthRequired = true;
  BackgroundServiceStatus _backgroundServiceStatus =
      const BackgroundServiceStatus.unsupported();

  PairingQrSession? _activeQr;
  int _qrSecondsRemaining = 0;
  PairingSasSession? _activeSas;
  final Set<String> _dismissedSasSessions = {};
  final Set<String> _autoMountDeviceIds = {};
  final Set<String> _autoMountingDeviceIds = {};
  bool _autoMountPrefsLoaded = false;

  Timer? _pollTimer;
  Timer? _qrTimer;
  int _refreshCount = 0;
  bool _disposed = false;

  CrodefState? get state => _state;
  DesktopEnvStatus? get desktopEnv => _desktopEnv;
  bool get loading => _loading;
  bool get busy => _busy;
  String? get errorMessage => _errorMessage;
  String? get statusMessage => _statusMessage;

  bool get hasAllFilesAccess => _hasAllFilesAccess;
  int get androidIdleTimeoutMinutes => _androidIdleTimeoutMinutes;
  bool get androidOnlyShowMounted => _androidOnlyShowMounted;
  bool get androidWebdavAuthRequired => _androidWebdavAuthRequired;
  BackgroundServiceStatus get backgroundServiceStatus =>
      _backgroundServiceStatus;
  bool get isHostServiceManaged =>
      platform.platform == CrodefPlatform.linux &&
      _backgroundServiceStatus.active;
  bool get isHostEffectivelyRunning =>
      (_state?.hostRunning ?? false) || isHostServiceManaged;

  PairingQrSession? get activeQr => _activeQr;
  int get qrSecondsRemaining => _qrSecondsRemaining;
  PairingSasSession? get activeSas => _activeSas;

  Set<String> get autoMountDeviceIds => Set.unmodifiable(_autoMountDeviceIds);
  bool isAutoMountEnabled(String deviceId) =>
      _autoMountDeviceIds.contains(deviceId);

  List<PendingSasPrompt> get pendingSasPrompts {
    final list = _state?.pendingSas ?? const <PendingSasPrompt>[];
    return list
        .where((p) => !_dismissedSasSessions.contains(p.sessionId))
        .toList(growable: false);
  }

  /// First pending SAS prompt awaiting user confirmation, if any.
  PendingSasPrompt? get currentPendingSas =>
      pendingSasPrompts.isEmpty ? null : pendingSasPrompts.first;

  void clearMessages() {
    _errorMessage = null;
    _statusMessage = null;
    _notify();
  }

  /// Initializes the Crodef node, platform bridges, and optional background polling.
  Future<void> initialize({
    CrodefInitConfig config = const CrodefInitConfig(),
    bool startPolling = true,
    bool startHidden = false,
  }) async {
    _loading = true;
    _errorMessage = null;
    _notify();

    try {
      // On Android, initialize via MainActivity first so Kotlin passes context.filesDir
      // and registers SafStorageBridge before Dart attaches to the singleton.
      if (platform.isAndroid) {
        final rawState = await platform.initNode();
        if (rawState != null && rawState.isNotEmpty) {
          final res = CrodefResult.fromEnvelopeMap<CrodefState>(
            jsonDecode(rawState),
            (d) => CrodefState.fromJson(asJsonMap(d)),
          );
          if (res.isOk) {
            _state = res.dataOrNull;
          }
        }
        _hasAllFilesAccess = await platform.hasAllFilesAccess();
        final mountPrefs = await platform.getAndroidMountPrefs();
        _androidOnlyShowMounted = mountPrefs.onlyShowMounted;
        _androidWebdavAuthRequired = mountPrefs.webdavAuthRequired;
        await platform.startDiscovery();
      }

      if (_state == null) {
        final res = await backend.init(config);
        _applyResult(res, (s) => _state = s);
      } else {
        await refreshState(silent: true);
      }

      await _loadAutoMountPrefsIfNeeded();

      if (platform.isDesktop) {
        final envRes = await backend.desktopEnvStatus();
        if (envRes.isOk) _desktopEnv = envRes.dataOrNull;
        _backgroundServiceStatus =
            await platform.getBackgroundServiceStatus();
        await _initTray(startHidden: startHidden);
        if (startHidden &&
            platform.platform == CrodefPlatform.linux &&
            _backgroundServiceStatus.supported &&
            _backgroundServiceStatus.enabled &&
            !_backgroundServiceStatus.active) {
          await platform.setBackgroundServiceEnabled(true);
          _backgroundServiceStatus =
              await platform.getBackgroundServiceStatus();
          await _syncTray();
        }
        if (startHidden &&
            _state != null &&
            !isHostEffectivelyRunning &&
            !(platform.platform == CrodefPlatform.linux &&
                _backgroundServiceStatus.supported)) {
          final startRes = await backend.startHost();
          if (startRes.isOk) {
            await refreshState(silent: true);
          }
        }
      }

      await _autoMountEligibleDevices();

      if (startPolling && !_disposed) {
        _pollTimer?.cancel();
        _pollTimer = Timer.periodic(pollInterval, (_) {
          unawaited(refreshState(silent: true));
        });
      }
    } catch (e) {
      _errorMessage = e.toString();
    } finally {
      _loading = false;
      _notify();
    }
  }

  Future<void> _initTray({bool startHidden = false}) async {
    final tray = trayService;
    if (tray == null) return;
    tray.onToggleHost = toggleHostSharing;
    tray.onOpenMountRoot = () async {
      await openMountRoot();
    };
    tray.onQuit = stopServiceAndShutdown;
    await tray.initialize(
      hostRunning: _state?.hostRunning ?? false,
      serviceManaged: isHostServiceManaged,
      connectedCount: _onlineTrustedCount(),
      mountRootLabel: platform.mountRoot,
      isWindows: platform.platform == CrodefPlatform.windows || Platform.isWindows,
      startHidden: startHidden,
    );
  }

  int _onlineTrustedCount() {
    final st = _state;
    if (st == null) return 0;
    return st.activeTrustedDevices
        .where((d) => st.isDeviceOnline(d.id))
        .length;
  }

  Future<void> _syncTray() async {
    final tray = trayService;
    final st = _state;
    if (tray == null || st == null) return;
    await tray.updateStatus(
      hostRunning: st.hostRunning,
      serviceManaged: isHostServiceManaged,
      connectedCount: _onlineTrustedCount(),
      mountRootLabel: platform.mountRoot,
    );
  }

  /// Refreshes the full node state snapshot from the backend.
  Future<void> refreshState({bool silent = false}) async {
    if (_disposed) return;
    final res = await backend.getState();
    if (res.isOk) {
      _state = res.dataOrNull;
      _syncActiveQrWithSnapshot();
      if (platform.isDesktop && (!silent || ++_refreshCount % 5 == 0)) {
        _backgroundServiceStatus =
            await platform.getBackgroundServiceStatus();
      }
      await _syncTray();
      _notify();
      await _autoMountEligibleDevices();
    } else if (!silent) {
      _errorMessage = res.errorOrNull?.message;
      _notify();
    }
  }

  File? _autoMountPrefsFile() {
    final dataDir = _state?.dataDir ?? '';
    if (dataDir.isEmpty) return null;
    final sep = Platform.pathSeparator;
    return File('$dataDir${sep}ui_prefs.json');
  }

  Future<void> _loadAutoMountPrefsIfNeeded() async {
    if (_autoMountPrefsLoaded) return;
    _autoMountPrefsLoaded = true;
    final file = _autoMountPrefsFile();
    if (file == null) return;
    try {
      if (!await file.exists()) return;
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is Map<String, dynamic>) {
        final ids = decoded['auto_mount_device_ids'];
        if (ids is List<Object?>) {
          _autoMountDeviceIds
            ..clear()
            ..addAll(ids.whereType<String>());
        }
      }
    } catch (_) {
      // Degrade gracefully if preferences file is unreadable or corrupt.
    }
  }

  Future<void> _saveAutoMountPrefs() async {
    final file = _autoMountPrefsFile();
    if (file == null) return;
    try {
      await file.parent.create(recursive: true);
      final payload = jsonEncode({
        'auto_mount_device_ids': _autoMountDeviceIds.toList()..sort(),
      });
      await file.writeAsString(payload);
    } catch (_) {
      // Degrade gracefully when dataDir is not writable (e.g. in tests).
    }
  }

  /// Enables or disables automatic mounting for [deviceId] when online.
  Future<void> setAutoMountEnabled(String deviceId, bool enabled) async {
    if (enabled) {
      _autoMountDeviceIds.add(deviceId);
    } else {
      _autoMountDeviceIds.remove(deviceId);
    }
    await _saveAutoMountPrefs();
    _notify();
    if (enabled) {
      await _autoMountEligibleDevices();
    }
  }

  Future<void> _autoMountEligibleDevices() async {
    if (_disposed || !platform.supportsMounts) return;
    final st = _state;
    if (st == null) return;
    final toMount = <String>[];
    for (final dev in st.activeTrustedDevices) {
      if (!_autoMountDeviceIds.contains(dev.id)) continue;
      if (!st.isDeviceOnline(dev.id)) continue;
      if (st.mountFor(dev.id)?.mounted ?? false) continue;
      if (_autoMountingDeviceIds.contains(dev.id)) continue;
      _autoMountingDeviceIds.add(dev.id);
      toMount.add(dev.id);
    }
    for (final id in toMount) {
      try {
        await mountDevice(id);
      } finally {
        _autoMountingDeviceIds.remove(id);
      }
    }
  }

  void _syncActiveQrWithSnapshot() {
    final st = _state;
    final qr = _activeQr;
    if (st == null || qr == null) return;
    if (st.activePairing?.sessionId != qr.sessionId &&
        st.lastPairingOutcome?.sessionId == qr.sessionId) {
      _qrTimer?.cancel();
      _qrSecondsRemaining = 0;
      if (st.lastPairingOutcome?.success == true) {
        final name = st.lastPairingOutcome?.device?.name ?? 'device';
        _statusMessage = 'Paired with $name';
        _activeQr = null;
        unawaited(_restartBackgroundServiceIfActive());
      }
    }
  }

  Future<bool> setDeviceName(String name) async {
    final trimmed = name.trim();
    if (trimmed.isEmpty) {
      _errorMessage = 'Device name cannot be empty';
      _notify();
      return false;
    }
    return _runBusy(() async {
      final res = await backend.setDeviceName(trimmed);
      final ok = _applyResult(res, (s) => _state = s);
      if (ok) {
        await _restartBackgroundServiceIfActive();
        _statusMessage = 'Device name updated to "$trimmed"';
      }
      return ok;
    });
  }

  Future<void> refreshBackgroundServiceStatus() async {
    if (!platform.isDesktop) return;
    _backgroundServiceStatus = await platform.getBackgroundServiceStatus();
    _notify();
  }

  Future<void> _restartBackgroundServiceIfActive() async {
    if (platform.platform == CrodefPlatform.linux &&
        _backgroundServiceStatus.active) {
      await platform.restartBackgroundService();
      _backgroundServiceStatus = await platform.getBackgroundServiceStatus();
    }
  }

  Future<bool> toggleBackgroundService(bool enable) => _runBusy(() async {
        if (!platform.isDesktop) return false;
        final isLinux = platform.platform == CrodefPlatform.linux;
        if (isLinux && enable && (_state?.hostRunning ?? false)) {
          // Release the SFTP port from the in-process GUI host before starting crodef.service.
          await backend.stopHost();
        }
        final ok = await platform.setBackgroundServiceEnabled(enable);
        _backgroundServiceStatus = await platform.getBackgroundServiceStatus();
        await refreshState(silent: true);
        if (ok) {
          if (isLinux) {
            _statusMessage = enable
                ? 'Background service enabled (starts automatically at boot)'
                : 'Background service disabled';
          } else {
            _statusMessage = enable
                ? 'Start with Windows enabled'
                : 'Start with Windows disabled';
          }
        } else {
          if (isLinux) {
            _errorMessage = enable
                ? 'Failed to enable crodef.service (ensure the .deb package is installed)'
                : 'Failed to disable crodef.service';
          } else {
            _errorMessage = 'Failed to update Windows startup entry';
          }
        }
        return ok;
      });

  Future<bool> toggleHostSharing(bool enable) => _runBusy(() async {
        if (enable) {
          if (isHostServiceManaged) {
            await refreshState(silent: true);
            return true;
          }
          if (platform.platform == CrodefPlatform.linux &&
              _backgroundServiceStatus.supported &&
              _backgroundServiceStatus.enabled &&
              !_backgroundServiceStatus.active) {
            final ok = await platform.setBackgroundServiceEnabled(true);
            _backgroundServiceStatus =
                await platform.getBackgroundServiceStatus();
            await refreshState(silent: true);
            if (ok) {
              _statusMessage = 'Host sharing started (crodef.service)';
            } else {
              _errorMessage = 'Failed to start crodef.service';
            }
            return ok;
          }
          final res = await backend.startHost();
          if (!res.isOk) {
            _errorMessage = res.errorOrNull?.message;
            return false;
          }
          if (platform.isAndroid) {
            await platform.startHostService(
              idleTimeoutMs: _androidIdleTimeoutMinutes * 60 * 1000,
            );
          }
          await refreshState(silent: true);
          _statusMessage = 'Host sharing started';
          return true;
        } else {
          if (isHostServiceManaged) {
            final ok = await platform.stopBackgroundService();
            _backgroundServiceStatus =
                await platform.getBackgroundServiceStatus();
            if (!ok) {
              _errorMessage = 'Failed to stop crodef.service';
              await refreshState(silent: true);
              return false;
            }
          }
          if (_state?.hostRunning ?? false) {
            final res = await backend.stopHost();
            if (!res.isOk) {
              _errorMessage = res.errorOrNull?.message;
              return false;
            }
          }
          if (platform.isAndroid) {
            await platform.stopHostService();
          }
          await refreshState(silent: true);
          _statusMessage = 'Host sharing stopped';
          return true;
        }
      });

  Future<void> setAndroidIdleTimeoutMinutes(int minutes) async {
    _androidIdleTimeoutMinutes = minutes < 0 ? 0 : minutes;
    _notify();
    if (platform.isAndroid && (_state?.hostRunning ?? false)) {
      await platform.startHostService(
        idleTimeoutMs: _androidIdleTimeoutMinutes * 60 * 1000,
      );
    }
  }

  Future<void> refreshAllFilesAccess() async {
    if (!platform.isAndroid) return;
    _hasAllFilesAccess = await platform.hasAllFilesAccess();
    _notify();
  }

  Future<bool> requestAllFilesAccess() async {
    if (!platform.isAndroid) return false;
    try {
      final granted = await platform.requestAllFilesAccess();
      _hasAllFilesAccess = granted;
      _statusMessage = granted
          ? 'All Files Access enabled (POSIX mode available)'
          : 'SAF remains active (All Files Access not granted)';
      _notify();
      return granted;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return false;
    }
  }

  /// Opens the native folder picker (SAF on Android; GTK/Win32 on Desktop) and shares it.
  Future<SharedFolder?> pickAndAddShare({
    String? customAlias,
    AccessLevel defaultAccess = AccessLevel.none,
    bool preferPosixWhenGranted = true,
  }) async {
    PickedFolder? picked;
    try {
      picked = await platform.pickFolder();
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return null;
    }
    if (picked == null) return null;

    final alias = (customAlias != null && customAlias.trim().isNotEmpty)
        ? customAlias.trim()
        : picked.displayName;
    final usePosix = picked.path != null &&
        (!platform.isAndroid ||
            (_hasAllFilesAccess && preferPosixWhenGranted));

    return addShare(
      NewShareRequest(
        name: alias,
        path: usePosix ? picked.path : null,
        treeUri: usePosix ? null : picked.treeUri,
        defaultAccess: defaultAccess,
      ),
    );
  }

  Future<SharedFolder?> addShare(NewShareRequest request) async {
    SharedFolder? created;
    await _runBusy(() async {
      final res = await backend.addShare(request);
      if (res.isOk) {
        created = res.dataOrNull;
        await refreshState(silent: true);
        await _restartBackgroundServiceIfActive();
        _statusMessage = 'Added share "${created!.name}"';
        return true;
      }
      _errorMessage = res.errorOrNull?.message;
      return false;
    });
    return created;
  }

  Future<bool> renameShare(SharedFolder share, String newAlias) async {
    final trimmed = newAlias.trim();
    if (trimmed.isEmpty) {
      _errorMessage = 'Share alias cannot be empty';
      _notify();
      return false;
    }
    return _runBusy(() async {
      final res = await backend.updateShare(share.copyWith(name: trimmed));
      if (!res.isOk) {
        _errorMessage = res.errorOrNull?.message;
        return false;
      }
      await refreshState(silent: true);
      await _restartBackgroundServiceIfActive();
      _statusMessage = 'Renamed share to "$trimmed"';
      return true;
    });
  }

  Future<bool> toggleShareEnabled(SharedFolder share, bool enabled) =>
      _runBusy(() async {
        final res = await backend.updateShare(share.copyWith(enabled: enabled));
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        await refreshState(silent: true);
        await _restartBackgroundServiceIfActive();
        return true;
      });

  Future<bool> setShareAccess(
    String shareId,
    String? deviceId,
    AccessLevel level,
  ) =>
      _runBusy(() async {
        final res = await backend.setShareAccess(shareId, deviceId, level);
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        await refreshState(silent: true);
        await _restartBackgroundServiceIfActive();
        return true;
      });

  Future<bool> removeShare(String shareId) => _runBusy(() async {
        final res = await backend.removeShare(shareId);
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        await refreshState(silent: true);
        await _restartBackgroundServiceIfActive();
        _statusMessage = 'Removed shared folder';
        return true;
      });

  // ---- Pairing --------------------------------------------------------------

  Future<PairingQrSession?> startQrPairing({int port = 0}) async {
    PairingQrSession? session;
    await _runBusy(() async {
      final res = await backend.startQrPairing(port: port);
      if (res.isOk) {
        session = res.dataOrNull;
        _activeQr = session;
        _startQrCountdown(session!.expiresAtUnix);
        await refreshState(silent: true);
        return true;
      }
      _errorMessage = res.errorOrNull?.message;
      return false;
    });
    return session;
  }

  void _startQrCountdown(int expiresAtUnix) {
    _qrTimer?.cancel();
    void updateRemaining() {
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final rem = expiresAtUnix - now;
      _qrSecondsRemaining = rem > 0 ? rem : 0;
      if (_qrSecondsRemaining == 0) {
        _qrTimer?.cancel();
      }
    }

    updateRemaining();
    _qrTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (_disposed) return;
      updateRemaining();
      _notify();
    });
  }

  Future<TrustedDevice?> joinQrPairing(String qrUri) async {
    final trimmed = qrUri.trim();
    if (trimmed.isEmpty) {
      _errorMessage = 'Enter or scan a crodef://pair?... URI';
      _notify();
      return null;
    }
    TrustedDevice? paired;
    await _runBusy(() async {
      final res = await backend.joinQrPairing(trimmed);
      if (res.isOk) {
        paired = res.dataOrNull;
        await refreshState(silent: true);
        await _restartBackgroundServiceIfActive();
        _statusMessage = 'Paired with ${paired!.name}';
        return true;
      }
      _errorMessage = res.errorOrNull?.message;
      return false;
    });
    return paired;
  }

  Future<PairingSasSession?> startSasListen() =>
      _startSas(const SasTarget.listen());

  Future<PairingSasSession?> connectSasPeer(DiscoveredPeer peer) =>
      _startSas(SasTarget.device(peer.deviceId, port: peer.pairPort));

  Future<PairingSasSession?> connectSasAddress(String ip, int port) =>
      _startSas(SasTarget.address(ip.trim(), port));

  Future<PairingSasSession?> _startSas(SasTarget target) async {
    PairingSasSession? session;
    await _runBusy(() async {
      final res = await backend.startSasPairing(target);
      if (res.isOk) {
        session = res.dataOrNull;
        _activeSas = session;
        await refreshState(silent: true);
        return true;
      }
      _errorMessage = res.errorOrNull?.message;
      return false;
    });
    return session;
  }

  Future<bool> approveSas(String sessionId, bool approve) =>
      _runBusy(() async {
        final res = await backend.approveSasPairing(sessionId, approve);
        _dismissedSasSessions.add(sessionId);
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          await refreshState(silent: true);
          return false;
        }
        await refreshState(silent: true);
        if (approve) {
          await _restartBackgroundServiceIfActive();
        }
        _statusMessage =
            approve ? 'SAS approved — pairing complete' : 'SAS rejected';
        return true;
      });

  // ---- Devices & Mounts -----------------------------------------------------

  int get _activeMountCount =>
      (_state?.mounts ?? const <MountInfo>[])
          .where((m) => m.mounted)
          .length;

  Future<void> _notifyAndroidMountsChangedIfNeeded() async {
    if (!platform.isAndroid) return;
    try {
      await platform.notifyMountsChanged(_activeMountCount);
    } catch (_) {
      // Best-effort sync to Android DocumentsProvider, Quick Tile, and HostService.
    }
  }

  Future<void> setAndroidOnlyShowMounted(bool value) async {
    if (!platform.isAndroid) return;
    try {
      final updated = await platform.setAndroidMountPrefs(
        onlyShowMounted: value,
      );
      _androidOnlyShowMounted = updated.onlyShowMounted;
      _androidWebdavAuthRequired = updated.webdavAuthRequired;
      _statusMessage = value
          ? 'System Files will show only mounted devices'
          : 'System Files will show all paired devices';
    } catch (e) {
      _errorMessage = e.toString();
    }
    _notify();
  }

  Future<void> setAndroidWebdavAuthRequired(bool value) async {
    if (!platform.isAndroid) return;
    try {
      final updated = await platform.setAndroidMountPrefs(
        webdavAuthRequired: value,
      );
      _androidOnlyShowMounted = updated.onlyShowMounted;
      _androidWebdavAuthRequired = updated.webdavAuthRequired;
      _statusMessage = value
          ? 'Local WebDAV password protection enabled (applies to new mounts)'
          : 'Local WebDAV password protection disabled (applies to new mounts)';
    } catch (e) {
      _errorMessage = e.toString();
    }
    _notify();
  }

  Future<bool> pinDeviceShortcut(TrustedDevice device) async {
    if (!platform.isAndroid) return false;
    try {
      final ok = await platform.pinDeviceShortcut(
        deviceId: device.id,
        deviceName: device.name,
      );
      if (ok) {
        _statusMessage = 'Home shortcut requested for ${device.name}';
      } else {
        _errorMessage =
            'Home screen shortcuts are not supported by this launcher';
      }
      _notify();
      return ok;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return false;
    }
  }

  Future<MountInfo?> mountDevice(
    String deviceId, {
    MountOptions? options,
  }) async {
    MountInfo? mount;
    await _runBusy(() async {
      final effectiveOptions = options ??
          (platform.isAndroid
              ? MountOptions(webdavAuthRequired: _androidWebdavAuthRequired)
              : null);
      final res = await backend.mountDevice(deviceId, effectiveOptions);
      if (res.isOk) {
        mount = res.dataOrNull;
        await refreshState(silent: true);
        await _notifyAndroidMountsChangedIfNeeded();
        _statusMessage = 'Mounted at ${mount!.location}';
        return true;
      }
      _errorMessage = res.errorOrNull?.message;
      return false;
    });
    return mount;
  }

  Future<bool> unmountDevice(String deviceId) => _runBusy(() async {
        final res = await backend.unmountDevice(deviceId);
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        await refreshState(silent: true);
        await _notifyAndroidMountsChangedIfNeeded();
        _statusMessage = 'Device unmounted';
        return true;
      });

  /// Configures or updates a local folder mirror on Android (for ZArchiver / OEM file apps).
  Future<MirrorStatus?> configureAndroidMirror(
    TrustedDevice device, {
    required MirrorMode mode,
    required int maxFileSizeMb,
    List<String> remoteShares = const [],
    bool enabled = true,
    int autoSyncIntervalSecs = 30,
  }) async {
    MirrorStatus? status;
    await _runBusy(() async {
      final existing = _state?.mirrorFor(device.id);
      var localDir = existing?.localDir ?? '';
      if (localDir.isEmpty) {
        final root = await platform.getDefaultMirrorRoot();
        if (root == null || root.trim().isEmpty) {
          _errorMessage = 'Could not determine Android mirror storage folder';
          return false;
        }
        final trimmedRoot = root.trim().replaceAll(RegExp(r'[/\\]+$'), '');
        localDir = '$trimmedRoot/${sanitizeMountName(device.name)}';
      }
      final res = await backend.configureMirror(
        MirrorConfigInput(
          deviceId: device.id,
          localDir: localDir,
          remoteShares: remoteShares,
          mode: mode,
          maxFileSizeMb: maxFileSizeMb,
          enabled: enabled,
          autoSyncIntervalSecs: autoSyncIntervalSecs,
        ),
      );
      if (!res.isOk) {
        _errorMessage = res.errorOrNull?.message;
        return false;
      }
      status = res.dataOrNull;
      await refreshState(silent: true);
      await _notifyAndroidMountsChangedIfNeeded();
      _statusMessage = enabled
          ? 'Local mirror enabled at ${status!.localDir}'
          : 'Local mirror updated (paused)';
      return true;
    });
    return status;
  }

  /// Runs an immediate local folder mirror sync and triggers MediaScanner on Android.
  Future<MirrorStatus?> syncMirrorNow(String deviceId) async {
    MirrorStatus? report;
    await _runBusy(() async {
      final res = await backend.syncMirrorNow(deviceId);
      if (!res.isOk) {
        _errorMessage = res.errorOrNull?.message;
        return false;
      }
      report = res.dataOrNull!;
      if (platform.isAndroid && report!.touchedLocalPaths.isNotEmpty) {
        try {
          await platform.scanLocalMirror(report!.touchedLocalPaths);
        } catch (_) {
          // Best-effort MediaScanner notification.
        }
      }
      await refreshState(silent: true);
      final filesLabel = report!.filesSynced == 1 ? 'file' : 'files';
      final conflictSuffix = report!.conflicts > 0
          ? ' • ${report!.conflicts} conflict${report!.conflicts == 1 ? '' : 's'} preserved'
          : '';
      _statusMessage =
          'Synced ${report!.filesSynced} $filesLabel (${formatBytes(report!.bytesSynced)})$conflictSuffix';
      return true;
    });
    return report;
  }

  /// Removes a configured local folder mirror (optionally deleting local files).
  Future<bool> removeMirror(
    String deviceId, {
    bool deleteLocalFiles = false,
  }) =>
      _runBusy(() async {
        final res = await backend.removeMirror(
          deviceId,
          deleteLocalFiles: deleteLocalFiles,
        );
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        await refreshState(silent: true);
        await _notifyAndroidMountsChangedIfNeeded();
        _statusMessage = deleteLocalFiles
            ? 'Local mirror and mirrored files removed'
            : 'Local mirror removed';
        return true;
      });

  /// Opens a locally mirrored folder in ZArchiver / OEM file managers.
  Future<bool> openLocalMirror(MirrorStatus mirror) async {
    if (mirror.localDir.isEmpty) return false;
    try {
      final ok = await platform.openLocalMirrorFolder(mirror.localDir);
      if (!ok) {
        _errorMessage = 'Could not open local folder ${mirror.localDir}';
        _notify();
      }
      return ok;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return false;
    }
  }

  /// Rotates the persistent Android localhost WebDAV Hub password immediately.
  Future<WebDavHubInfo?> rotateWebdavPassword() async {
    WebDavHubInfo? hub;
    await _runBusy(() async {
      final res = await backend.rotateWebdavPassword();
      if (!res.isOk) {
        _errorMessage = res.errorOrNull?.message;
        return false;
      }
      hub = res.dataOrNull;
      await refreshState(silent: true);
      _statusMessage = 'WebDAV Hub password rotated';
      return true;
    });
    return hub;
  }

  /// Opens [device] in the OS native file explorer (auto-mounting if needed).
  Future<bool> openDeviceFiles(TrustedDevice device) => _runBusy(() async {
        String? location = _state?.mountFor(device.id)?.location;
        if (platform.supportsMounts) {
          final existing = _state?.mountFor(device.id);
          if (existing == null || !existing.mounted) {
            final opts = platform.isAndroid
                ? MountOptions(webdavAuthRequired: _androidWebdavAuthRequired)
                : null;
            final res = await backend.mountDevice(device.id, opts);
            if (!res.isOk) {
              _errorMessage = res.errorOrNull?.message;
              return false;
            }
            location = res.dataOrNull?.location;
            await refreshState(silent: true);
            await _notifyAndroidMountsChangedIfNeeded();
          }
        }
        final ok = await platform.openDeviceFiles(
          deviceId: device.id,
          deviceName: device.name,
          mountLocation: location,
        );
        if (!ok) {
          _errorMessage =
              'Could not launch ${platform.fileManagerName} for ${device.name}';
        }
        return ok;
      });

  Future<bool> openMountRoot() async {
    try {
      final ok = await platform.openMountRoot();
      if (!ok) {
        _errorMessage = 'Could not open ${platform.mountRoot}';
        _notify();
      }
      return ok;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return false;
    }
  }

  Future<bool> revokeDevice(String deviceId) => _runBusy(() async {
        final res = await backend.revokeDevice(deviceId);
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        if (_autoMountDeviceIds.remove(deviceId)) {
          await _saveAutoMountPrefs();
        }
        await refreshState(silent: true);
        await _notifyAndroidMountsChangedIfNeeded();
        await _restartBackgroundServiceIfActive();
        _statusMessage = 'Device trust revoked';
        return true;
      });

  Future<bool> disconnectPeer(String deviceId) => _runBusy(() async {
        final res = await backend.disconnectPeer(deviceId);
        if (!res.isOk) {
          _errorMessage = res.errorOrNull?.message;
          return false;
        }
        await refreshState(silent: true);
        final count = res.dataOrNull ?? 0;
        _statusMessage = count > 0
            ? 'Disconnected $count active session${count == 1 ? '' : 's'}'
            : 'No active sessions for this device';
        return true;
      });

  Future<bool> applyWindowsFirewallRule() async {
    final cmd = _desktopEnv?.firewallRuleCommand ?? '';
    final ok = await platform.launchFirewallHelper(cmd);
    if (!ok) {
      _errorMessage = 'Could not launch elevated firewall helper';
      _notify();
    }
    return ok;
  }

  Future<void> stopServiceAndShutdown() async {
    await shutdown();
    if (platform.platform == CrodefPlatform.linux) {
      try {
        await platform.stopBackgroundService();
      } catch (_) {}
    }
  }

  Future<void> shutdown() async {
    _pollTimer?.cancel();
    _qrTimer?.cancel();
    if (platform.isAndroid) {
      try {
        await platform.stopDiscovery();
      } catch (_) {}
    }
    await trayService?.dispose();
    await backend.shutdown();
  }

  Future<bool> _runBusy(Future<bool> Function() action) async {
    _busy = true;
    _errorMessage = null;
    _statusMessage = null;
    _notify();
    try {
      return await action();
    } catch (e) {
      _errorMessage = e.toString();
      return false;
    } finally {
      _busy = false;
      _notify();
    }
  }

  bool _applyResult<T>(CrodefResult<T> res, void Function(T) onOk) {
    if (res.isOk) {
      onOk(res.valueOrThrow);
      return true;
    }
    _errorMessage = res.errorOrNull?.message;
    return false;
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    _pollTimer?.cancel();
    _qrTimer?.cancel();
    super.dispose();
  }
}
