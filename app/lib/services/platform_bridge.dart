import 'dart:async';
import 'dart:io';

import 'package:file_selector/file_selector.dart' as file_selector;
import 'package:flutter/services.dart';

import '../models/models.dart';

/// Host platform flavours Crodef supports.
enum CrodefPlatform { android, linux, windows, other }

/// Folder selected by the user (SAF tree on Android, POSIX path on desktop).
class PickedFolder {
  const PickedFolder({required this.displayName, this.path, this.treeUri});

  final String displayName;

  /// Direct filesystem path (desktop, or Android with *All Files Access*).
  final String? path;

  /// Android SAF tree URI (`content://...`).
  final String? treeUri;

  String get location => path ?? treeUri ?? displayName;
}

/// Status of the Linux systemd user background daemon (`crodef.service`).
class BackgroundServiceStatus {
  const BackgroundServiceStatus({
    required this.supported,
    required this.enabled,
    required this.active,
    this.lingerEnabled = false,
  });

  const BackgroundServiceStatus.unsupported()
      : supported = false,
        enabled = false,
        active = false,
        lingerEnabled = false;

  final bool supported;
  final bool enabled;
  final bool active;
  final bool lingerEnabled;
}

/// Android mounted storage preferences persisted via `MainActivity.kt`.
class AndroidMountPrefs {
  const AndroidMountPrefs({
    this.onlyShowMounted = true,
    this.webdavAuthRequired = true,
  });

  factory AndroidMountPrefs.fromMap(Map<Object?, Object?> map) =>
      AndroidMountPrefs(
        onlyShowMounted: (map['onlyShowMounted'] as bool?) ?? true,
        webdavAuthRequired: (map['webdavAuthRequired'] as bool?) ?? true,
      );

  final bool onlyShowMounted;
  final bool webdavAuthRequired;
}

/// Launches an external process; returns `true` when it started successfully.
typedef ProcessLauncher = Future<bool> Function(
  String executable,
  List<String> arguments,
);

/// Runs a short-lived system command and returns its exit code & output.
typedef CommandRunner = Future<ProcessResult> Function(
  String executable,
  List<String> arguments,
);

/// Opens a native directory picker; returns the chosen path or `null`.
typedef DirectoryPicker = Future<String?> Function();

Future<ProcessResult> _defaultCommandRunner(
  String executable,
  List<String> arguments,
) =>
    Process.run(executable, arguments, runInShell: false);

Future<bool> _defaultLauncher(String executable, List<String> arguments) async {
  try {
    await Process.start(
      executable,
      arguments,
      mode: ProcessStartMode.detached,
      runInShell: false,
    );
    return true;
  } catch (_) {
    return false;
  }
}

Future<String?> _defaultDirectoryPicker() =>
    file_selector.getDirectoryPath(confirmButtonText: 'Share this folder');

/// Platform-specific shell integration (file managers, folder pickers, Android services).
abstract class PlatformBridge {
  const PlatformBridge();

  /// Picks the bridge matching the running OS.
  factory PlatformBridge.forCurrentPlatform() {
    if (Platform.isAndroid) return AndroidPlatformBridge();
    if (Platform.isLinux) return LinuxPlatformBridge();
    if (Platform.isWindows) return WindowsPlatformBridge();
    return const UnsupportedPlatformBridge();
  }

  CrodefPlatform get platform;

  bool get isAndroid => platform == CrodefPlatform.android;
  bool get isDesktop =>
      platform == CrodefPlatform.linux || platform == CrodefPlatform.windows;

  /// Desktop FUSE3 / WinFsp mounts are available.
  bool get supportsDesktopMounts => isDesktop;

  /// Peer mounts are available (desktop FUSE3/WinFsp or Android System Files + WebDAV).
  bool get supportsMounts => isDesktop || isAndroid;

  /// System tray + minimize-to-tray are available.
  bool get supportsTray => isDesktop;

  /// Native file manager name.
  String get fileManagerName;

  /// Primary "open remote device" button label.
  String get openFilesLabel => 'Open in $fileManagerName';

  /// Root folder holding desktop mounts (`~/Crodef` or `\\crodef`).
  String get mountRoot;

  /// Default per-device mount location (`~/Crodef/<Device>` / `\\crodef\<Device>`).
  String mountLocationFor(String deviceName);

  /// Android only: ensures the native core is running and returns the state envelope.
  Future<String?> initNode() async => null;

  /// Lets the user choose a folder to share.
  Future<PickedFolder?> pickFolder();

  Future<bool> hasAllFilesAccess() async => false;
  Future<bool> requestAllFilesAccess() async => false;

  /// Opens a remote device in the native file manager.
  Future<bool> openDeviceFiles({
    required String deviceId,
    required String deviceName,
    String? mountLocation,
  });

  /// Opens the Crodef mount root in the native file manager.
  Future<bool> openMountRoot();

  /// Opens a locally saved file with the OS default handler / external app.
  Future<bool> openLocalFile(String filePath) async => false;

  /// Android foreground host service (no-op on desktop).
  Future<bool> startHostService({int idleTimeoutMs = 0}) async => false;
  Future<bool> stopHostService() async => false;

  /// Android `NsdManager` discovery (desktop uses mDNS inside Rust core).
  Future<bool> startDiscovery() async => false;
  Future<bool> stopDiscovery() async => false;

  /// Android only: notifies System Files, Quick Tile, and foreground service of mount count changes.
  Future<bool> notifyMountsChanged(int mountedCount) async => false;

  /// Android only: reads native mounted storage preferences.
  Future<AndroidMountPrefs> getAndroidMountPrefs() async =>
      const AndroidMountPrefs();

  /// Android only: updates native mounted storage preferences.
  Future<AndroidMountPrefs> setAndroidMountPrefs({
    bool? onlyShowMounted,
    bool? webdavAuthRequired,
  }) async =>
      const AndroidMountPrefs();

  /// Android only: requests pinning a home-screen shortcut for [deviceId].
  Future<bool> pinDeviceShortcut({
    required String deviceId,
    required String deviceName,
  }) async =>
      false;

  /// Android only: returns the default public local mirror root directory.
  Future<String?> getDefaultMirrorRoot() async => null;

  /// Android only: opens a locally mirrored folder in ZArchiver / OEM file managers.
  Future<bool> openLocalMirrorFolder(String path) async => false;

  /// Android only: runs MediaScannerConnection on newly synced mirror paths.
  Future<bool> scanLocalMirror(List<String> paths) async => false;

  /// Windows: launches the elevated Private-profile firewall helper.
  Future<bool> launchFirewallHelper(String command) async => false;

  /// Windows: opens the WinFsp download page.
  Future<bool> openWinFspDownload() async => false;

  /// Checks whether the background service (Linux systemd) or auto-start
  /// entry (Windows Registry Run) is supported, enabled, and active.
  Future<BackgroundServiceStatus> getBackgroundServiceStatus() async =>
      const BackgroundServiceStatus.unsupported();

  /// Enables or disables the Linux `crodef.service` or Windows startup entry.
  Future<bool> setBackgroundServiceEnabled(bool enable) async => false;

  /// Linux: reloads or restarts `crodef.service` so it picks up updated config.
  Future<bool> restartBackgroundService() async => false;

  /// Linux: stops `crodef.service` without changing boot autostart enablement.
  Future<bool> stopBackgroundService() async => false;
}

String _basename(String path) {
  final normalized = path.replaceAll('\\', '/');
  final trimmed = normalized.endsWith('/') && normalized.length > 1
      ? normalized.substring(0, normalized.length - 1)
      : normalized;
  final idx = trimmed.lastIndexOf('/');
  final base = idx >= 0 ? trimmed.substring(idx + 1) : trimmed;
  return base.isEmpty ? path : base;
}

/// Sanitizes a device name for use as a mount folder name.
String sanitizeMountName(String deviceName) {
  final cleaned = deviceName
      .trim()
      .replaceAll(RegExp(r'[\\/:*?"<>|\x00-\x1f]'), '_')
      .replaceAll(RegExp(r'^\.+'), '_');
  return cleaned.isEmpty ? 'Device' : cleaned;
}

/// Android bridge using `MethodChannel("dev.crodef.app/android")` from `MainActivity.kt`.
class AndroidPlatformBridge extends PlatformBridge {
  AndroidPlatformBridge({MethodChannel? channel})
      : channel = channel ?? const MethodChannel(channelName);

  static const String channelName = 'dev.crodef.app/android';

  final MethodChannel channel;

  @override
  CrodefPlatform get platform => CrodefPlatform.android;

  @override
  String get fileManagerName => 'System Files';

  @override
  String get mountRoot => 'dev.crodef.app.documents';

  @override
  String mountLocationFor(String deviceName) => 'System Files › $deviceName';

  Future<T?> _invoke<T>(String method, [Map<String, Object?>? args]) async {
    try {
      return await channel.invokeMethod<T>(method, args);
    } on PlatformException catch (e) {
      throw CrodefError(e.code, e.message ?? 'Android call $method failed');
    } on MissingPluginException {
      throw CrodefError('ENOSYS', 'Android method $method not available');
    }
  }

  @override
  Future<String?> initNode() => _invoke<String>('initNode');

  @override
  Future<PickedFolder?> pickFolder() async {
    final res = await _invoke<Map<Object?, Object?>>('pickSafFolder');
    if (res == null) return null;
    final treeUri = res['treeUri'] as String?;
    if (treeUri == null) return null;
    final displayName = (res['displayName'] as String?) ?? _basename(treeUri);
    return PickedFolder(
      displayName: displayName,
      treeUri: treeUri,
      path: res['posixPath'] as String?,
    );
  }

  @override
  Future<bool> hasAllFilesAccess() async =>
      (await _invoke<bool>('hasAllFilesAccess')) ?? false;

  @override
  Future<bool> requestAllFilesAccess() async =>
      (await _invoke<bool>('requestAllFilesAccess')) ?? false;

  @override
  Future<bool> openDeviceFiles({
    required String deviceId,
    required String deviceName,
    String? mountLocation,
  }) async =>
      (await _invoke<bool>('openSystemFiles', {'deviceId': deviceId})) ?? false;

  @override
  Future<bool> openMountRoot() async =>
      (await _invoke<bool>('openSystemFiles', {'deviceId': null})) ?? false;

  @override
  Future<bool> openLocalFile(String filePath) async {
    try {
      return (await _invoke<bool>('openLocalFile', {'path': filePath})) ?? false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> startHostService({int idleTimeoutMs = 0}) async =>
      (await _invoke<bool>(
        'startHostService',
        {'idleTimeoutMs': idleTimeoutMs < 0 ? 0 : idleTimeoutMs},
      )) ??
      false;

  @override
  Future<bool> stopHostService() async =>
      (await _invoke<bool>('stopHostService')) ?? false;

  @override
  Future<bool> startDiscovery() async =>
      (await _invoke<bool>('startNsdDiscovery')) ?? false;

  @override
  Future<bool> stopDiscovery() async =>
      (await _invoke<bool>('stopNsdDiscovery')) ?? false;

  @override
  Future<bool> notifyMountsChanged(int mountedCount) async =>
      (await _invoke<bool>(
        'notifyMountsChanged',
        {'mountedCount': mountedCount < 0 ? 0 : mountedCount},
      )) ??
      false;

  @override
  Future<AndroidMountPrefs> getAndroidMountPrefs() async {
    final res = await _invoke<Map<Object?, Object?>>('getAndroidMountPrefs');
    if (res == null) return const AndroidMountPrefs();
    return AndroidMountPrefs.fromMap(res);
  }

  @override
  Future<AndroidMountPrefs> setAndroidMountPrefs({
    bool? onlyShowMounted,
    bool? webdavAuthRequired,
  }) async {
    final args = <String, Object?>{
      'onlyShowMounted': ?onlyShowMounted,
      'webdavAuthRequired': ?webdavAuthRequired,
    };
    final res = await _invoke<Map<Object?, Object?>>(
      'setAndroidMountPrefs',
      args,
    );
    if (res == null) {
      return AndroidMountPrefs(
        onlyShowMounted: onlyShowMounted ?? true,
        webdavAuthRequired: webdavAuthRequired ?? true,
      );
    }
    return AndroidMountPrefs.fromMap(res);
  }

  @override
  Future<bool> pinDeviceShortcut({
    required String deviceId,
    required String deviceName,
  }) async =>
      (await _invoke<bool>(
        'pinDeviceShortcut',
        {'deviceId': deviceId, 'deviceName': deviceName},
      )) ??
      false;

  @override
  Future<String?> getDefaultMirrorRoot() =>
      _invoke<String>('getDefaultMirrorRoot');

  @override
  Future<bool> openLocalMirrorFolder(String path) async =>
      (await _invoke<bool>('openLocalMirrorFolder', {'path': path})) ?? false;

  @override
  Future<bool> scanLocalMirror(List<String> paths) async =>
      (await _invoke<bool>('scanLocalMirror', {'paths': paths})) ?? false;
}

/// Linux bridge: `xdg-open ~/Crodef/<Device>`, GTK folder picker, and `systemd --user` control.
class LinuxPlatformBridge extends PlatformBridge {
  LinuxPlatformBridge({
    ProcessLauncher? launcher,
    CommandRunner? commandRunner,
    DirectoryPicker? directoryPicker,
    String? homeDir,
    String? username,
  })  : launcher = launcher ?? _defaultLauncher,
        commandRunner = commandRunner ?? _defaultCommandRunner,
        directoryPicker = directoryPicker ?? _defaultDirectoryPicker,
        homeDir = homeDir ?? Platform.environment['HOME'] ?? '/tmp',
        username = username ?? Platform.environment['USER'] ?? '';

  static const String serviceName = 'crodef.service';
  static const String systemUnitPath = '/usr/lib/systemd/user/crodef.service';

  final ProcessLauncher launcher;
  final CommandRunner commandRunner;
  final DirectoryPicker directoryPicker;
  final String homeDir;
  final String username;

  @override
  CrodefPlatform get platform => CrodefPlatform.linux;

  @override
  String get fileManagerName => 'Files';

  @override
  String get mountRoot => '$homeDir/Crodef';

  @override
  String mountLocationFor(String deviceName) =>
      '$mountRoot/${sanitizeMountName(deviceName)}';

  @override
  Future<PickedFolder?> pickFolder() async {
    final path = await directoryPicker();
    if (path == null || path.isEmpty) return null;
    return PickedFolder(displayName: _basename(path), path: path);
  }

  @override
  Future<bool> openDeviceFiles({
    required String deviceId,
    required String deviceName,
    String? mountLocation,
  }) =>
      launcher('xdg-open', [mountLocation ?? mountLocationFor(deviceName)]);

  @override
  Future<bool> openMountRoot() async {
    try {
      await Directory(mountRoot).create(recursive: true);
    } catch (_) {
      // Best-effort: xdg-open will report missing dirs itself.
    }
    return launcher('xdg-open', [mountRoot]);
  }

  @override
  Future<bool> openLocalFile(String filePath) =>
      launcher('xdg-open', [filePath]);

  Future<bool> _hasSystemdUnit() async {
    if (File(systemUnitPath).existsSync() ||
        File('$homeDir/.config/systemd/user/$serviceName').existsSync()) {
      return true;
    }
    try {
      final res = await commandRunner('systemctl', ['--user', 'cat', serviceName]);
      return res.exitCode == 0;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<BackgroundServiceStatus> getBackgroundServiceStatus() async {
    if (!await _hasSystemdUnit()) {
      return const BackgroundServiceStatus.unsupported();
    }
    try {
      final enabledRes = await commandRunner(
        'systemctl',
        ['--user', 'is-enabled', serviceName],
      );
      final activeRes = await commandRunner(
        'systemctl',
        ['--user', 'is-active', serviceName],
      );
      final lingerEnabled = username.isNotEmpty &&
          File('/var/lib/systemd/linger/$username').existsSync();
      return BackgroundServiceStatus(
        supported: true,
        enabled: enabledRes.exitCode == 0,
        active: activeRes.exitCode == 0,
        lingerEnabled: lingerEnabled,
      );
    } catch (_) {
      return const BackgroundServiceStatus.unsupported();
    }
  }

  Future<void> _syncAutostartOverride(bool enable) async {
    try {
      final overrideFile =
          File('$homeDir/.config/autostart/dev.crodef.app.desktop');
      if (enable) {
        if (await overrideFile.exists()) {
          await overrideFile.delete();
        }
      } else {
        await overrideFile.parent.create(recursive: true);
        await overrideFile.writeAsString(
          '[Desktop Entry]\nType=Application\nName=Crodef\nHidden=true\n',
        );
      }
    } catch (_) {
      // Best-effort: autostart override failure must not break systemd control.
    }
  }

  @override
  Future<bool> setBackgroundServiceEnabled(bool enable) async {
    try {
      if (enable) {
        await commandRunner('systemctl', ['--user', 'daemon-reload']);
        final res = await commandRunner(
          'systemctl',
          ['--user', 'enable', '--now', serviceName],
        );
        if (res.exitCode != 0) return false;
        if (username.isNotEmpty) {
          try {
            await commandRunner('loginctl', ['enable-linger', username]);
          } catch (_) {
            // Best-effort: linger may already be enabled by the .deb postinst script.
          }
        }
        await _syncAutostartOverride(true);
        return true;
      } else {
        final res = await commandRunner(
          'systemctl',
          ['--user', 'disable', '--now', serviceName],
        );
        if (res.exitCode != 0) return false;
        await _syncAutostartOverride(false);
        return true;
      }
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> restartBackgroundService() async {
    try {
      final res = await commandRunner(
        'systemctl',
        ['--user', 'reload-or-restart', serviceName],
      );
      return res.exitCode == 0;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> stopBackgroundService() async {
    try {
      final res = await commandRunner(
        'systemctl',
        ['--user', 'stop', serviceName],
      );
      return res.exitCode == 0;
    } catch (_) {
      return false;
    }
  }
}

/// Windows bridge: `explorer.exe \\crodef\<Device>`, WinFsp + Private firewall helpers,
/// and `HKCU\...\Run` startup registration.
class WindowsPlatformBridge extends PlatformBridge {
  WindowsPlatformBridge({
    ProcessLauncher? launcher,
    CommandRunner? commandRunner,
    DirectoryPicker? directoryPicker,
    String? executablePath,
  })  : launcher = launcher ?? _defaultLauncher,
        commandRunner = commandRunner ?? _defaultCommandRunner,
        directoryPicker = directoryPicker ?? _defaultDirectoryPicker,
        executablePath = executablePath ?? Platform.resolvedExecutable;

  static const String winFspDownloadUrl = 'https://winfsp.dev/rel/';
  static const String runRegistryKey =
      r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run';
  static const String runValueName = 'Crodef';

  final ProcessLauncher launcher;
  final CommandRunner commandRunner;
  final DirectoryPicker directoryPicker;
  final String executablePath;

  @override
  CrodefPlatform get platform => CrodefPlatform.windows;

  @override
  String get fileManagerName => 'Explorer';

  @override
  String get mountRoot => r'\\crodef';

  @override
  String mountLocationFor(String deviceName) =>
      '$mountRoot\\${sanitizeMountName(deviceName)}';

  @override
  Future<PickedFolder?> pickFolder() async {
    final path = await directoryPicker();
    if (path == null || path.isEmpty) return null;
    return PickedFolder(displayName: _basename(path), path: path);
  }

  @override
  Future<bool> openDeviceFiles({
    required String deviceId,
    required String deviceName,
    String? mountLocation,
  }) =>
      launcher('explorer.exe', [mountLocation ?? mountLocationFor(deviceName)]);

  @override
  Future<bool> openMountRoot() => launcher('explorer.exe', [mountRoot]);

  @override
  Future<bool> openLocalFile(String filePath) =>
      launcher('explorer.exe', [filePath]);

  @override
  Future<BackgroundServiceStatus> getBackgroundServiceStatus() async {
    try {
      final res = await commandRunner(
        'reg.exe',
        ['query', runRegistryKey, '/v', runValueName],
      );
      final enabled = res.exitCode == 0;
      return BackgroundServiceStatus(
        supported: true,
        enabled: enabled,
        active: enabled,
      );
    } catch (_) {
      return const BackgroundServiceStatus(
        supported: true,
        enabled: false,
        active: false,
      );
    }
  }

  @override
  Future<bool> setBackgroundServiceEnabled(bool enable) async {
    try {
      if (enable) {
        if (executablePath.isEmpty) return false;
        final res = await commandRunner(
          'reg.exe',
          [
            'add',
            runRegistryKey,
            '/v',
            runValueName,
            '/t',
            'REG_SZ',
            '/d',
            '"$executablePath" --background',
            '/f',
          ],
        );
        return res.exitCode == 0;
      } else {
        final res = await commandRunner(
          'reg.exe',
          [
            'delete',
            runRegistryKey,
            '/v',
            runValueName,
            '/f',
          ],
        );
        return res.exitCode == 0;
      }
    } catch (_) {
      return false;
    }
  }

  /// PowerShell arguments that run [command] elevated (UAC prompt).
  static List<String> elevatedPowerShellArgs(String command) {
    final escaped = command.replaceAll("'", "''");
    return [
      '-NoProfile',
      '-Command',
      'Start-Process powershell.exe -Verb RunAs -ArgumentList '
          "'-NoProfile','-Command','$escaped'",
    ];
  }

  @override
  Future<bool> launchFirewallHelper(String command) {
    if (command.trim().isEmpty) return Future.value(false);
    return launcher('powershell.exe', elevatedPowerShellArgs(command));
  }

  @override
  Future<bool> openWinFspDownload() =>
      launcher('explorer.exe', [winFspDownloadUrl]);
}

/// Fallback for unsupported hosts (macOS, web, tests).
class UnsupportedPlatformBridge extends PlatformBridge {
  const UnsupportedPlatformBridge();

  @override
  CrodefPlatform get platform => CrodefPlatform.other;

  @override
  String get fileManagerName => 'Files';

  @override
  String get mountRoot => '~/Crodef';

  @override
  String mountLocationFor(String deviceName) =>
      '$mountRoot/${sanitizeMountName(deviceName)}';

  @override
  Future<PickedFolder?> pickFolder() async => null;

  @override
  Future<bool> openDeviceFiles({
    required String deviceId,
    required String deviceName,
    String? mountLocation,
  }) async =>
      false;

  @override
  Future<bool> openMountRoot() async => false;
}
