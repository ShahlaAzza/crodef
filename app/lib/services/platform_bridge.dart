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

/// Launches an external process; returns `true` when it started successfully.
typedef ProcessLauncher = Future<bool> Function(
  String executable,
  List<String> arguments,
);

/// Opens a native directory picker; returns the chosen path or `null`.
typedef DirectoryPicker = Future<String?> Function();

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

  /// System tray + minimize-to-tray are available.
  bool get supportsTray => isDesktop;

  /// Native file manager name.
  String get fileManagerName;

  /// Primary "open remote device" button label.
  String get openFilesLabel => 'Buka di $fileManagerName';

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

  /// Android foreground host service (no-op on desktop).
  Future<bool> startHostService({int idleTimeoutMs = 0}) async => false;
  Future<bool> stopHostService() async => false;

  /// Android `NsdManager` discovery (desktop uses mDNS inside Rust core).
  Future<bool> startDiscovery() async => false;
  Future<bool> stopDiscovery() async => false;

  /// Windows: launches the elevated Private-profile firewall helper.
  Future<bool> launchFirewallHelper(String command) async => false;

  /// Windows: opens the WinFsp download page.
  Future<bool> openWinFspDownload() async => false;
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
}

/// Linux bridge: `xdg-open ~/Crodef/<Device>` + GTK folder picker.
class LinuxPlatformBridge extends PlatformBridge {
  LinuxPlatformBridge({
    ProcessLauncher? launcher,
    DirectoryPicker? directoryPicker,
    String? homeDir,
  })  : launcher = launcher ?? _defaultLauncher,
        directoryPicker = directoryPicker ?? _defaultDirectoryPicker,
        homeDir = homeDir ?? Platform.environment['HOME'] ?? '/tmp';

  final ProcessLauncher launcher;
  final DirectoryPicker directoryPicker;
  final String homeDir;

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
}

/// Windows bridge: `explorer.exe \\crodef\<Device>`, WinFsp + Private firewall helpers.
class WindowsPlatformBridge extends PlatformBridge {
  WindowsPlatformBridge({
    ProcessLauncher? launcher,
    DirectoryPicker? directoryPicker,
  })  : launcher = launcher ?? _defaultLauncher,
        directoryPicker = directoryPicker ?? _defaultDirectoryPicker;

  static const String winFspDownloadUrl = 'https://winfsp.dev/rel/';

  final ProcessLauncher launcher;
  final DirectoryPicker directoryPicker;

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
