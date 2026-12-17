import 'dart:async';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import 'models/models.dart';

import 'screens/devices_screen.dart';
import 'screens/pairing_screen.dart';
import 'screens/settings_screen.dart';
import 'screens/shared_folders_screen.dart';
import 'services/crodef_backend.dart';
import 'services/crodef_ffi_backend.dart';
import 'services/platform_bridge.dart';
import 'services/tray_service.dart';
import 'state/crodef_controller.dart';

Future<void> main([List<String> args = const <String>[]]) async {
  WidgetsFlutterBinding.ensureInitialized();

  final startInBackground =
      args.contains('--background') || args.contains('--minimized');
  final platform = PlatformBridge.forCurrentPlatform();
  final backend = CrodefFfiBackend.tryOpen() ?? _UnavailableCrodefBackend();
  final tray = platform.supportsTray ? TrayService() : null;
  final controller = CrodefController(
    backend: backend,
    platform: platform,
    trayService: tray,
  );
  unawaited(controller.initialize(startHidden: startInBackground));

  runApp(CrodefApp(controller: controller));
}

/// Root Material 3 application widget for Crodef.
class CrodefApp extends StatelessWidget {
  const CrodefApp({super.key, required this.controller});

  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Crodef',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorSchemeSeed: const Color(0xFF1565C0),
        brightness: Brightness.light,
      ),
      darkTheme: ThemeData(
        useMaterial3: true,
        colorSchemeSeed: const Color(0xFF64B5F6),
        brightness: Brightness.dark,
      ),
      home: CrodefHomeShell(controller: controller),
    );
  }
}

/// Main navigation shell across the 4 Crodef screens.
class CrodefHomeShell extends StatefulWidget {
  const CrodefHomeShell({super.key, required this.controller});

  final CrodefController controller;

  @override
  State<CrodefHomeShell> createState() => _CrodefHomeShellState();
}

class _CrodefHomeShellState extends State<CrodefHomeShell> {
  int _index = 0;

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) {
        final ctrl = widget.controller;
        final err = ctrl.errorMessage;
        final pages = [
          DevicesScreen(
            controller: ctrl,
            onOpenPairing: () => setState(() => _index = 2),
          ),
          SharedFoldersScreen(controller: ctrl),
          PairingScreen(controller: ctrl),
          SettingsScreen(controller: ctrl),
        ];

        return Scaffold(
          appBar: AppBar(
            title: const Text('Crodef'),
            actions: [
              if (ctrl.busy || ctrl.loading)
                const Padding(
                  padding: EdgeInsets.symmetric(horizontal: 12),
                  child: SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  ),
                ),
              IconButton(
                tooltip: 'Refresh',
                icon: const Icon(Icons.refresh),
                onPressed: ctrl.refreshState,
              ),
            ],
          ),
          body: Column(
            children: [
              if (err != null)
                MaterialBanner(
                  content: Text(err),
                  backgroundColor: Theme.of(context).colorScheme.errorContainer,
                  actions: [
                    TextButton(
                      onPressed: ctrl.clearMessages,
                      child: const Text('Dismiss'),
                    ),
                  ],
                ),
              Expanded(
                child: IndexedStack(index: _index, children: pages),
              ),
            ],
          ),
          bottomNavigationBar: NavigationBar(
            selectedIndex: _index,
            onDestinationSelected: (i) => setState(() => _index = i),
            destinations: const [
              NavigationDestination(
                icon: Icon(Icons.devices_outlined),
                selectedIcon: Icon(Icons.devices),
                label: 'Devices',
              ),
              NavigationDestination(
                icon: Icon(Icons.folder_outlined),
                selectedIcon: Icon(Icons.folder),
                label: 'Shared Folders',
              ),
              NavigationDestination(
                icon: Icon(Icons.qr_code_2_outlined),
                selectedIcon: Icon(Icons.qr_code_2),
                label: 'Pairing',
              ),
              NavigationDestination(
                icon: Icon(Icons.settings_outlined),
                selectedIcon: Icon(Icons.settings),
                label: 'Settings',
              ),
            ],
          ),
        );
      },
    );
  }
}

/// Fallback backend shown only if `libcrodef_ffi` cannot be loaded at runtime.
class _UnavailableCrodefBackend extends CrodefBackend {
  @override
  bool get isNative => false;

  Future<CrodefResult<T>> _missing<T>() async => CrodefResult.err(
        const CrodefError(
          'ENOENT',
          'Native libcrodef_ffi library could not be loaded.',
        ),
      );

  @override
  Future<CrodefResult<CrodefState>> init([
    CrodefInitConfig config = const CrodefInitConfig(),
  ]) =>
      _missing();

  @override
  Future<CrodefResult<bool>> shutdown() => _missing();

  @override
  Future<CrodefResult<CrodefState>> getState() => _missing();

  @override
  Future<CrodefResult<CrodefState>> setDeviceName(String name) => _missing();

  @override
  Future<CrodefResult<HostInfo>> startHost() => _missing();

  @override
  Future<CrodefResult<bool>> stopHost() => _missing();

  @override
  Future<CrodefResult<SharedFolder>> addShareJson(Map<String, dynamic> json) =>
      _missing();

  @override
  Future<CrodefResult<bool>> removeShare(String shareId) => _missing();

  @override
  Future<CrodefResult<bool>> setShareAccess(
    String shareId,
    String? deviceId,
    AccessLevel level,
  ) =>
      _missing();

  @override
  Future<CrodefResult<PairingQrSession>> startQrPairing({int port = 0}) =>
      _missing();

  @override
  Future<CrodefResult<TrustedDevice>> joinQrPairing(String qrUri) => _missing();

  @override
  Future<CrodefResult<PairingSasSession>> startSasPairing(SasTarget target) =>
      _missing();

  @override
  Future<CrodefResult<SasApproveResult>> approveSasPairing(
    String sessionId,
    bool approve,
  ) =>
      _missing();

  @override
  Future<CrodefResult<List<DiscoveredPeer>>> listDiscoveredPeers() =>
      _missing();

  @override
  Future<CrodefResult<DiscoveredPeer>> injectDiscoveredPeer(
    Map<String, dynamic> peerJson,
  ) =>
      _missing();

  @override
  Future<CrodefResult<bool>> removeDiscoveredPeer(String deviceId) =>
      _missing();

  @override
  Future<CrodefResult<List<TrustedDevice>>> listTrustedDevices() => _missing();

  @override
  Future<CrodefResult<bool>> revokeDevice(String deviceId) => _missing();

  @override
  Future<CrodefResult<MountInfo>> mountDevice(
    String deviceId, [
    MountOptions? options,
  ]) =>
      _missing();

  @override
  Future<CrodefResult<bool>> unmountDevice(String deviceId) => _missing();

  @override
  Future<CrodefResult<DesktopEnvStatus>> desktopEnvStatus() => _missing();

  @override
  Future<CrodefResult<MirrorStatus>> configureMirror(MirrorConfigInput config) =>
      _missing();

  @override
  Future<CrodefResult<bool>> removeMirror(
    String deviceId, {
    bool deleteLocalFiles = false,
  }) =>
      _missing();

  @override
  Future<CrodefResult<MirrorStatus>> syncMirrorNow(String deviceId) =>
      _missing();

  @override
  Future<CrodefResult<List<MirrorStatus>>> listMirrors() => _missing();

  @override
  Future<CrodefResult<WebDavHubInfo>> rotateWebdavPassword() => _missing();

  @override
  Future<CrodefResult<VfsMetadata>> clientStat(String deviceId, String vpath) =>
      _missing();

  @override
  Future<CrodefResult<List<VfsDirEntry>>> clientReaddir(
    String deviceId,
    String vpath,
  ) =>
      _missing();

  @override
  Future<CrodefResult<ClientReadResult>> clientReadAt(
    String deviceId,
    String vpath,
    int offset,
    int length,
  ) =>
      _missing();

  @override
  Future<CrodefResult<int>> clientWriteAt(
    String deviceId,
    String vpath,
    int offset,
    Uint8List data,
  ) =>
      _missing();

  @override
  Future<CrodefResult<bool>> clientCreate(
    String deviceId,
    String vpath, {
    required bool isDir,
  }) =>
      _missing();

  @override
  Future<CrodefResult<bool>> clientMkdir(String deviceId, String vpath) =>
      _missing();

  @override
  Future<CrodefResult<bool>> clientRename(
    String deviceId,
    String oldVpath,
    String newVpath,
  ) =>
      _missing();

  @override
  Future<CrodefResult<bool>> clientDelete(
    String deviceId,
    String vpath, {
    bool recursive = false,
  }) =>
      _missing();
}
