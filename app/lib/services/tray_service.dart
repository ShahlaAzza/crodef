import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart' show Size;
import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

/// Abstraction over desktop window & system tray plugins for testability.
abstract class DesktopTrayAdapter {
  Future<void> initWindow({required String title, bool startHidden = false});
  Future<void> showWindow();
  Future<void> hideWindow();
  Future<void> destroyWindow();
  Future<void> setTrayIcon(String assetPath);
  Future<void> setTrayToolTip(String toolTip);
  Future<void> setTrayMenu(Menu menu);
  Future<void> popUpTrayMenu();
  Future<void> destroyTray();
  void addListeners(TrayListener trayListener, WindowListener windowListener);
  void removeListeners(
    TrayListener trayListener,
    WindowListener windowListener,
  );
}

class PluginDesktopTrayAdapter implements DesktopTrayAdapter {
  const PluginDesktopTrayAdapter();

  @override
  Future<void> initWindow({
    required String title,
    bool startHidden = false,
  }) async {
    await windowManager.ensureInitialized();
    const options = WindowOptions(
      size: Size(1080, 720),
      minimumSize: Size(760, 540),
      center: true,
      title: 'Crodef',
    );
    await windowManager.waitUntilReadyToShow(options, () async {
      await windowManager.setTitle(title);
      await windowManager.setPreventClose(true);
      if (startHidden) {
        await windowManager.hide();
      } else {
        await windowManager.show();
        await windowManager.focus();
      }
    });
  }

  @override
  Future<void> showWindow() async {
    if (await windowManager.isMinimized()) {
      await windowManager.restore();
    }
    await windowManager.show();
    await windowManager.focus();
  }

  @override
  Future<void> hideWindow() => windowManager.hide();

  @override
  Future<void> destroyWindow() async {
    try {
      await windowManager.setPreventClose(false);
    } catch (_) {}
    await windowManager.destroy();
  }

  @override
  Future<void> setTrayIcon(String assetPath) => trayManager.setIcon(assetPath);

  @override
  Future<void> setTrayToolTip(String toolTip) async {
    if (Platform.isLinux) return;
    await trayManager.setToolTip(toolTip);
  }

  @override
  Future<void> setTrayMenu(Menu menu) => trayManager.setContextMenu(menu);

  @override
  Future<void> popUpTrayMenu() async {
    if (Platform.isLinux) return;
    await trayManager.popUpContextMenu();
  }

  @override
  Future<void> destroyTray() => trayManager.destroy();

  @override
  void addListeners(TrayListener trayListener, WindowListener windowListener) {
    trayManager.addListener(trayListener);
    windowManager.addListener(windowListener);
  }

  @override
  void removeListeners(
    TrayListener trayListener,
    WindowListener windowListener,
  ) {
    trayManager.removeListener(trayListener);
    windowManager.removeListener(windowListener);
  }
}

/// Desktop system tray & minimize-to-tray controller.
class TrayService with TrayListener, WindowListener {
  TrayService({
    DesktopTrayAdapter? adapter,
    this.onToggleHost,
    this.onOpenMountRoot,
    this.onQuit,
    this.minimizeToTray = true,
  }) : _adapter = adapter ?? const PluginDesktopTrayAdapter();

  static const String keyShowWindow = 'show_window';
  static const String keyToggleHost = 'toggle_host';
  static const String keyOpenMountRoot = 'open_mount_root';
  static const String keyQuit = 'quit';

  static const String linuxTrayIconAsset = 'assets/icons/crodef_tray.png';
  static const String windowsTrayIconAsset = 'assets/icons/crodef_tray.ico';

  final DesktopTrayAdapter _adapter;
  Future<void> Function(bool enable)? onToggleHost;
  Future<void> Function()? onOpenMountRoot;
  Future<void> Function()? onQuit;
  bool minimizeToTray;

  bool _initialized = false;
  bool _quitting = false;
  bool _hostRunning = false;
  bool _serviceManaged = false;
  int _connectedCount = 0;
  String _mountRootLabel = '~/Crodef';
  String? _lastMenuSignature;

  bool get isInitialized => _initialized;

  static String trayIconAssetForCurrentOs() =>
      Platform.isWindows ? windowsTrayIconAsset : linuxTrayIconAsset;

  Future<void> initialize({
    bool hostRunning = false,
    bool serviceManaged = false,
    int connectedCount = 0,
    String mountRootLabel = '~/Crodef',
    bool isWindows = false,
    bool startHidden = false,
  }) async {
    if (_initialized) return;
    _hostRunning = hostRunning;
    _serviceManaged = serviceManaged;
    _connectedCount = connectedCount;
    _mountRootLabel = mountRootLabel;

    try {
      await _adapter.initWindow(title: 'Crodef', startHidden: startHidden);
      _adapter.addListeners(this, this);
      final asset = isWindows ? windowsTrayIconAsset : linuxTrayIconAsset;
      await _adapter.setTrayIcon(asset);
      try {
        await _adapter.setTrayToolTip('Crodef — LAN P2P Filesystem');
      } catch (_) {}
      await _rebuildMenu(force: true);
      _initialized = true;
    } catch (_) {
      // Headless / test / missing AppIndicator environments should not crash the app.
    }
  }

  Future<void> updateStatus({
    required bool hostRunning,
    bool? serviceManaged,
    required int connectedCount,
    String? mountRootLabel,
  }) async {
    _hostRunning = hostRunning;
    if (serviceManaged != null) _serviceManaged = serviceManaged;
    _connectedCount = connectedCount;
    if (mountRootLabel != null) _mountRootLabel = mountRootLabel;
    if (!_initialized) return;
    final active = _hostRunning || _serviceManaged;
    final hostLabel = active ? 'Host ON' : 'Host OFF';
    try {
      await _adapter.setTrayToolTip(
        'Crodef ($hostLabel • $connectedCount online)',
      );
    } catch (_) {}
    try {
      await _rebuildMenu();
    } catch (_) {}
  }

  Menu buildMenu() {
    final active = _hostRunning || _serviceManaged;
    final statusLabel = _serviceManaged
        ? 'Crodef — Service Active ($_connectedCount online)'
        : _hostRunning
            ? 'Crodef — Host Active ($_connectedCount online)'
            : 'Crodef — Service Stopped ($_connectedCount online)';
    return Menu(
      items: [
        MenuItem(
          key: 'status_header',
          label: statusLabel,
          disabled: true,
        ),
        MenuItem.separator(),
        MenuItem(key: keyShowWindow, label: 'Show Crodef'),
        MenuItem.checkbox(
          key: keyToggleHost,
          label: 'Host Sharing',
          checked: active,
        ),
        MenuItem(
          key: keyOpenMountRoot,
          label: 'Open $_mountRootLabel',
        ),
        MenuItem.separator(),
        MenuItem(key: keyQuit, label: 'Stop Service'),
      ],
    );
  }

  Future<void> _rebuildMenu({bool force = false}) async {
    final signature =
        '$_hostRunning|$_serviceManaged|$_connectedCount|$_mountRootLabel';
    if (!force && signature == _lastMenuSignature) return;
    await _adapter.setTrayMenu(buildMenu());
    _lastMenuSignature = signature;
  }

  Future<void> showWindow() async {
    try {
      await _adapter.showWindow();
    } catch (_) {}
  }

  Future<void> quit() async {
    if (_quitting) return;
    _quitting = true;
    try {
      await onQuit?.call();
    } finally {
      try {
        await _adapter.destroyTray();
      } catch (_) {}
      try {
        await _adapter.destroyWindow();
      } catch (_) {}
    }
  }

  @override
  void onTrayIconMouseDown() {
    unawaited(showWindow());
  }

  @override
  void onTrayIconRightMouseDown() {
    unawaited(_adapter.popUpTrayMenu());
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    switch (menuItem.key) {
      case keyShowWindow:
        unawaited(showWindow());
        break;
      case keyToggleHost:
        unawaited(onToggleHost?.call(!(_hostRunning || _serviceManaged)));
        break;
      case keyOpenMountRoot:
        unawaited(onOpenMountRoot?.call());
        break;
      case keyQuit:
        unawaited(quit());
        break;
    }
  }

  @override
  void onWindowClose() {
    if (_quitting) return;
    if (minimizeToTray && _initialized) {
      unawaited(_adapter.hideWindow());
    } else {
      unawaited(quit());
    }
  }

  Future<void> dispose() async {
    if (!_initialized) return;
    _adapter.removeListeners(this, this);
    _lastMenuSignature = null;
    _initialized = false;
  }
}
