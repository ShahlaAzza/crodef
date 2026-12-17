import 'dart:convert';
import 'dart:io';

import 'package:crodef/models/models.dart';
import 'package:crodef/services/platform_bridge.dart';
import 'package:crodef/services/tray_service.dart';
import 'package:crodef/state/crodef_controller.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tray_manager/tray_manager.dart';

import 'fake_crodef_backend.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Crodef typed models', () {
    test('parses NodeStateSnapshot JSON envelope and derived helpers', () {
      final raw = jsonDecode('''
      {
        "ok": true,
        "data": {
          "initialized": true,
          "data_dir": "/tmp/crodef",
          "device_id": "node-1",
          "fingerprint": "ABCD-1234-EFGH-5678",
          "device_name": "ThinkPad",
          "os": "linux",
          "bind_ip": "0.0.0.0",
          "sftp_port": 22440,
          "pair_port": 22441,
          "host_running": true,
          "host_addr": "0.0.0.0:22440",
          "connected_devices": ["peer-1"],
          "shares": [
            {
              "id": "s1",
              "name": "Projects",
              "backend": {"posix_path": "/home/s/Projects"},
              "default_access": "read_only",
              "per_device_access": {"peer-1": "read_write"},
              "enabled": true
            }
          ],
          "trusted_devices": [
            {
              "id": "peer-1",
              "name": "Pixel",
              "os": "android",
              "ed25519_pubkey": [1, 2, 3],
              "fingerprint": "1111-2222-3333-4444",
              "paired_at_unix": 1700000000,
              "last_addrs": ["192.168.1.50"],
              "default_access": "none",
              "revoked": false
            }
          ],
          "discovered_peers": [],
          "pending_sas": [],
          "client_connections": [],
          "mounts": [],
          "android_host_backend": "saf"
        }
      }
      ''');

      final res = CrodefResult.fromEnvelopeMap<CrodefState>(
        raw,
        (d) => CrodefState.fromJson(asJsonMap(d)),
      );
      expect(res.isOk, isTrue);
      final state = res.valueOrThrow;
      expect(state.deviceName, 'ThinkPad');
      expect(state.os, OsType.linux);
      expect(state.shares.single.effectiveAccessFor('peer-1'), AccessLevel.readWrite);
      expect(state.shares.single.effectiveAccessFor('other'), AccessLevel.readOnly);
      expect(state.isDeviceOnline('peer-1'), isTrue);
      expect(
        state.endpointFor(state.trustedDevices.single),
        '192.168.1.50:22440',
      );
    });

    test('parses failure envelope and formats SAS + QR URI preview', () {
      final errRes = CrodefResult.fromEnvelopeMap<bool>(
        {
          'ok': false,
          'error': {'code': 'PairingExpired', 'message': 'QR window expired'},
        },
        (_) => true,
      );
      expect(errRes.isErr, isTrue);
      expect(errRes.errorOrNull?.code, 'PairingExpired');
      expect(formatSasCode('094218'), '094-218');

      final preview = PairingUriPreview.tryParse(
        'crodef://pair?v=1&ip=192.168.1.77&port=22441&fp=AA11-BB22&tok=abc123&name=StudioPC&os=windows',
      );
      expect(preview, isNotNull);
      expect(preview!.deviceName, 'StudioPC');
      expect(preview.os, OsType.windows);
      expect(preview.fingerprint, 'AA11-BB22');
      expect(PairingUriPreview.tryParse('https://example.com'), isNull);
    });

    test('parses optional active_sessions and formats byte counts', () {
      final stateWithoutSessions = CrodefState.fromJson(const {
        'device_id': 'node-1',
        'fingerprint': 'AAAA',
        'device_name': 'Laptop',
        'os': 'linux',
      });
      expect(stateWithoutSessions.activeSessions, isEmpty);

      final stateWithSessions = CrodefState.fromJson(const {
        'device_id': 'node-1',
        'fingerprint': 'AAAA',
        'device_name': 'Laptop',
        'os': 'linux',
        'active_sessions': [
          {
            'device_id': 'peer-9',
            'device_name': 'Pixel-9',
            'remote_addr': '192.168.1.44:51234',
            'connected_at_unix': 1700001234,
            'bytes_read': 2048,
            'bytes_written': 1048576,
          },
        ],
      });
      expect(stateWithSessions.activeSessions.length, 1);
      final s = stateWithSessions.activeSessions.single;
      expect(s.deviceId, 'peer-9');
      expect(s.deviceName, 'Pixel-9');
      expect(s.remoteAddr, '192.168.1.44:51234');
      expect(s.connectedAtUnix, 1700001234);
      expect(s.bytesRead, 2048);
      expect(s.bytesWritten, 1048576);
      expect(formatBytes(512), '512 B');
      expect(formatBytes(2048), '2.0 KB');
      expect(formatBytes(1048576), '1.0 MB');
    });

    test('MountInfo parses desktop and Android WebDAV fields with encoded auth URL', () {
      final desktopMount = MountInfo.fromJson(const {
        'device_id': 'dev-1',
        'device_name': 'ThinkPad',
        'location': '/home/s/Crodef/ThinkPad',
        'mounted': true,
      });
      expect(desktopMount.mountKind, isNull);
      expect(desktopMount.isAndroidWebDav, isFalse);
      expect(desktopMount.webdavAuthenticatedUrl, isNull);

      final fuseMount = MountInfo.fromJson(const {
        'device_id': 'dev-1',
        'device_name': 'ThinkPad',
        'location': '/home/s/Crodef/ThinkPad',
        'mounted': true,
        'mount_kind': 'fuse3',
      });
      expect(fuseMount.isAndroidWebDav, isFalse);

      final webdavMount = MountInfo.fromJson(const {
        'device_id': 'dev-2',
        'device_name': 'StudioPC',
        'location': 'http://127.0.0.1:45555/',
        'mounted': true,
        'mount_kind': 'android_webdav',
        'webdav_url': 'http://127.0.0.1:45555/',
        'webdav_username': 'crodef',
        'webdav_password': 'p@ss/word:1%',
      });
      expect(webdavMount.isAndroidWebDav, isTrue);
      expect(
        webdavMount.webdavAuthenticatedUrl,
        'http://crodef:p%40ss%2Fword%3A1%25@127.0.0.1:45555/',
      );

      final unauthMount = MountInfo.fromJson(const {
        'device_id': 'dev-3',
        'device_name': 'NAS',
        'location': 'http://127.0.0.1:46666/',
        'mounted': true,
        'mount_kind': 'android_webdav',
        'webdav_url': 'http://127.0.0.1:46666/',
      });
      expect(unauthMount.isAndroidWebDav, isTrue);
      expect(unauthMount.webdavAuthenticatedUrl, 'http://127.0.0.1:46666/');

      const emptyOpts = MountOptions();
      expect(emptyOpts.isEmpty, isTrue);
      expect(emptyOpts.toJson(), isEmpty);

      const webdavOpts = MountOptions(
        webdavPort: 42440,
        webdavAuthRequired: false,
      );
      expect(webdavOpts.isEmpty, isFalse);
      expect(webdavOpts.toJson(), {
        'webdav_port': 42440,
        'webdav_auth_required': false,
      });
    });

    test('parses WebDavHubInfo, MirrorConfigInput, MirrorStatus, and backwards-compatible CrodefState', () {
      const hubJson = {
        'active': true,
        'url': 'http://127.0.0.1:22448/',
        'port': 22448,
        'auth_required': true,
        'username': 'crodef',
        'password': 's@fe/pass:1',
        'mounted_devices': ['dev-1'],
      };
      final hub = WebDavHubInfo.fromJson(hubJson);
      expect(hub.active, isTrue);
      expect(hub.url, 'http://127.0.0.1:22448/');
      expect(hub.port, 22448);
      expect(hub.mountedDevices, ['dev-1']);
      expect(
        hub.authenticatedUrl,
        'http://crodef:s%40fe%2Fpass%3A1@127.0.0.1:22448/',
      );

      const cfg = MirrorConfigInput(
        deviceId: 'dev-1',
        localDir: '/storage/emulated/0/Crodef/ThinkPad',
        remoteShares: ['Docs'],
        mode: MirrorMode.twoWay,
        maxFileSizeMb: 500,
        enabled: true,
        autoSyncIntervalSecs: 45,
      );
      expect(cfg.toJson(), {
        'device_id': 'dev-1',
        'local_dir': '/storage/emulated/0/Crodef/ThinkPad',
        'remote_shares': ['Docs'],
        'mode': 'two_way',
        'max_file_size_mb': 500,
        'enabled': true,
        'auto_sync_interval_secs': 45,
      });

      final state = CrodefState.fromJson({
        'device_id': 'node-1',
        'fingerprint': 'AAAA',
        'device_name': 'Phone',
        'os': 'android',
        'webdav_hub': hubJson,
        'mirrors': [
          {
            'device_id': 'dev-1',
            'device_name': 'ThinkPad',
            'local_dir': '/storage/emulated/0/Crodef/ThinkPad',
            'remote_shares': ['Docs'],
            'mode': 'two_way',
            'max_file_size_mb': 500,
            'enabled': true,
            'auto_sync_interval_secs': 45,
            'syncing': false,
            'last_sync_unix': 1700001234,
            'files_synced': 5,
            'bytes_synced': 4096,
            'skipped_oversized': 1,
            'skipped_readonly': 2,
            'conflicts': 1,
            'last_error': null,
            'touched_local_paths': ['/storage/emulated/0/Crodef/ThinkPad/a.txt'],
          },
        ],
      });
      expect(state.webdavHub?.port, 22448);
      final mirror = state.mirrorFor('dev-1');
      expect(mirror, isNotNull);
      expect(mirror!.mode, MirrorMode.twoWay);
      expect(mirror.filesSynced, 5);
      expect(mirror.skippedOversized, 1);
      expect(mirror.skippedReadonly, 2);
      expect(mirror.conflicts, 1);
      expect(
        mirror.touchedLocalPaths,
        ['/storage/emulated/0/Crodef/ThinkPad/a.txt'],
      );
      expect(state.mirrorFor('missing'), isNull);

      final legacy = CrodefState.fromJson(const {
        'device_id': 'node-1',
        'fingerprint': 'AAAA',
        'device_name': 'Phone',
        'os': 'android',
      });
      expect(legacy.mirrors, isEmpty);
      expect(legacy.webdavHub, isNull);
    });
  });

  group('PlatformBridge & Android MethodChannel', () {
    test('AndroidPlatformBridge calls exact MainActivity.kt channel methods', () async {
      final calls = <MethodCall>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      const channel = MethodChannel(AndroidPlatformBridge.channelName);

      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        switch (call.method) {
          case 'initNode':
            return '{"ok":true,"data":{"device_id":"a1","fingerprint":"FFFF","device_name":"Phone","os":"android"}}';
          case 'pickSafFolder':
            return {
              'treeUri': 'content://com.android.externalstorage.documents/tree/primary%3ADownload',
              'displayName': 'Download',
              'posixPath': '/storage/emulated/0/Download',
            };
          case 'hasAllFilesAccess':
            return false;
          case 'requestAllFilesAccess':
            return true;
          case 'openSystemFiles':
          case 'startHostService':
          case 'stopHostService':
          case 'startNsdDiscovery':
          case 'stopNsdDiscovery':
            return true;
          default:
            return null;
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final bridge = AndroidPlatformBridge();
      expect(bridge.openFilesLabel, 'Open in System Files');
      expect(await bridge.initNode(), contains('Phone'));

      final folder = await bridge.pickFolder();
      expect(folder?.displayName, 'Download');
      expect(folder?.treeUri, startsWith('content://'));
      expect(folder?.path, '/storage/emulated/0/Download');

      expect(await bridge.hasAllFilesAccess(), isFalse);
      expect(await bridge.requestAllFilesAccess(), isTrue);
      expect(
        await bridge.openDeviceFiles(deviceId: 'd1', deviceName: 'Laptop'),
        isTrue,
      );
      expect(await bridge.startHostService(idleTimeoutMs: 900000), isTrue);
      expect(await bridge.stopHostService(), isTrue);
      expect(await bridge.startDiscovery(), isTrue);
      expect(await bridge.stopDiscovery(), isTrue);

      expect(calls.map((c) => c.method), [
        'initNode',
        'pickSafFolder',
        'hasAllFilesAccess',
        'requestAllFilesAccess',
        'openSystemFiles',
        'startHostService',
        'stopHostService',
        'startNsdDiscovery',
        'stopNsdDiscovery',
      ]);
      expect(calls[4].arguments, {'deviceId': 'd1'});
      expect(calls[5].arguments, {'idleTimeoutMs': 900000});
    });

    test('AndroidPlatformBridge invokes mount prefs, notifyMountsChanged, and pinDeviceShortcut channels', () async {
      final calls = <MethodCall>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      const channel = MethodChannel(AndroidPlatformBridge.channelName);

      var onlyShowMounted = true;
      var webdavAuthRequired = true;

      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        switch (call.method) {
          case 'notifyMountsChanged':
            return true;
          case 'getAndroidMountPrefs':
            return {
              'onlyShowMounted': onlyShowMounted,
              'webdavAuthRequired': webdavAuthRequired,
            };
          case 'setAndroidMountPrefs':
            final args = (call.arguments as Map?) ?? const {};
            if (args.containsKey('onlyShowMounted')) {
              onlyShowMounted = args['onlyShowMounted'] as bool;
            }
            if (args.containsKey('webdavAuthRequired')) {
              webdavAuthRequired = args['webdavAuthRequired'] as bool;
            }
            return {
              'onlyShowMounted': onlyShowMounted,
              'webdavAuthRequired': webdavAuthRequired,
            };
          case 'pinDeviceShortcut':
            return true;
          default:
            return null;
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final bridge = AndroidPlatformBridge();
      expect(bridge.supportsDesktopMounts, isFalse);
      expect(bridge.supportsMounts, isTrue);
      expect(bridge.mountLocationFor('ThinkPad'), 'System Files › ThinkPad');
      expect(const UnsupportedPlatformBridge().supportsMounts, isFalse);
      expect(LinuxPlatformBridge().supportsMounts, isTrue);
      expect(WindowsPlatformBridge().supportsMounts, isTrue);

      expect(await bridge.notifyMountsChanged(2), isTrue);
      final initialPrefs = await bridge.getAndroidMountPrefs();
      expect(initialPrefs.onlyShowMounted, isTrue);
      expect(initialPrefs.webdavAuthRequired, isTrue);

      final updatedPrefs = await bridge.setAndroidMountPrefs(
        onlyShowMounted: false,
        webdavAuthRequired: false,
      );
      expect(updatedPrefs.onlyShowMounted, isFalse);
      expect(updatedPrefs.webdavAuthRequired, isFalse);

      expect(
        await bridge.pinDeviceShortcut(
          deviceId: 'dev-1',
          deviceName: 'ThinkPad',
        ),
        isTrue,
      );

      expect(calls.map((c) => c.method), [
        'notifyMountsChanged',
        'getAndroidMountPrefs',
        'setAndroidMountPrefs',
        'pinDeviceShortcut',
      ]);
      expect(calls[0].arguments, {'mountedCount': 2});
      expect(calls[2].arguments, {
        'onlyShowMounted': false,
        'webdavAuthRequired': false,
      });
      expect(calls[3].arguments, {
        'deviceId': 'dev-1',
        'deviceName': 'ThinkPad',
      });
    });

    test('AndroidPlatformBridge invokes mirror root, openLocalMirrorFolder, and scanLocalMirror channels', () async {
      final calls = <MethodCall>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      const channel = MethodChannel(AndroidPlatformBridge.channelName);

      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        switch (call.method) {
          case 'getDefaultMirrorRoot':
            return '/storage/emulated/0/Crodef';
          case 'openLocalMirrorFolder':
          case 'scanLocalMirror':
            return true;
          default:
            return null;
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final bridge = AndroidPlatformBridge();
      expect(
        await bridge.getDefaultMirrorRoot(),
        '/storage/emulated/0/Crodef',
      );
      expect(
        await bridge.openLocalMirrorFolder('/storage/emulated/0/Crodef/ThinkPad'),
        isTrue,
      );
      expect(
        await bridge.scanLocalMirror([
          '/storage/emulated/0/Crodef/ThinkPad/Docs/file.txt',
        ]),
        isTrue,
      );

      expect(calls.map((c) => c.method), [
        'getDefaultMirrorRoot',
        'openLocalMirrorFolder',
        'scanLocalMirror',
      ]);
      expect(
        calls[1].arguments,
        {'path': '/storage/emulated/0/Crodef/ThinkPad'},
      );
      expect(calls[2].arguments, {
        'paths': ['/storage/emulated/0/Crodef/ThinkPad/Docs/file.txt'],
      });
    });

    test('LinuxPlatformBridge & WindowsPlatformBridge open native explorers', () async {
      final linuxCalls = <(String, List<String>)>[];
      final linux = LinuxPlatformBridge(
        homeDir: '/home/alice',
        launcher: (exe, args) async {
          linuxCalls.add((exe, args));
          return true;
        },
        directoryPicker: () async => '/home/alice/Shared',
      );
      expect(linux.openFilesLabel, 'Open in Files');
      expect(linux.mountLocationFor('Work Laptop'), '/home/alice/Crodef/Work Laptop');
      await linux.openDeviceFiles(deviceId: '1', deviceName: 'Work Laptop');
      expect(linuxCalls.single.$1, 'xdg-open');
      expect(linuxCalls.single.$2, ['/home/alice/Crodef/Work Laptop']);

      final winCalls = <(String, List<String>)>[];
      final win = WindowsPlatformBridge(
        launcher: (exe, args) async {
          winCalls.add((exe, args));
          return true;
        },
        directoryPicker: () async => r'C:\Users\alice\Docs',
      );
      expect(win.openFilesLabel, 'Open in Explorer');
      await win.openDeviceFiles(deviceId: '2', deviceName: 'NAS');
      await win.launchFirewallHelper(
        'New-NetFirewallRule -DisplayName "Crodef" -Profile Private',
      );
      expect(winCalls[0].$1, 'explorer.exe');
      expect(winCalls[0].$2, [r'\\crodef\NAS']);
      expect(winCalls[1].$1, 'powershell.exe');
      expect(winCalls[1].$2.join(' '), contains('-Verb RunAs'));
    });

    test('LinuxPlatformBridge uses reload-or-restart and WindowsPlatformBridge uses reg.exe', () async {
      final linuxCmds = <(String, List<String>)>[];
      final linux = LinuxPlatformBridge(
        homeDir: '/home/alice',
        commandRunner: (exe, args) async {
          linuxCmds.add((exe, args));
          return ProcessResult(0, 0, '', '');
        },
      );
      expect(await linux.restartBackgroundService(), isTrue);
      expect(linuxCmds.single.$1, 'systemctl');
      expect(linuxCmds.single.$2, ['--user', 'reload-or-restart', 'crodef.service']);

      final winCmds = <(String, List<String>)>[];
      var regPresent = false;
      final win = WindowsPlatformBridge(
        executablePath: r'C:\Program Files\Crodef\crodef.exe',
        commandRunner: (exe, args) async {
          winCmds.add((exe, args));
          if (args.first == 'query') {
            return ProcessResult(0, regPresent ? 0 : 1, '', '');
          }
          if (args.first == 'add') {
            regPresent = true;
            return ProcessResult(0, 0, '', '');
          }
          if (args.first == 'delete') {
            regPresent = false;
            return ProcessResult(0, 0, '', '');
          }
          return ProcessResult(0, 1, '', '');
        },
      );

      final before = await win.getBackgroundServiceStatus();
      expect(before.supported, isTrue);
      expect(before.enabled, isFalse);

      expect(await win.setBackgroundServiceEnabled(true), isTrue);
      final enabled = await win.getBackgroundServiceStatus();
      expect(enabled.enabled, isTrue);

      expect(await win.setBackgroundServiceEnabled(false), isTrue);
      final after = await win.getBackgroundServiceStatus();
      expect(after.enabled, isFalse);

      expect(winCmds[0].$1, 'reg.exe');
      expect(winCmds[0].$2, ['query', WindowsPlatformBridge.runRegistryKey, '/v', 'Crodef']);
      expect(winCmds[1].$2, [
        'add',
        WindowsPlatformBridge.runRegistryKey,
        '/v',
        'Crodef',
        '/t',
        'REG_SZ',
        '/d',
        r'"C:\Program Files\Crodef\crodef.exe" --background',
        '/f',
      ]);
      expect(winCmds[3].$2, [
        'delete',
        WindowsPlatformBridge.runRegistryKey,
        '/v',
        'Crodef',
        '/f',
      ]);
    });

    test('LinuxPlatformBridge stopBackgroundService and autostart override sync', () async {
      final tempHome = await Directory.systemTemp.createTemp('crodef_home_');
      addTearDown(() async {
        if (await tempHome.exists()) await tempHome.delete(recursive: true);
      });

      final linuxCmds = <(String, List<String>)>[];
      final linux = LinuxPlatformBridge(
        homeDir: tempHome.path,
        username: 'alice',
        commandRunner: (exe, args) async {
          linuxCmds.add((exe, args));
          return ProcessResult(0, 0, '', '');
        },
      );

      expect(await linux.stopBackgroundService(), isTrue);
      expect(linuxCmds.last.$1, 'systemctl');
      expect(linuxCmds.last.$2, ['--user', 'stop', 'crodef.service']);

      final overrideFile = File(
        '${tempHome.path}/.config/autostart/dev.crodef.app.desktop',
      );
      expect(await linux.setBackgroundServiceEnabled(false), isTrue);
      expect(await overrideFile.exists(), isTrue);
      expect(await overrideFile.readAsString(), contains('Hidden=true'));

      expect(await linux.setBackgroundServiceEnabled(true), isTrue);
      expect(await overrideFile.exists(), isFalse);
    });
  });

  group('TrayService & CrodefController', () {
    test('TrayService hides on close and calls shutdown on Quit', () async {
      final adapter = FakeDesktopTrayAdapter();
      var quitCalled = false;
      var hostToggledTo = false;
      final tray = TrayService(
        adapter: adapter,
        onToggleHost: (enable) async => hostToggledTo = enable,
        onQuit: () async => quitCalled = true,
      );

      await tray.initialize(hostRunning: false, connectedCount: 1);
      expect(adapter.windowInitialized, isTrue);
      expect(adapter.lastMenu?.items?.length, 7);

      tray.onWindowClose();
      expect(adapter.windowVisible, isFalse);
      expect(quitCalled, isFalse);

      tray.onTrayMenuItemClick(MenuItem(key: TrayService.keyToggleHost));
      expect(hostToggledTo, isTrue);

      tray.onTrayMenuItemClick(MenuItem(key: TrayService.keyQuit));
      await Future<void>.delayed(Duration.zero);
      expect(quitCalled, isTrue);
      expect(adapter.trayDestroyed, isTrue);
      expect(adapter.windowDestroyed, isTrue);
    });

    test('TrayService and CrodefController support hidden background startup', () async {
      final trayAdapter = FakeDesktopTrayAdapter();
      final trayOnly = TrayService(adapter: trayAdapter);
      await trayOnly.initialize(startHidden: true);
      expect(trayAdapter.windowInitialized, isTrue);
      expect(trayAdapter.windowVisible, isFalse);

      await trayOnly.showWindow();
      expect(trayAdapter.windowVisible, isTrue);

      final bgAdapter = FakeDesktopTrayAdapter();
      final bgTray = TrayService(adapter: bgAdapter);
      final backend = FakeCrodefBackend(
        initialState: FakeCrodefBackend.defaultState().copyWith(
          hostRunning: false,
        ),
      );
      final platform = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.windows,
      );
      final controller = CrodefController(
        backend: backend,
        platform: platform,
        trayService: bgTray,
      );
      addTearDown(controller.dispose);

      await controller.initialize(startPolling: false, startHidden: true);
      expect(bgAdapter.windowInitialized, isTrue);
      expect(bgAdapter.windowVisible, isFalse);
      expect(controller.state?.hostRunning, isTrue);
      expect(backend.startHostCalls, 1);
    });

    test('CrodefController coordinates host, shares, mounts, and revocation', () async {
      final backend = FakeCrodefBackend();
      final platform = FakePlatformBridge();
      final controller = CrodefController(
        backend: backend,
        platform: platform,
      );
      addTearDown(controller.dispose);

      await controller.initialize(startPolling: false);
      expect(controller.state?.deviceName, 'MyLaptop');

      await controller.setDeviceName('StudioLinux');
      expect(controller.state?.deviceName, 'StudioLinux');

      await controller.pickAndAddShare();
      expect(controller.state?.shares.length, 2);

      final device = controller.state!.activeTrustedDevices.first;
      await controller.openDeviceFiles(device);
      expect(backend.mountCalls, [device.id]);
      expect(platform.openedTargets, ['/home/user/Crodef/Pixel-9']);

      await controller.revokeDevice(device.id);
      expect(
        controller.state?.activeTrustedDevices.any((d) => d.id == device.id),
        isFalse,
      );
    });

    test('CrodefController persists auto-mount, auto-mounts on refresh, hot-reloads on pairing/revoke, and disconnects peers', () async {
      final tempDir = await Directory.systemTemp.createTemp('crodef_prefs_');
      addTearDown(() async {
        if (await tempDir.exists()) await tempDir.delete(recursive: true);
      });

      final initialState = CrodefState(
        dataDir: tempDir.path,
        deviceId: 'dev-local-1',
        fingerprint: 'AAAA-BBBB-CCCC-DDDD',
        deviceName: 'MyLaptop',
        os: OsType.linux,
        hostRunning: true,
        trustedDevices: const [
          TrustedDevice(
            id: 'dev-phone-1',
            name: 'Pixel-9',
            os: OsType.android,
            fingerprint: '1111-2222-3333-4444',
          ),
        ],
        activeSessions: const [
          ActiveSession(
            deviceId: 'dev-phone-1',
            deviceName: 'Pixel-9',
            remoteAddr: '192.168.1.44:50001',
            connectedAtUnix: 1700000000,
            bytesRead: 4096,
            bytesWritten: 512,
          ),
        ],
      );
      final backend = FakeCrodefBackend(initialState: initialState);
      final platform = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.linux,
        backgroundServiceEnabled: true,
      );
      final controller = CrodefController(
        backend: backend,
        platform: platform,
      );
      addTearDown(controller.dispose);

      await controller.initialize(startPolling: false);

      // Enable auto-mount while offline -> saved to disk, not mounted yet.
      await controller.setAutoMountEnabled('dev-phone-1', true);
      expect(controller.isAutoMountEnabled('dev-phone-1'), isTrue);
      expect(backend.mountCalls, isEmpty);

      // Device comes online -> refreshState auto-mounts once.
      backend.state = backend.state.copyWith(
        connectedDevices: const ['dev-phone-1'],
      );
      await controller.refreshState();
      expect(backend.mountCalls, ['dev-phone-1']);

      // Subsequent refresh does not duplicate mount.
      await controller.refreshState();
      expect(backend.mountCalls, ['dev-phone-1']);

      // Disconnect peer session.
      expect(await controller.disconnectPeer('dev-phone-1'), isTrue);
      expect(backend.disconnectCalls, ['dev-phone-1']);
      expect(controller.state?.activeSessions, isEmpty);

      // Pairing and revocation trigger Linux background service hot-reload.
      final beforeReloads = platform.restartBackgroundServiceCalls;
      await controller.joinQrPairing(
        'crodef://pair?v=1&ip=192.168.1.55&port=22441&fp=CAFE-BABE&tok=abcd&name=NasBox&os=linux',
      );
      expect(platform.restartBackgroundServiceCalls, beforeReloads + 1);

      await controller.revokeDevice('dev-phone-1');
      expect(platform.restartBackgroundServiceCalls, beforeReloads + 2);
      expect(controller.isAutoMountEnabled('dev-phone-1'), isFalse);
    });

    test('TrayService tolerates setToolTip error, uses Stop Service, and deduplicates menu rebuilds', () async {
      final adapter = FakeDesktopTrayAdapter()..throwOnSetToolTip = true;
      final tray = TrayService(adapter: adapter);

      await tray.initialize(hostRunning: false, connectedCount: 0);
      expect(tray.isInitialized, isTrue);
      expect(adapter.setMenuCalls, 1);
      final items = adapter.lastMenu?.items ?? const <MenuItem>[];
      expect(items.length, 7);
      expect(items.first.label, 'Crodef — Service Stopped (0 online)');
      expect(items.last.key, TrayService.keyQuit);
      expect(items.last.label, 'Stop Service');

      tray.onWindowClose();
      expect(adapter.windowVisible, isFalse);

      await tray.updateStatus(
        hostRunning: false,
        serviceManaged: false,
        connectedCount: 0,
      );
      expect(adapter.setMenuCalls, 1);

      await tray.updateStatus(
        hostRunning: true,
        serviceManaged: false,
        connectedCount: 2,
      );
      expect(adapter.setMenuCalls, 2);
      expect(
        adapter.lastMenu?.items?.first.label,
        'Crodef — Host Active (2 online)',
      );
    });

    test('TrayService serviceManaged shows Service Active, checked Host Sharing, and toggles off', () async {
      final adapter = FakeDesktopTrayAdapter();
      bool? toggledTo;
      final tray = TrayService(
        adapter: adapter,
        onToggleHost: (enable) async => toggledTo = enable,
      );

      await tray.initialize(
        hostRunning: false,
        serviceManaged: true,
        connectedCount: 3,
      );
      final items = adapter.lastMenu?.items ?? const <MenuItem>[];
      expect(items.first.label, 'Crodef — Service Active (3 online)');
      final toggleItem = items.firstWhere(
        (m) => m.key == TrayService.keyToggleHost,
      );
      expect(toggleItem.checked, isTrue);

      tray.onTrayMenuItemClick(MenuItem(key: TrayService.keyToggleHost));
      expect(toggledTo, isFalse);
    });

    test('CrodefController stopServiceAndShutdown and toggleHostSharing(false) stop crodef.service', () async {
      final adapter = FakeDesktopTrayAdapter();
      final tray = TrayService(adapter: adapter);
      final backend = FakeCrodefBackend(
        initialState: FakeCrodefBackend.defaultState().copyWith(
          hostRunning: false,
        ),
      );
      final platform = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.linux,
        backgroundServiceEnabled: true,
        backgroundServiceActive: true,
      );
      final controller = CrodefController(
        backend: backend,
        platform: platform,
        trayService: tray,
      );
      addTearDown(controller.dispose);

      await controller.initialize(startPolling: false);
      expect(controller.isHostServiceManaged, isTrue);
      expect(controller.isHostEffectivelyRunning, isTrue);

      expect(await controller.toggleHostSharing(false), isTrue);
      expect(platform.stopBackgroundServiceCalls, 1);
      expect(backend.stopHostCalls, 0);
      expect(controller.isHostServiceManaged, isFalse);

      await controller.stopServiceAndShutdown();
      expect(backend.shutdownCalls, 1);
      expect(platform.stopBackgroundServiceCalls, 2);
    });

    test('CrodefController handles Android mounts, WebDAV prefs, auto-mount, notifyMountsChanged, and shortcuts', () async {
      final initialState = CrodefState(
        deviceId: 'dev-android-1',
        fingerprint: 'AAAA-BBBB-CCCC-DDDD',
        deviceName: 'Pixel-9',
        os: OsType.android,
        hostRunning: false,
        connectedDevices: const ['dev-pc-1'],
        trustedDevices: const [
          TrustedDevice(
            id: 'dev-pc-1',
            name: 'Workstation',
            os: OsType.linux,
            fingerprint: '1111-2222-3333-4444',
          ),
          TrustedDevice(
            id: 'dev-win-2',
            name: 'GamingPC',
            os: OsType.windows,
            fingerprint: '5555-6666-7777-8888',
          ),
        ],
      );
      final backend = FakeCrodefBackend(initialState: initialState);
      final platform = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.android,
        androidOnlyShowMounted: true,
        androidWebdavAuthRequired: true,
      );
      final controller = CrodefController(
        backend: backend,
        platform: platform,
      );
      addTearDown(controller.dispose);

      await controller.initialize(startPolling: false);
      expect(platform.getAndroidMountPrefsCalls, 1);
      expect(controller.androidOnlyShowMounted, isTrue);
      expect(controller.androidWebdavAuthRequired, isTrue);

      // Mount passes webdavAuthRequired=true and notifies Android native layer.
      final mount = await controller.mountDevice('dev-pc-1');
      expect(mount?.isAndroidWebDav, isTrue);
      expect(mount?.webdavUsername, 'crodef');
      expect(mount?.webdavPassword, isNotEmpty);
      expect(backend.mountOptionCalls.last.$2?.webdavAuthRequired, isTrue);
      expect(platform.notifyMountsChangedCalls, [1]);

      // Toggle prefs & mount second device without WebDAV auth.
      await controller.setAndroidOnlyShowMounted(false);
      expect(controller.androidOnlyShowMounted, isFalse);
      await controller.setAndroidWebdavAuthRequired(false);
      expect(controller.androidWebdavAuthRequired, isFalse);

      // Auto-mount online/newly online device on Android.
      await controller.setAutoMountEnabled('dev-win-2', true);
      expect(backend.mountCalls, ['dev-pc-1']);
      backend.state = backend.state.copyWith(
        connectedDevices: const ['dev-pc-1', 'dev-win-2'],
      );
      await controller.refreshState();
      expect(backend.mountCalls, ['dev-pc-1', 'dev-win-2']);
      expect(backend.mountOptionCalls.last.$2?.webdavAuthRequired, isFalse);
      expect(controller.state?.mountFor('dev-win-2')?.webdavPassword, isNull);
      expect(platform.notifyMountsChangedCalls, [1, 2]);

      // Disable auto-mount then unmount -> notifyMountsChanged updates to 1.
      await controller.setAutoMountEnabled('dev-win-2', false);
      expect(await controller.unmountDevice('dev-win-2'), isTrue);
      expect(platform.notifyMountsChangedCalls, [1, 2, 1]);

      // Open device files auto-mounts if unmounted and notifies.
      final winDev = controller.state!.activeTrustedDevices[1];
      expect(await controller.openDeviceFiles(winDev), isTrue);
      expect(platform.notifyMountsChangedCalls, [1, 2, 1, 2]);
      expect(platform.openedTargets, ['http://127.0.0.1:22448/GamingPC/']);

      // Pin shortcut calls platform bridge.
      expect(await controller.pinDeviceShortcut(winDev), isTrue);
      expect(platform.pinDeviceShortcutCalls, [('dev-win-2', 'GamingPC')]);

      // Revoke unmounts and notifies Android layer.
      expect(await controller.revokeDevice('dev-pc-1'), isTrue);
      expect(platform.notifyMountsChangedCalls, [1, 2, 1, 2, 1]);
    });

    test('CrodefController manages Android local mirrors, MediaScanner, and WebDAV password rotation', () async {
      final initialState = CrodefState(
        deviceId: 'dev-android-1',
        fingerprint: 'AAAA-BBBB-CCCC-DDDD',
        deviceName: 'Pixel-9',
        os: OsType.android,
        hostRunning: false,
        connectedDevices: const ['dev-pc-1'],
        trustedDevices: const [
          TrustedDevice(
            id: 'dev-pc-1',
            name: 'Workstation',
            os: OsType.linux,
            fingerprint: '1111-2222-3333-4444',
          ),
        ],
      );
      final backend = FakeCrodefBackend(initialState: initialState);
      final platform = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.android,
      );
      final controller = CrodefController(
        backend: backend,
        platform: platform,
      );
      addTearDown(controller.dispose);

      await controller.initialize(startPolling: false);

      final dev = controller.state!.activeTrustedDevices.single;
      final configured = await controller.configureAndroidMirror(
        dev,
        mode: MirrorMode.twoWay,
        maxFileSizeMb: 500,
      );
      expect(configured, isNotNull);
      expect(platform.getDefaultMirrorRootCalls, 1);
      expect(
        configured!.localDir,
        '/storage/emulated/0/Crodef/Workstation',
      );
      expect(configured.mode, MirrorMode.twoWay);
      expect(configured.maxFileSizeMb, 500);
      expect(platform.notifyMountsChangedCalls, [0]);

      final synced = await controller.syncMirrorNow(dev.id);
      expect(synced?.filesSynced, 2);
      expect(platform.scanLocalMirrorCalls, [
        ['/storage/emulated/0/Crodef/Workstation/notes.txt'],
      ]);

      expect(await controller.openLocalMirror(synced!), isTrue);
      expect(
        platform.openedLocalMirrorFolders,
        ['/storage/emulated/0/Crodef/Workstation'],
      );

      final rotated = await controller.rotateWebdavPassword();
      expect(rotated?.password, 'rotatedpass_1');
      expect(controller.state?.webdavHub?.password, 'rotatedpass_1');

      expect(
        await controller.removeMirror(dev.id, deleteLocalFiles: true),
        isTrue,
      );
      expect(backend.removeMirrorCalls, [('dev-pc-1', true)]);
      expect(controller.state?.mirrorFor(dev.id), isNull);
      expect(platform.notifyMountsChangedCalls, [0, 0]);
    });
  });
}
