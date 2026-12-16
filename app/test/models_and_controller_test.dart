import 'dart:convert';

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
      expect(bridge.openFilesLabel, 'Buka di System Files');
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
      expect(linux.openFilesLabel, 'Buka di Files');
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
      expect(win.openFilesLabel, 'Buka di Explorer');
      await win.openDeviceFiles(deviceId: '2', deviceName: 'NAS');
      await win.launchFirewallHelper(
        'New-NetFirewallRule -DisplayName "Crodef" -Profile Private',
      );
      expect(winCalls[0].$1, 'explorer.exe');
      expect(winCalls[0].$2, [r'\\crodef\NAS']);
      expect(winCalls[1].$1, 'powershell.exe');
      expect(winCalls[1].$2.join(' '), contains('-Verb RunAs'));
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
  });
}
