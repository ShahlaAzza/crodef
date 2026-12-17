import 'dart:convert';
import 'dart:io';

import 'package:crodef/main.dart';
import 'package:crodef/models/models.dart';
import 'package:crodef/screens/remote_browser_screen.dart';
import 'package:crodef/services/platform_bridge.dart';
import 'package:crodef/state/crodef_controller.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'fake_crodef_backend.dart';

void main() {
  Future<CrodefController> pumpCrodef(
    WidgetTester tester, {
    CrodefPlatform platform = CrodefPlatform.linux,
    FakeCrodefBackend? backend,
    FakePlatformBridge? bridge,
  }) async {
    final b = backend ?? FakeCrodefBackend();
    final p = bridge ?? FakePlatformBridge(simulatedPlatform: platform);
    final ctrl = CrodefController(backend: b, platform: p);
    await ctrl.initialize(startPolling: false);
    await tester.pumpWidget(CrodefApp(controller: ctrl));
    await tester.pumpAndSettle();
    return ctrl;
  }

  Future<void> scrollAndReveal(
    WidgetTester tester,
    Finder finder,
    double delta, {
    required Finder scrollable,
  }) async {
    await tester.scrollUntilVisible(
      finder,
      delta,
      scrollable: scrollable,
    );
    await tester.pumpAndSettle();
  }

  group('DevicesScreen & platform action labels', () {
    testWidgets('shows devices, mount toggle, Open in Files, and + Pair FAB', (
      tester,
    ) async {
      final backend = FakeCrodefBackend();
      final bridge = FakePlatformBridge(simulatedPlatform: CrodefPlatform.linux);
      final ctrl = await pumpCrodef(
        tester,
        backend: backend,
        bridge: bridge,
      );
      addTearDown(ctrl.dispose);

      expect(find.text('Pixel-9'), findsOneWidget);
      expect(find.text('Workstation'), findsOneWidget);
      expect(find.text('Online'), findsOneWidget);
      expect(find.text('Offline'), findsOneWidget);
      expect(find.text('Open in Files'), findsNWidgets(2));

      // Toggle mount chip for Pixel-9.
      await tester.tap(find.byKey(const Key('mount_toggle_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(backend.mountCalls, ['dev-phone-1']);
      expect(find.text('Mounted: /home/user/Crodef/Pixel-9'), findsOneWidget);

      // Tap primary open action.
      await tester.tap(find.byKey(const Key('open_files_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(bridge.openedTargets, ['/home/user/Crodef/Pixel-9']);

      // + Pair FAB navigates to PairingScreen.
      await tester.tap(find.text('Pair'));
      await tester.pumpAndSettle();
      expect(find.text('QR Code'), findsOneWidget);
    });

    testWidgets('shows Open in Explorer on Windows and Open in System Files on Android', (
      tester,
    ) async {
      final winCtrl = await pumpCrodef(tester, platform: CrodefPlatform.windows);
      expect(find.text('Open in Explorer'), findsNWidgets(2));
      expect(find.byKey(const Key('mount_toggle_dev-phone-1')), findsOneWidget);
      winCtrl.dispose();

      final androidCtrl = await pumpCrodef(
        tester,
        platform: CrodefPlatform.android,
      );
      expect(find.text('Open in System Files'), findsWidgets);
      expect(find.byKey(const Key('mount_toggle_dev-phone-1')), findsOneWidget);
      expect(
        find.byKey(const Key('auto_mount_toggle_dev-phone-1')),
        findsOneWidget,
      );
      expect(
        find.text('Mount target: System Files & Local WebDAV (127.0.0.1)'),
        findsWidgets,
      );
      expect(find.byKey(const Key('browse_files_dev-phone-1')), findsOneWidget);
      expect(find.byKey(const Key('enable_mirror_dev-phone-1')), findsOneWidget);

      await scrollAndReveal(
        tester,
        find.byKey(const Key('open_files_dev-win-1')),
        120,
        scrollable: find.byType(Scrollable).first,
      );
      expect(find.byKey(const Key('open_files_dev-win-1')), findsOneWidget);
      expect(find.byKey(const Key('browse_files_dev-win-1')), findsOneWidget);
      androidCtrl.dispose();
    });

    testWidgets('Android DevicesScreen mounts WebDAV, copies URL/credentials/auth URL, and pins shortcut', (
      tester,
    ) async {
      final copiedTexts = <String>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          final args = call.arguments as Map<Object?, Object?>;
          copiedTexts.add(args['text'] as String);
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );

      final backend = FakeCrodefBackend(
        initialState: FakeCrodefBackend.defaultState().copyWith(),
      );
      final bridge = FakePlatformBridge(simulatedPlatform: CrodefPlatform.android);
      final ctrl = await pumpCrodef(tester, backend: backend, bridge: bridge);
      addTearDown(ctrl.dispose);

      // Tap Mount chip on Android -> shows Mounted Storage panel with WebDAV info.
      await tester.tap(find.byKey(const Key('mount_toggle_dev-phone-1')));
      await tester.pumpAndSettle();

      expect(backend.mountCalls, ['dev-phone-1']);
      expect(bridge.notifyMountsChangedCalls, [1]);
      expect(
        find.byKey(const Key('android_mounted_panel_dev-phone-1')),
        findsOneWidget,
      );
      expect(
        find.text('Mounted in System Files & Local WebDAV'),
        findsOneWidget,
      );
      expect(find.text('http://127.0.0.1:22448/Pixel-9/'), findsOneWidget);
      expect(find.text('http://127.0.0.1:22448/'), findsOneWidget);
      expect(
        find.text('Add once in Material Files, Solid Explorer, MiXplorer, or VLC'),
        findsOneWidget,
      );
      expect(find.text('crodef'), findsOneWidget);
      expect(find.text('••••••••••••'), findsOneWidget);

      // Drag slightly up so the Mounted Storage buttons are clear of the bottom-right FAB.
      final devicesScrollable = find.byType(Scrollable).first;
      await tester.drag(devicesScrollable, const Offset(0, -180));
      await tester.pumpAndSettle();

      // Toggle password visibility.
      await tester.tap(find.byKey(const Key('toggle_webdav_pass_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(find.text('testpass1234abcd'), findsOneWidget);

      // Copy Device URL, Hub URL, Password, and Auth URL.
      await tester.tap(find.byKey(const Key('copy_webdav_url_dev-phone-1')));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('copy_webdav_hub_url_dev-phone-1')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('copy_webdav_pass_dev-phone-1')));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('copy_webdav_auth_url_dev-phone-1')),
      );
      await tester.pumpAndSettle();
      expect(copiedTexts, [
        'http://127.0.0.1:22448/Pixel-9/',
        'http://127.0.0.1:22448/',
        'testpass1234abcd',
        'http://crodef:testpass1234abcd@127.0.0.1:22448/Pixel-9/',
      ]);

      // Pin Home Shortcut button.
      await tester.tap(find.byKey(const Key('pin_shortcut_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(bridge.pinDeviceShortcutCalls, [('dev-phone-1', 'Pixel-9')]);

      // Toggle Auto-mount chip.
      await scrollAndReveal(
        tester,
        find.byKey(const Key('auto_mount_toggle_dev-win-1')),
        120,
        scrollable: devicesScrollable,
      );
      await tester.tap(find.byKey(const Key('auto_mount_toggle_dev-win-1')));
      await tester.pumpAndSettle();
      expect(ctrl.isAutoMountEnabled('dev-win-1'), isTrue);
    });

    testWidgets('Android DevicesScreen configures, syncs, opens, and removes Local Folder Mirror', (
      tester,
    ) async {
      final backend = FakeCrodefBackend()
        ..nextSyncSkippedOversized = 1
        ..nextSyncConflicts = 1;
      final bridge = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.android,
        allFilesAccess: false,
      );
      final ctrl = await pumpCrodef(tester, backend: backend, bridge: bridge);
      addTearDown(ctrl.dispose);

      // Enable Local Mirror button appears per device.
      final enableBtn = find.byKey(const Key('enable_mirror_dev-phone-1'));
      final devicesScrollable = find.byType(Scrollable).first;
      await scrollAndReveal(
        tester,
        enableBtn,
        120,
        scrollable: devicesScrollable,
      );
      expect(enableBtn, findsOneWidget);
      await tester.tap(enableBtn);
      await tester.pumpAndSettle();

      // Dialog prompts for All Files Access when not granted.
      final grantBtn = find.byKey(const Key('mirror_grant_all_files_dev-phone-1'));
      expect(grantBtn, findsOneWidget);
      await tester.tap(grantBtn);
      await tester.pumpAndSettle();
      expect(bridge.requestAllFilesCalls, 1);
      expect(grantBtn, findsNothing);

      // Select Two-Way Sync + 500 MB and save.
      await tester.tap(find.text('Two-Way Sync'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('mirror_size_500_dev-phone-1')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('save_mirror_confirm_dev-phone-1')));
      await tester.pumpAndSettle();

      expect(backend.configureMirrorCalls.length, 1);
      expect(backend.configureMirrorCalls.single.mode, MirrorMode.twoWay);
      expect(backend.configureMirrorCalls.single.maxFileSizeMb, 500);
      expect(
        find.text('/storage/emulated/0/Crodef/Pixel-9'),
        findsOneWidget,
      );
      expect(find.text('Two-Way'), findsOneWidget);
      expect(find.textContaining('0 files'), findsOneWidget);

      // Sync Now -> updates counts + runs MediaScanner.
      await scrollAndReveal(
        tester,
        find.byKey(const Key('sync_mirror_dev-phone-1')),
        120,
        scrollable: devicesScrollable,
      );
      await tester.tap(find.byKey(const Key('sync_mirror_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(backend.syncMirrorNowCalls, ['dev-phone-1']);
      expect(bridge.scanLocalMirrorCalls, [
        ['/storage/emulated/0/Crodef/Pixel-9/notes.txt'],
      ]);
      expect(find.textContaining('2 files'), findsOneWidget);
      expect(find.textContaining('1 oversized skipped'), findsOneWidget);
      expect(find.textContaining('1 conflict preserved'), findsOneWidget);

      // Open Folder -> calls openLocalMirrorFolder.
      await tester.tap(find.byKey(const Key('open_mirror_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(
        bridge.openedLocalMirrorFolders,
        ['/storage/emulated/0/Crodef/Pixel-9'],
      );

      // Remove with optional delete-local-files checkbox.
      await tester.tap(find.byKey(const Key('remove_mirror_dev-phone-1')));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('remove_mirror_delete_files_dev-phone-1')),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('confirm_remove_mirror_dev-phone-1')),
      );
      await tester.pumpAndSettle();
      expect(backend.removeMirrorCalls, [('dev-phone-1', true)]);
      expect(
        find.byKey(const Key('enable_mirror_dev-phone-1')),
        findsOneWidget,
      );
    });

    testWidgets('toggles auto-mount chip and browses/downloads remote files', (
      tester,
    ) async {
      final tempDir = Directory.systemTemp.createTempSync('crodef_dl_test_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final backend = FakeCrodefBackend();
      backend.remoteDirs['/'] = const [
        VfsDirEntry(
          name: 'Documents',
          metadata: VfsMetadata(
            kind: VfsNodeKind.directory,
            size: 0,
            permissions: 0x1ed,
            modifiedUnix: 0,
          ),
        ),
      ];
      backend.remoteDirs['/Documents'] = const [
        VfsDirEntry(
          name: 'notes.txt',
          metadata: VfsMetadata(
            kind: VfsNodeKind.file,
            size: 11,
            permissions: 0x1a4,
            modifiedUnix: 0,
          ),
        ),
      ];
      backend.remoteFiles['/Documents/notes.txt'] =
          Uint8List.fromList(utf8.encode('hello world'));

      final bridge = FakePlatformBridge(simulatedPlatform: CrodefPlatform.linux);
      final ctrl = await pumpCrodef(tester, backend: backend, bridge: bridge);
      addTearDown(ctrl.dispose);

      // Toggle auto-mount chip on desktop -> mounts online Pixel-9 automatically.
      await tester.tap(find.byKey(const Key('auto_mount_toggle_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(ctrl.isAutoMountEnabled('dev-phone-1'), isTrue);
      expect(backend.mountCalls, ['dev-phone-1']);

      // Open RemoteBrowserScreen directly with deterministic download dir.
      final dev = ctrl.state!.activeTrustedDevices.first;
      await tester.pumpWidget(
        MaterialApp(
          home: RemoteBrowserScreen(
            controller: ctrl,
            device: dev,
            downloadDirResolver: () async => tempDir,
            fileWriter: (file, bytes) {
              file.writeAsBytesSync(bytes);
              return Future<void>.value();
            },
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Documents'), findsOneWidget);
      await tester.tap(find.byKey(const Key('browser_entry_Documents')));
      await tester.pumpAndSettle();
      expect(find.text('notes.txt'), findsOneWidget);

      // Download & open file.
      await tester.tap(find.byKey(const Key('browser_download_notes.txt')));
      await tester.pumpAndSettle();
      expect(bridge.openedLocalFiles.length, 1);
      final saved = File(bridge.openedLocalFiles.single);
      expect(saved.readAsStringSync(), 'hello world');

      // Navigate back to root via breadcrumb.
      await tester.tap(find.byKey(const Key('crumb_/')));
      await tester.pumpAndSettle();
      expect(find.text('Documents'), findsOneWidget);
    });
  });

  group('SharedFoldersScreen', () {
    testWidgets('adds folder, edits alias, changes default and per-device ACLs', (
      tester,
    ) async {
      final backend = FakeCrodefBackend();
      final ctrl = await pumpCrodef(tester, backend: backend);
      addTearDown(ctrl.dispose);

      await tester.tap(find.text('Shared Folders'));
      await tester.pumpAndSettle();

      expect(find.text('Documents'), findsOneWidget);
      expect(find.text('POSIX'), findsOneWidget);

      // Add folder via native picker.
      await tester.tap(find.byKey(const Key('add_folder_button')));
      await tester.pumpAndSettle();
      expect(find.text('Photos'), findsOneWidget);

      // Rename Documents -> WorkDocs.
      await tester.tap(find.byKey(const Key('rename_share_share-docs')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('rename_input_share-docs')),
        'WorkDocs',
      );
      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();
      expect(find.text('WorkDocs'), findsOneWidget);

      // Change default access to ReadWrite.
      final segFinder = find.byKey(const Key('default_access_share-docs'));
      await tester.tap(
        find.descendant(of: segFinder, matching: find.text('ReadWrite')),
      );
      await tester.pumpAndSettle();
      expect(
        backend.setShareAccessCalls.last,
        ('share-docs', null, AccessLevel.readWrite),
      );

      // Expand per-device overrides and change Workstation override to ReadOnly.
      final sharesScrollable = find.descendant(
        of: find.byKey(const Key('shared_folders_list')),
        matching: find.byType(Scrollable),
      );
      await tester.scrollUntilVisible(
        find.byKey(const Key('overrides_tile_share-docs')),
        120,
        scrollable: sharesScrollable,
      );
      await tester.tap(find.byKey(const Key('overrides_tile_share-docs')));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('override_share-docs_dev-win-1')),
        120,
        scrollable: sharesScrollable,
      );
      await tester.drag(sharesScrollable, const Offset(0, -120));
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('override_share-docs_dev-win-1')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('ReadOnly').last);
      await tester.pumpAndSettle();
      expect(
        backend.setShareAccessCalls.last,
        ('share-docs', 'dev-win-1', AccessLevel.readOnly),
      );
    });
  });

  group('PairingScreen', () {
    testWidgets('QR Host renders QrImageView + countdown and Join validates URI', (
      tester,
    ) async {
      final backend = FakeCrodefBackend();
      final ctrl = await pumpCrodef(tester, backend: backend);
      addTearDown(ctrl.dispose);

      await tester.tap(find.text('Pairing'));
      await tester.pumpAndSettle();

      // Start Host QR pairing.
      await tester.tap(find.byKey(const Key('start_qr_button')));
      await tester.pumpAndSettle();
      expect(backend.startQrCalls, 1);
      expect(find.byType(QrImageView), findsOneWidget);
      expect(find.byKey(const Key('qr_countdown_chip')), findsOneWidget);

      // Join QR URI + preview fingerprint before pairing.
      const uri =
          'crodef://pair?v=1&ip=192.168.1.55&port=22441&fp=CAFE-BABE-1234-5678&tok=abcd1234&name=NasBox&os=linux';
      final qrScrollable = find
          .descendant(
            of: find.byKey(const Key('qr_pairing_list')),
            matching: find.byType(Scrollable),
          )
          .first;
      await tester.scrollUntilVisible(
        find.byKey(const Key('join_qr_uri_field')),
        200,
        scrollable: qrScrollable,
      );
      await tester.enterText(find.byKey(const Key('join_qr_uri_field')), uri);
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.byKey(const Key('qr_preview_card')),
        200,
        scrollable: qrScrollable,
      );
      expect(find.byKey(const Key('qr_preview_card')), findsOneWidget);
      expect(find.text('Fingerprint: CAFE-BABE-1234-5678'), findsOneWidget);

      await tester.scrollUntilVisible(
        find.byKey(const Key('join_qr_button')),
        200,
        scrollable: qrScrollable,
      );
      await tester.drag(qrScrollable, const Offset(0, -160));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('join_qr_button')));
      await tester.pumpAndSettle();
      expect(backend.joinQrCalls, [uri]);
    });

    testWidgets('LAN & 6-Digit SAS shows XXX-XXX dialog and approves/rejects', (
      tester,
    ) async {
      final backend = FakeCrodefBackend();
      final ctrl = await pumpCrodef(tester, backend: backend);
      addTearDown(ctrl.dispose);

      await tester.tap(find.text('Pairing'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('LAN & 6-Digit SAS'));
      await tester.pumpAndSettle();

      final sasScrollable = find
          .descendant(
            of: find.byKey(const Key('sas_pairing_list')),
            matching: find.byType(Scrollable),
          )
          .first;
      await tester.scrollUntilVisible(
        find.byKey(const Key('sas_peer_dev-lan-new')),
        200,
        scrollable: sasScrollable,
      );
      expect(find.text('SteamDeck'), findsOneWidget);

      // Trigger SAS pairing with discovered peer -> opens XXX-XXX dialog.
      await tester.tap(find.byKey(const Key('sas_peer_dev-lan-new')));
      await tester.pumpAndSettle();

      expect(find.text('Verify 6-Digit SAS Code'), findsOneWidget);
      expect(find.text('482-910'), findsOneWidget);
      await tester.tap(find.text('Approve'));
      await tester.pumpAndSettle();

      expect(backend.approveSasCalls, [('sas_1', true)]);

      // Manual IP:Port connect + Reject flow.
      backend.nextSasCode = '112233';
      await tester.scrollUntilVisible(
        find.byKey(const Key('manual_ip_field')),
        -200,
        scrollable: sasScrollable,
      );
      await tester.enterText(
        find.byKey(const Key('manual_ip_field')),
        '192.168.1.22',
      );
      await tester.scrollUntilVisible(
        find.byKey(const Key('manual_sas_connect_button')),
        150,
        scrollable: sasScrollable,
      );
      await tester.tap(find.byKey(const Key('manual_sas_connect_button')));
      await tester.pumpAndSettle();
      expect(find.text('112-233'), findsOneWidget);
      await tester.tap(find.text('Reject'));
      await tester.pumpAndSettle();
      expect(backend.approveSasCalls.last, ('sas_2', false));
    });
  });

  group('SettingsScreen', () {
    testWidgets('updates device name, revokes device, and renders Linux/Windows/Android cards', (
      tester,
    ) async {
      final backend = FakeCrodefBackend();
      final ctrl = await pumpCrodef(
        tester,
        backend: backend,
        platform: CrodefPlatform.linux,
      );
      addTearDown(ctrl.dispose);

      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();

      // Update device name.
      await tester.enterText(
        find.byKey(const Key('device_name_field')),
        'CrodefBox',
      );
      await tester.tap(find.byKey(const Key('save_device_name_button')));
      await tester.pumpAndSettle();
      expect(backend.setDeviceNameCalls, ['CrodefBox']);

      // Toggle Linux background service on boot.
      final settingsScrollable = find
          .descendant(
            of: find.byKey(const Key('settings_list')),
            matching: find.byType(Scrollable),
          )
          .first;
      final bgSwitch = find.byKey(const Key('linux_background_service_switch'));
      await scrollAndReveal(
        tester,
        bgSwitch,
        150,
        scrollable: settingsScrollable,
      );
      expect(bgSwitch, findsOneWidget);
      await tester.tap(bgSwitch);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Active (crodef.service)'),
        findsOneWidget,
      );

      // Linux FUSE3 card visible.
      await scrollAndReveal(
        tester,
        find.byKey(const Key('linux_fuse_card')),
        200,
        scrollable: settingsScrollable,
      );
      expect(find.text('Linux Mount Root & FUSE3'), findsOneWidget);
      expect(find.text('/dev/fuse: Available'), findsOneWidget);

      // Revoke Pixel-9 with confirmation dialog.
      await scrollAndReveal(
        tester,
        find.byKey(const Key('revoke_device_dev-phone-1')),
        -200,
        scrollable: settingsScrollable,
      );
      await tester.tap(find.byKey(const Key('revoke_device_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(find.text('Revoke Pixel-9?'), findsOneWidget);
      await tester.tap(find.widgetWithText(FilledButton, 'Revoke'));
      await tester.pumpAndSettle();
      expect(backend.revokeCalls, ['dev-phone-1']);
    });

    testWidgets('renders Android SAF + optional All Files Access & Windows WinFsp card', (
      tester,
    ) async {
      final copiedTexts = <String>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.setData') {
          final args = call.arguments as Map<Object?, Object?>;
          copiedTexts.add(args['text'] as String);
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );

      final androidBackend = FakeCrodefBackend();
      final androidBridge = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.android,
      );
      final androidCtrl = await pumpCrodef(
        tester,
        platform: CrodefPlatform.android,
        backend: androidBackend,
        bridge: androidBridge,
      );
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      final androidSettingsScroll = find
          .descendant(
            of: find.byKey(const Key('settings_list')),
            matching: find.byType(Scrollable),
          )
          .first;
      await scrollAndReveal(
        tester,
        find.byKey(const Key('all_files_access_switch')),
        150,
        scrollable: androidSettingsScroll,
      );
      expect(find.text('Android Storage Mode'), findsOneWidget);
      expect(find.textContaining('SAF (Storage Access Framework) is the default'), findsOneWidget);
      await tester.tap(find.byKey(const Key('all_files_access_switch')));
      await tester.pumpAndSettle();
      expect(androidBridge.requestAllFilesCalls, 1);

      await scrollAndReveal(
        tester,
        find.byKey(const Key('android_mount_settings_card')),
        180,
        scrollable: androidSettingsScroll,
      );
      expect(
        find.text('Android Mounted Storage (System Files & WebDAV)'),
        findsOneWidget,
      );
      expect(find.text('WebDAV Hub'), findsOneWidget);
      expect(find.text('http://127.0.0.1:22448/'), findsOneWidget);
      expect(find.textContaining('System Files:'), findsOneWidget);
      expect(
        find.textContaining('Material Files / Solid Explorer / MiXplorer / VLC:'),
        findsOneWidget,
      );
      expect(
        find.textContaining('ZArchiver / OEM File Managers:'),
        findsOneWidget,
      );

      await scrollAndReveal(
        tester,
        find.byKey(const Key('copy_webdav_hub_url')),
        120,
        scrollable: androidSettingsScroll,
      );
      await tester.tap(find.byKey(const Key('copy_webdav_hub_url')));
      await tester.pumpAndSettle();
      expect(copiedTexts, ['http://127.0.0.1:22448/']);

      await tester.tap(find.byKey(const Key('rotate_webdav_password_btn')));
      await tester.pumpAndSettle();
      expect(androidBackend.rotateWebdavPasswordCalls, 1);
      expect(androidCtrl.state?.webdavHub?.password, 'rotatedpass_1');

      await scrollAndReveal(
        tester,
        find.byKey(const Key('android_only_mounted_switch')),
        120,
        scrollable: androidSettingsScroll,
      );
      await tester.tap(find.byKey(const Key('android_only_mounted_switch')));
      await tester.pumpAndSettle();
      expect(androidCtrl.androidOnlyShowMounted, isFalse);

      await scrollAndReveal(
        tester,
        find.byKey(const Key('android_webdav_auth_switch')),
        120,
        scrollable: androidSettingsScroll,
      );
      await tester.tap(find.byKey(const Key('android_webdav_auth_switch')));
      await tester.pumpAndSettle();
      expect(androidCtrl.androidWebdavAuthRequired, isFalse);
      expect(androidBridge.setAndroidMountPrefsCalls, [
        (false, null),
        (null, false),
      ]);
      androidCtrl.dispose();

      final winBackend = FakeCrodefBackend(
        initialDesktopEnv: const DesktopEnvStatus(
          os: 'windows',
          winfspSupported: true,
          winfspInstalled: true,
          winfspVersion: '2.1',
          firewallRuleCommand:
              'New-NetFirewallRule -DisplayName "Crodef" -Profile Private -Protocol TCP -LocalPort 22440,22441 -Action Allow',
        ),
      );
      final winBridge = FakePlatformBridge(
        simulatedPlatform: CrodefPlatform.windows,
      );
      final winCtrl = await pumpCrodef(
        tester,
        platform: CrodefPlatform.windows,
        backend: winBackend,
        bridge: winBridge,
      );
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      final winSettingsScroll = find
          .descendant(
            of: find.byKey(const Key('settings_list')),
            matching: find.byType(Scrollable),
          )
          .first;
      await scrollAndReveal(
        tester,
        find.byKey(const Key('windows_winfsp_card')),
        250,
        scrollable: winSettingsScroll,
      );
      expect(find.text('Windows WinFsp & Private Firewall'), findsOneWidget);
      expect(find.text('WinFsp: Installed (2.1)'), findsOneWidget);
      await scrollAndReveal(
        tester,
        find.byKey(const Key('apply_windows_firewall_button')),
        150,
        scrollable: winSettingsScroll,
      );
      await tester.tap(find.byKey(const Key('apply_windows_firewall_button')));
      await tester.pumpAndSettle();
      expect(winBridge.firewallLaunchCalls, 1);

      // Toggle Start with Windows switch.
      await scrollAndReveal(
        tester,
        find.byKey(const Key('windows_startup_switch')),
        -250,
        scrollable: winSettingsScroll,
      );
      await tester.tap(find.byKey(const Key('windows_startup_switch')));
      await tester.pumpAndSettle();
      expect(winBridge.setBackgroundServiceCalls, [true]);
      winCtrl.dispose();
    });

    testWidgets('displays Active Sessions card and disconnects peer', (
      tester,
    ) async {
      final backend = FakeCrodefBackend(
        initialState: FakeCrodefBackend.defaultState().copyWith(
          activeSessions: const [
            ActiveSession(
              deviceId: 'dev-phone-1',
              deviceName: 'Pixel-9',
              remoteAddr: '192.168.1.44:51234',
              connectedAtUnix: 1700000000,
              bytesRead: 4096,
              bytesWritten: 2048,
            ),
          ],
        ),
      );
      final ctrl = await pumpCrodef(tester, backend: backend);
      addTearDown(ctrl.dispose);

      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();

      final settingsScroll = find
          .descendant(
            of: find.byKey(const Key('settings_list')),
            matching: find.byType(Scrollable),
          )
          .first;
      await scrollAndReveal(
        tester,
        find.byKey(const Key('active_sessions_card')),
        150,
        scrollable: settingsScroll,
      );
      expect(find.text('Active Sessions (1)'), findsOneWidget);
      expect(find.textContaining('Read 4.0 KB'), findsOneWidget);

      await tester.tap(find.byKey(const Key('disconnect_peer_dev-phone-1')));
      await tester.pumpAndSettle();
      expect(backend.disconnectCalls, ['dev-phone-1']);
      expect(find.text('Active Sessions (0)'), findsOneWidget);
    });
  });
}
