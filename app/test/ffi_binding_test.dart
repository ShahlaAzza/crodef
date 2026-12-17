import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:crodef/models/models.dart';
import 'package:crodef/services/crodef_backend.dart';
import 'package:crodef/services/crodef_ffi_backend.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter_test/flutter_test.dart';

String? _locateNativeLib() {
  final candidates = [
    Platform.environment['CRODEF_FFI_LIB'],
    '/home/s/Downloads/crodef/core/target/release/libcrodef_ffi.so',
    '../core/target/release/libcrodef_ffi.so',
    '../core/target/release/crodef_ffi.dll',
  ];
  for (final c in candidates) {
    if (c != null && c.isNotEmpty && File(c).existsSync()) {
      return c;
    }
  }
  return null;
}

void main() {
  final libPath = _locateNativeLib();

  test('CrodefNativeBindings declares all 36 C ABI functions', () {
    expect(CrodefNativeBindings.symbolCount, 36);
  });

  group(
    'Live Rust FFI integration (libcrodef_ffi)',
    skip: libPath == null
        ? 'Native libcrodef_ffi not built in standalone flutter-check'
        : false,
    () {
      late Directory tempDir;
      late Directory shareDir;

      setUp(() async {
        tempDir = await Directory.systemTemp.createTemp('crodef_ffi_test_');
        shareDir = Directory('${tempDir.path}/shared_folder');
        await shareDir.create(recursive: true);
        await File('${shareDir.path}/hello.txt').writeAsString('crodef-ok');
      });

      tearDown(() async {
        if (libPath != null) {
          final bindings = CrodefNativeBindings(DynamicLibrary.open(libPath));
          final ptr = bindings.shutdown();
          bindings.stringFree(ptr);
        }
        if (await tempDir.exists()) {
          await tempDir.delete(recursive: true);
        }
      });

      test('raw C ABI lifecycle, shares, QR pairing, and crodef_string_free', () {
        final dylib = DynamicLibrary.open(libPath!);
        final bindings = CrodefNativeBindings(dylib);

        Map<String, dynamic> callAndFree(Pointer<Utf8> ptr) {
          expect(ptr, isNot(equals(nullptr)));
          try {
            final text = ptr.toDartString();
            final decoded = jsonDecode(text) as Map<String, dynamic>;
            expect(decoded['ok'], isTrue, reason: 'FFI call failed: $text');
            return decoded;
          } finally {
            bindings.stringFree(ptr);
          }
        }

        // 1. crodef_init with isolated TempDir data_dir.
        final initCfg = jsonEncode({
          'data_dir': '${tempDir.path}/node_data',
          'device_name': 'DartFfiTest',
          'bind_ip': '127.0.0.1',
          'sftp_port': 0,
          'pair_port': 0,
          'enable_mdns': false,
          'auto_start_host': false,
        });
        final initPtr = initCfg.toNativeUtf8();
        final initJson = callAndFree(bindings.init(initPtr));
        malloc.free(initPtr);
        final initData = initJson['data'] as Map<String, dynamic>;
        expect(initData['initialized'], isTrue);
        expect(initData['device_name'], 'DartFfiTest');

        // 2. crodef_get_state_json
        final stateJson = callAndFree(bindings.getStateJson());
        final stateData = stateJson['data'] as Map<String, dynamic>;
        expect(stateData['device_id'], isNotEmpty);
        expect(stateData['fingerprint'], isNotEmpty);

        // 3. crodef_set_device_name
        final newNamePtr = 'DartFfiRenamed'.toNativeUtf8();
        final renameJson = callAndFree(bindings.setDeviceName(newNamePtr));
        malloc.free(newNamePtr);
        expect(
          (renameJson['data'] as Map<String, dynamic>)['device_name'],
          'DartFfiRenamed',
        );

        // 4. crodef_add_share + crodef_set_share_access
        final sharePayload = jsonEncode({
          'name': 'TempShare',
          'path': shareDir.path,
          'default_access': 'read_only',
        }).toNativeUtf8();
        final shareJson = callAndFree(bindings.addShare(sharePayload));
        malloc.free(sharePayload);
        final shareData = shareJson['data'] as Map<String, dynamic>;
        expect(shareData['name'], 'TempShare');
        final shareId = shareData['id'] as String;

        final sidPtr = shareId.toNativeUtf8();
        final lvlPtr = 'read_write'.toNativeUtf8();
        callAndFree(bindings.setShareAccess(sidPtr, nullptr, lvlPtr));
        malloc.free(sidPtr);
        malloc.free(lvlPtr);

        // 5. crodef_start_qr_pairing
        final qrJson = callAndFree(bindings.startQrPairing(0));
        final qrData = qrJson['data'] as Map<String, dynamic>;
        expect(qrData['qr_uri'] as String, startsWith('crodef://pair?'));
        expect((qrData['port'] as int) > 0, isTrue);

        // 6. crodef_list_trusted_devices
        final trustedJson = callAndFree(bindings.listTrustedDevices());
        expect(trustedJson['data'], isA<List<Object?>>());

        // 7. crodef_desktop_env_status
        final envJson = callAndFree(bindings.desktopEnvStatus());
        expect(
          (envJson['data'] as Map<String, dynamic>)['os'],
          isNotEmpty,
        );

        // 8. crodef_list_mirrors & crodef_rotate_webdav_password
        final mirrorsInit = callAndFree(bindings.listMirrors());
        expect(mirrorsInit['data'], isA<List<Object?>>());
        expect(mirrorsInit['data'], isEmpty);

        final hub1 = callAndFree(bindings.rotateWebdavPassword())['data']
            as Map<String, dynamic>;
        expect(hub1['port'], 22448);
        expect(hub1['url'], startsWith('http://127.0.0.1:'));
        final pass1 = hub1['password'] as String?;
        expect(pass1, isNotNull);
        expect(pass1, isNotEmpty);

        final hub2 = callAndFree(bindings.rotateWebdavPassword())['data']
            as Map<String, dynamic>;
        expect(hub2['password'], isNot(equals(pass1)));

        // 9. crodef_configure_mirror rejects unsafe storage root path
        final unsafeMirrorPtr = jsonEncode({
          'device_id': 'peer-test-1',
          'local_dir': '/storage/emulated/0',
          'mode': 'pull_only',
          'max_file_size_mb': 100,
          'enabled': true,
        }).toNativeUtf8();
        final unsafeRaw = bindings.takeString(bindings.configureMirror(unsafeMirrorPtr));
        malloc.free(unsafeMirrorPtr);
        final unsafeDecoded = jsonDecode(unsafeRaw) as Map<String, dynamic>;
        expect(unsafeDecoded['ok'], isFalse);

        // 10. crodef_shutdown
        final shutdownJson = callAndFree(bindings.shutdown());
        expect(
          (shutdownJson['data'] as Map<String, dynamic>)['shutdown'],
          isTrue,
        );
      });

      test('CrodefFfiBackend wrapper runs full lifecycle via isolates', () async {
        final backend = CrodefFfiBackend.open(libraryPath: libPath);
        final initRes = await backend.init(
          CrodefInitConfig(
            dataDir: '${tempDir.path}/backend_data',
            deviceName: 'BackendIsolateNode',
            bindIp: '127.0.0.1',
            sftpPort: 0,
            pairPort: 0,
            enableMdns: false,
            autoStartHost: false,
          ),
        );
        expect(initRes.isOk, isTrue);
        expect(initRes.valueOrThrow.deviceName, 'BackendIsolateNode');

        final hostRes = await backend.startHost();
        expect(hostRes.isOk, isTrue);
        expect(hostRes.valueOrThrow.port, greaterThan(0));

        final shareRes = await backend.addShare(
          NewShareRequest(
            name: 'Docs',
            path: shareDir.path,
            defaultAccess: AccessLevel.readOnly,
          ),
        );
        expect(shareRes.isOk, isTrue);

        final sasRes = await backend.startSasPairing(const SasTarget.listen());
        expect(sasRes.isOk, isTrue);
        expect(sasRes.valueOrThrow.mode, 'listen');

        final listMirrorsRes = await backend.listMirrors();
        expect(listMirrorsRes.isOk, isTrue);
        expect(listMirrorsRes.valueOrThrow, isEmpty);

        final rotRes = await backend.rotateWebdavPassword();
        expect(rotRes.isOk, isTrue);
        expect(rotRes.valueOrThrow.port, 22448);
        expect(rotRes.valueOrThrow.password, isNotEmpty);

        final cfgRes = await backend.configureMirror(
          MirrorConfigInput(
            deviceId: 'ffi-peer-1',
            localDir: '${tempDir.path}/mirror_peer_1',
            mode: MirrorMode.pullOnly,
            maxFileSizeMb: 100,
            enabled: true,
          ),
        );
        if (cfgRes.isOk) {
          expect(cfgRes.valueOrThrow.deviceId, 'ffi-peer-1');
          final listed = await backend.listMirrors();
          expect(listed.valueOrThrow.length, 1);

          // Unpaired/offline peer sync returns structured CrodefError envelope rather than crashing.
          final syncRes = await backend.syncMirrorNow('ffi-peer-1');
          expect(syncRes.isOk || syncRes.errorOrNull != null, isTrue);

          final rmRes = await backend.removeMirror(
            'ffi-peer-1',
            deleteLocalFiles: true,
          );
          expect(rmRes.isOk, isTrue);
          expect(rmRes.valueOrThrow, isTrue);
        }

        final stopRes = await backend.stopHost();
        expect(stopRes.valueOrThrow, isTrue);

        final shutRes = await backend.shutdown();
        expect(shutRes.valueOrThrow, isTrue);
      });
    },
  );
}
