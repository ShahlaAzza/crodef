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

  test('CrodefNativeBindings declares all 30 C ABI functions', () {
    expect(CrodefNativeBindings.symbolCount, 30);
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

        // 8. crodef_shutdown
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

        final stopRes = await backend.stopHost();
        expect(stopRes.valueOrThrow, isTrue);

        final shutRes = await backend.shutdown();
        expect(shutRes.valueOrThrow, isTrue);
      });
    },
  );
}
