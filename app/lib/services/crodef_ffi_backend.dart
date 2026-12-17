import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../models/models.dart';
import 'crodef_backend.dart';

// ---------------------------------------------------------------------------
// Native signatures (see core/crodef-ffi/crodef_ffi.h)
// ---------------------------------------------------------------------------

typedef CrodefNoArgNative = Pointer<Utf8> Function();
typedef CrodefNoArgDart = Pointer<Utf8> Function();

typedef CrodefStr1Native = Pointer<Utf8> Function(Pointer<Utf8>);
typedef CrodefStr1Dart = Pointer<Utf8> Function(Pointer<Utf8>);

typedef CrodefStr2Native = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef CrodefStr2Dart = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);

typedef CrodefStr3Native = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);
typedef CrodefStr3Dart = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);

typedef CrodefU16Native = Pointer<Utf8> Function(Uint16);
typedef CrodefU16Dart = Pointer<Utf8> Function(int);

typedef CrodefStrBoolNative = Pointer<Utf8> Function(Pointer<Utf8>, Bool);
typedef CrodefStrBoolDart = Pointer<Utf8> Function(Pointer<Utf8>, bool);

typedef CrodefStr2BoolNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Bool,
);
typedef CrodefStr2BoolDart = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  bool,
);

typedef CrodefReadAtNative = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Size>,
);
typedef CrodefReadAtDart = Pointer<Utf8> Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Size>,
);

typedef CrodefStringFreeNative = Void Function(Pointer<Utf8>);
typedef CrodefStringFreeDart = void Function(Pointer<Utf8>);

/// Raw `dart:ffi` bindings for every C ABI symbol exported by `libcrodef_ffi`.
///
/// Every `char*` returned by Rust is a JSON envelope that MUST be released with
/// [stringFree] (`crodef_string_free`). Use [takeString] to read + free in one step.
class CrodefNativeBindings {
  CrodefNativeBindings(DynamicLibrary lib)
      : init = lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_init'),
        shutdown =
            lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>('crodef_shutdown'),
        getStateJson = lib
            .lookupFunction<CrodefNoArgNative, CrodefNoArgDart>('crodef_get_state_json'),
        setDeviceName = lib
            .lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_set_device_name'),
        startHost =
            lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>('crodef_start_host'),
        stopHost =
            lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>('crodef_stop_host'),
        addShare =
            lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_add_share'),
        removeShare =
            lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_remove_share'),
        setShareAccess = lib
            .lookupFunction<CrodefStr3Native, CrodefStr3Dart>('crodef_set_share_access'),
        startQrPairing = lib
            .lookupFunction<CrodefU16Native, CrodefU16Dart>('crodef_start_qr_pairing'),
        joinQrPairing = lib
            .lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_join_qr_pairing'),
        startSasPairing = lib
            .lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_start_sas_pairing'),
        approveSasPairing = lib.lookupFunction<CrodefStrBoolNative, CrodefStrBoolDart>(
          'crodef_approve_sas_pairing',
        ),
        listDiscoveredPeers = lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>(
          'crodef_list_discovered_peers',
        ),
        injectDiscoveredPeer = lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>(
          'crodef_inject_discovered_peer',
        ),
        removeDiscoveredPeer = lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>(
          'crodef_remove_discovered_peer',
        ),
        listTrustedDevices = lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>(
          'crodef_list_trusted_devices',
        ),
        revokeDevice =
            lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_revoke_device'),
        disconnectPeer =
            lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_disconnect_peer'),
        mountDevice =
            lib.lookupFunction<CrodefStr2Native, CrodefStr2Dart>('crodef_mount_device'),
        unmountDevice =
            lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>('crodef_unmount_device'),
        desktopEnvStatus = lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>(
          'crodef_desktop_env_status',
        ),
        configureMirror = lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>(
          'crodef_configure_mirror',
        ),
        removeMirror = lib.lookupFunction<CrodefStrBoolNative, CrodefStrBoolDart>(
          'crodef_remove_mirror',
        ),
        syncMirrorNow = lib.lookupFunction<CrodefStr1Native, CrodefStr1Dart>(
          'crodef_sync_mirror_now',
        ),
        listMirrors = lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>(
          'crodef_list_mirrors',
        ),
        rotateWebdavPassword = lib.lookupFunction<CrodefNoArgNative, CrodefNoArgDart>(
          'crodef_rotate_webdav_password',
        ),
        clientStat =
            lib.lookupFunction<CrodefStr2Native, CrodefStr2Dart>('crodef_client_stat'),
        clientReaddir =
            lib.lookupFunction<CrodefStr2Native, CrodefStr2Dart>('crodef_client_readdir'),
        clientReadAt =
            lib.lookupFunction<CrodefReadAtNative, CrodefReadAtDart>('crodef_client_read_at'),
        clientWriteAt = lib
            .lookupFunction<CrodefReadAtNative, CrodefReadAtDart>('crodef_client_write_at'),
        clientCreate = lib
            .lookupFunction<CrodefStr2BoolNative, CrodefStr2BoolDart>('crodef_client_create'),
        clientMkdir =
            lib.lookupFunction<CrodefStr2Native, CrodefStr2Dart>('crodef_client_mkdir'),
        clientRename =
            lib.lookupFunction<CrodefStr3Native, CrodefStr3Dart>('crodef_client_rename'),
        clientDelete = lib
            .lookupFunction<CrodefStr2BoolNative, CrodefStr2BoolDart>('crodef_client_delete'),
        stringFree = lib.lookupFunction<CrodefStringFreeNative, CrodefStringFreeDart>(
          'crodef_string_free',
        );

  /// Number of C ABI symbols bound by this class (lifecycle .. memory management).
  static const int symbolCount = 36;

  // Lifecycle & state
  final CrodefStr1Dart init;
  final CrodefNoArgDart shutdown;
  final CrodefNoArgDart getStateJson;
  final CrodefStr1Dart setDeviceName;
  // Host & shares
  final CrodefNoArgDart startHost;
  final CrodefNoArgDart stopHost;
  final CrodefStr1Dart addShare;
  final CrodefStr1Dart removeShare;
  final CrodefStr3Dart setShareAccess;
  // Pairing
  final CrodefU16Dart startQrPairing;
  final CrodefStr1Dart joinQrPairing;
  final CrodefStr1Dart startSasPairing;
  final CrodefStrBoolDart approveSasPairing;
  // Discovery & trust
  final CrodefNoArgDart listDiscoveredPeers;
  final CrodefStr1Dart injectDiscoveredPeer;
  final CrodefStr1Dart removeDiscoveredPeer;
  final CrodefNoArgDart listTrustedDevices;
  final CrodefStr1Dart revokeDevice;
  final CrodefStr1Dart disconnectPeer;
  // Desktop mounts
  final CrodefStr2Dart mountDevice;
  final CrodefStr1Dart unmountDevice;
  final CrodefNoArgDart desktopEnvStatus;
  // Local folder mirrors & WebDAV Hub
  final CrodefStr1Dart configureMirror;
  final CrodefStrBoolDart removeMirror;
  final CrodefStr1Dart syncMirrorNow;
  final CrodefNoArgDart listMirrors;
  final CrodefNoArgDart rotateWebdavPassword;
  // Client FS
  final CrodefStr2Dart clientStat;
  final CrodefStr2Dart clientReaddir;
  final CrodefReadAtDart clientReadAt;
  final CrodefReadAtDart clientWriteAt;
  final CrodefStr2BoolDart clientCreate;
  final CrodefStr2Dart clientMkdir;
  final CrodefStr3Dart clientRename;
  final CrodefStr2BoolDart clientDelete;
  // Memory management
  final CrodefStringFreeDart stringFree;

  static final Map<String, CrodefNativeBindings> _isolateCache = {};

  /// Opens (and caches per isolate) the bindings for library [path].
  static CrodefNativeBindings forPath(String path) =>
      _isolateCache[path] ??= CrodefNativeBindings(DynamicLibrary.open(path));

  /// Platform default file name of the Crodef FFI library.
  static String get defaultLibraryName {
    if (Platform.isWindows) return 'crodef_ffi.dll';
    if (Platform.isMacOS) return 'libcrodef_ffi.dylib';
    return 'libcrodef_ffi.so';
  }

  /// Ordered candidate locations for the native library.
  static List<String> candidatePaths({String? explicitPath}) {
    final name = defaultLibraryName;
    final out = <String>[];
    if (explicitPath != null && explicitPath.isNotEmpty) out.add(explicitPath);
    final env = Platform.environment['CRODEF_FFI_LIB'];
    if (env != null && env.isNotEmpty) out.add(env);
    if (!Platform.isAndroid && !Platform.isIOS) {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final sep = Platform.pathSeparator;
      out.add('$exeDir${sep}lib$sep$name'); // Linux bundle: bundle/lib/
      out.add('$exeDir$sep$name'); // Windows: next to crodef.exe
    }
    out.add(name); // System loader search path / Android jniLibs.
    return out;
  }

  /// Resolves the first loadable library path, or `null` when none loads.
  static String? resolveLibraryPath({String? explicitPath}) {
    for (final candidate in candidatePaths(explicitPath: explicitPath)) {
      final isBare = !candidate.contains('/') && !candidate.contains(r'\');
      if (!isBare && !File(candidate).existsSync()) continue;
      try {
        forPath(candidate);
        return candidate;
      } catch (_) {
        continue;
      }
    }
    return null;
  }

  /// Copies a returned `char*` into a Dart string and releases it via `crodef_string_free`.
  String takeString(Pointer<Utf8> ptr) {
    if (ptr == nullptr) {
      return '{"ok":false,"error":{"code":"EIO","message":"crodef-ffi returned NULL"}}';
    }
    try {
      return ptr.toDartString();
    } finally {
      stringFree(ptr);
    }
  }

  /// Calls [f] with temporary native UTF-8 copies of [args] (`null` -> `NULL`),
  /// freeing the argument buffers afterwards.
  String callWithStrings(
    List<String?> args,
    Pointer<Utf8> Function(List<Pointer<Utf8>> ptrs) f,
  ) {
    final ptrs = <Pointer<Utf8>>[
      for (final a in args) a == null ? nullptr : a.toNativeUtf8(),
    ];
    try {
      return takeString(f(ptrs));
    } finally {
      for (final p in ptrs) {
        if (p != nullptr) malloc.free(p);
      }
    }
  }
}

/// Live [CrodefBackend] backed by `libcrodef_ffi.so` / `crodef_ffi.dll`.
///
/// Native calls may block (network pairing, mounts, SAS handshake) so by default
/// each call runs on a short-lived background isolate via [Isolate.run].
class CrodefFfiBackend extends CrodefBackend {
  CrodefFfiBackend._(this.libraryPath, {this.useIsolates = true});

  /// Opens the native library from [libraryPath] (or the platform defaults).
  ///
  /// Throws [ArgumentError] when the library cannot be loaded.
  factory CrodefFfiBackend.open({
    String? libraryPath,
    bool useIsolates = true,
  }) {
    final resolved =
        CrodefNativeBindings.resolveLibraryPath(explicitPath: libraryPath);
    if (resolved == null) {
      throw ArgumentError(
        'Unable to load ${CrodefNativeBindings.defaultLibraryName} '
        '(tried ${CrodefNativeBindings.candidatePaths(explicitPath: libraryPath).join(', ')})',
      );
    }
    return CrodefFfiBackend._(resolved, useIsolates: useIsolates);
  }

  /// Returns `null` instead of throwing when the native library is unavailable.
  static CrodefFfiBackend? tryOpen({String? libraryPath}) {
    try {
      return CrodefFfiBackend.open(libraryPath: libraryPath);
    } catch (_) {
      return null;
    }
  }

  final String libraryPath;
  final bool useIsolates;

  @override
  bool get isNative => true;

  CrodefNativeBindings get bindings => CrodefNativeBindings.forPath(libraryPath);

  Future<String> _raw(String Function(CrodefNativeBindings b) call) {
    final path = libraryPath;
    if (!useIsolates) {
      return Future<String>.value(call(CrodefNativeBindings.forPath(path)));
    }
    return Isolate.run(() => call(CrodefNativeBindings.forPath(path)));
  }

  Future<CrodefResult<T>> _call<T>(
    String Function(CrodefNativeBindings b) call,
    T Function(Object? data) parse,
  ) async {
    try {
      final raw = await _raw(call);
      return CrodefResult.fromEnvelopeMap<T>(jsonDecode(raw), parse);
    } catch (e) {
      return CrodefResult<T>.err(CrodefError('FFI', e.toString()));
    }
  }

  static bool Function(Object?) _flag(String key) =>
      (Object? d) => (d is Map && d[key] == true);

  // ---- Lifecycle & state ----------------------------------------------------

  @override
  Future<CrodefResult<CrodefState>> init([
    CrodefInitConfig config = const CrodefInitConfig(),
  ]) {
    final cfg = jsonEncode(config.toJson());
    return _call(
      (b) => b.callWithStrings([cfg], (p) => b.init(p[0])),
      (d) => CrodefState.fromJson(asJsonMap(d)),
    );
  }

  @override
  Future<CrodefResult<bool>> shutdown() =>
      _call((b) => b.takeString(b.shutdown()), _flag('shutdown'));

  @override
  Future<CrodefResult<CrodefState>> getState() => _call(
        (b) => b.takeString(b.getStateJson()),
        (d) => CrodefState.fromJson(asJsonMap(d)),
      );

  @override
  Future<CrodefResult<CrodefState>> setDeviceName(String name) => _call(
        (b) => b.callWithStrings([name], (p) => b.setDeviceName(p[0])),
        (d) => CrodefState.fromJson(asJsonMap(d)),
      );

  // ---- Host & shares --------------------------------------------------------

  @override
  Future<CrodefResult<HostInfo>> startHost() => _call(
        (b) => b.takeString(b.startHost()),
        (d) => HostInfo.fromJson(asJsonMap(d)),
      );

  @override
  Future<CrodefResult<bool>> stopHost() =>
      _call((b) => b.takeString(b.stopHost()), _flag('stopped'));

  @override
  Future<CrodefResult<SharedFolder>> addShareJson(Map<String, dynamic> json) {
    final raw = jsonEncode(json);
    return _call(
      (b) => b.callWithStrings([raw], (p) => b.addShare(p[0])),
      (d) => SharedFolder.fromJson(asJsonMap(d)),
    );
  }

  @override
  Future<CrodefResult<bool>> removeShare(String shareId) => _call(
        (b) => b.callWithStrings([shareId], (p) => b.removeShare(p[0])),
        _flag('removed'),
      );

  @override
  Future<CrodefResult<bool>> setShareAccess(
    String shareId,
    String? deviceId,
    AccessLevel level,
  ) {
    final wire = level.wire;
    return _call(
      (b) => b.callWithStrings(
        [shareId, deviceId, wire],
        (p) => b.setShareAccess(p[0], p[1], p[2]),
      ),
      _flag('updated'),
    );
  }

  // ---- Pairing --------------------------------------------------------------

  @override
  Future<CrodefResult<PairingQrSession>> startQrPairing({int port = 0}) =>
      _call(
        (b) => b.takeString(b.startQrPairing(port)),
        (d) => PairingQrSession.fromJson(asJsonMap(d)),
      );

  @override
  Future<CrodefResult<TrustedDevice>> joinQrPairing(String qrUri) => _call(
        (b) => b.callWithStrings([qrUri], (p) => b.joinQrPairing(p[0])),
        (d) => TrustedDevice.fromJson(asJsonMap(d)),
      );

  @override
  Future<CrodefResult<PairingSasSession>> startSasPairing(SasTarget target) {
    final raw = jsonEncode(target.toJson());
    return _call(
      (b) => b.callWithStrings([raw], (p) => b.startSasPairing(p[0])),
      (d) => PairingSasSession.fromJson(asJsonMap(d)),
    );
  }

  @override
  Future<CrodefResult<SasApproveResult>> approveSasPairing(
    String sessionId,
    bool approve,
  ) =>
      _call(
        (b) => b.callWithStrings(
          [sessionId],
          (p) => b.approveSasPairing(p[0], approve),
        ),
        (d) => SasApproveResult.fromJson(asJsonMap(d)),
      );

  // ---- Discovery & trust ----------------------------------------------------

  @override
  Future<CrodefResult<List<DiscoveredPeer>>> listDiscoveredPeers() => _call(
        (b) => b.takeString(b.listDiscoveredPeers()),
        (d) => asJsonList(d)
            .map((e) => DiscoveredPeer.fromJson(asJsonMap(e)))
            .toList(growable: false),
      );

  @override
  Future<CrodefResult<DiscoveredPeer>> injectDiscoveredPeer(
    Map<String, dynamic> peerJson,
  ) {
    final raw = jsonEncode(peerJson);
    return _call(
      (b) => b.callWithStrings([raw], (p) => b.injectDiscoveredPeer(p[0])),
      (d) => DiscoveredPeer.fromJson(asJsonMap(d)),
    );
  }

  @override
  Future<CrodefResult<bool>> removeDiscoveredPeer(String deviceId) => _call(
        (b) =>
            b.callWithStrings([deviceId], (p) => b.removeDiscoveredPeer(p[0])),
        _flag('removed'),
      );

  @override
  Future<CrodefResult<List<TrustedDevice>>> listTrustedDevices() => _call(
        (b) => b.takeString(b.listTrustedDevices()),
        (d) => asJsonList(d)
            .map((e) => TrustedDevice.fromJson(asJsonMap(e)))
            .toList(growable: false),
      );

  @override
  Future<CrodefResult<bool>> revokeDevice(String deviceId) => _call(
        (b) => b.callWithStrings([deviceId], (p) => b.revokeDevice(p[0])),
        _flag('revoked'),
      );

  @override
  bool get supportsDisconnectPeer => true;

  @override
  Future<CrodefResult<int>> disconnectPeer(String deviceId) => _call(
        (b) => b.callWithStrings([deviceId], (p) => b.disconnectPeer(p[0])),
        (d) => jsonInt(asJsonMap(d), 'disconnected'),
      );

  // ---- Desktop mounts -------------------------------------------------------

  @override
  Future<CrodefResult<MountInfo>> mountDevice(
    String deviceId, [
    MountOptions? options,
  ]) {
    final opts = (options == null || options.isEmpty)
        ? null
        : jsonEncode(options.toJson());
    return _call(
      (b) => b.callWithStrings(
        [deviceId, opts],
        (p) => b.mountDevice(p[0], p[1]),
      ),
      (d) => MountInfo.fromJson(asJsonMap(d)),
    );
  }

  @override
  Future<CrodefResult<bool>> unmountDevice(String deviceId) => _call(
        (b) => b.callWithStrings([deviceId], (p) => b.unmountDevice(p[0])),
        _flag('unmounted'),
      );

  @override
  Future<CrodefResult<DesktopEnvStatus>> desktopEnvStatus() => _call(
        (b) => b.takeString(b.desktopEnvStatus()),
        (d) => DesktopEnvStatus.fromJson(asJsonMap(d)),
      );

  // ---- Local folder mirrors & WebDAV Hub ------------------------------------

  @override
  Future<CrodefResult<MirrorStatus>> configureMirror(MirrorConfigInput config) {
    final raw = jsonEncode(config.toJson());
    return _call(
      (b) => b.callWithStrings([raw], (p) => b.configureMirror(p[0])),
      (d) => MirrorStatus.fromJson(asJsonMap(d)),
    );
  }

  @override
  Future<CrodefResult<bool>> removeMirror(
    String deviceId, {
    bool deleteLocalFiles = false,
  }) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId],
          (p) => b.removeMirror(p[0], deleteLocalFiles),
        ),
        _flag('removed'),
      );

  @override
  Future<CrodefResult<MirrorStatus>> syncMirrorNow(String deviceId) => _call(
        (b) => b.callWithStrings([deviceId], (p) => b.syncMirrorNow(p[0])),
        (d) => MirrorStatus.fromJson(asJsonMap(d)),
      );

  @override
  Future<CrodefResult<List<MirrorStatus>>> listMirrors() => _call(
        (b) => b.takeString(b.listMirrors()),
        (d) => asJsonList(d)
            .map((e) => MirrorStatus.fromJson(asJsonMap(e)))
            .toList(growable: false),
      );

  @override
  Future<CrodefResult<WebDavHubInfo>> rotateWebdavPassword() => _call(
        (b) => b.takeString(b.rotateWebdavPassword()),
        (d) => WebDavHubInfo.fromJson(asJsonMap(d)),
      );

  // ---- Client FS ------------------------------------------------------------

  @override
  Future<CrodefResult<VfsMetadata>> clientStat(String deviceId, String vpath) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId, vpath],
          (p) => b.clientStat(p[0], p[1]),
        ),
        (d) => VfsMetadata.fromJson(asJsonMap(d)),
      );

  @override
  Future<CrodefResult<List<VfsDirEntry>>> clientReaddir(
    String deviceId,
    String vpath,
  ) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId, vpath],
          (p) => b.clientReaddir(p[0], p[1]),
        ),
        (d) => asJsonList(d)
            .map((e) => VfsDirEntry.fromJson(asJsonMap(e)))
            .toList(growable: false),
      );

  @override
  Future<CrodefResult<ClientReadResult>> clientReadAt(
    String deviceId,
    String vpath,
    int offset,
    int length,
  ) async {
    final path = libraryPath;
    final len = length < 0 ? 0 : length;
    try {
      String work() => _readAtWorker(path, deviceId, vpath, offset, len);
      final packed = useIsolates ? await Isolate.run(work) : work();
      final decoded = asJsonMap(jsonDecode(packed));
      final bytes = base64Decode(decoded['bytes'] as String? ?? '');
      return CrodefResult.fromEnvelopeMap<ClientReadResult>(
        decoded['envelope'],
        (_) => ClientReadResult(bytes),
      );
    } catch (e) {
      return CrodefResult.err(CrodefError('FFI', e.toString()));
    }
  }

  static String _readAtWorker(
    String libPath,
    String deviceId,
    String vpath,
    int offset,
    int len,
  ) {
    final b = CrodefNativeBindings.forPath(libPath);
    final buf = len == 0 ? nullptr.cast<Uint8>() : malloc<Uint8>(len);
    final outRead = malloc<Size>();
    final dev = deviceId.toNativeUtf8();
    final vp = vpath.toNativeUtf8();
    try {
      outRead.value = 0;
      final env = b.takeString(b.clientReadAt(dev, vp, offset, buf, len, outRead));
      final n = outRead.value;
      final bytes = n == 0
          ? Uint8List(0)
          : Uint8List.fromList(buf.asTypedList(n));
      return jsonEncode({
        'envelope': jsonDecode(env),
        'bytes': base64Encode(bytes),
      });
    } finally {
      malloc.free(dev);
      malloc.free(vp);
      malloc.free(outRead);
      if (buf != nullptr) malloc.free(buf);
    }
  }

  @override
  Future<CrodefResult<int>> clientWriteAt(
    String deviceId,
    String vpath,
    int offset,
    Uint8List data,
  ) async {
    final path = libraryPath;
    final payload = Uint8List.fromList(data);
    try {
      String work() => _writeAtWorker(path, deviceId, vpath, offset, payload);
      final raw = useIsolates ? await Isolate.run(work) : work();
      return CrodefResult.fromEnvelopeMap<int>(
        jsonDecode(raw),
        (d) => jsonInt(asJsonMap(d), 'bytes_written'),
      );
    } catch (e) {
      return CrodefResult.err(CrodefError('FFI', e.toString()));
    }
  }

  static String _writeAtWorker(
    String libPath,
    String deviceId,
    String vpath,
    int offset,
    Uint8List data,
  ) {
    final b = CrodefNativeBindings.forPath(libPath);
    final buf = data.isEmpty ? nullptr.cast<Uint8>() : malloc<Uint8>(data.length);
    final outWritten = malloc<Size>();
    final dev = deviceId.toNativeUtf8();
    final vp = vpath.toNativeUtf8();
    try {
      if (data.isNotEmpty) buf.asTypedList(data.length).setAll(0, data);
      outWritten.value = 0;
      return b.takeString(
        b.clientWriteAt(dev, vp, offset, buf, data.length, outWritten),
      );
    } finally {
      malloc.free(dev);
      malloc.free(vp);
      malloc.free(outWritten);
      if (buf != nullptr) malloc.free(buf);
    }
  }

  @override
  Future<CrodefResult<bool>> clientCreate(
    String deviceId,
    String vpath, {
    required bool isDir,
  }) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId, vpath],
          (p) => b.clientCreate(p[0], p[1], isDir),
        ),
        _flag('created'),
      );

  @override
  Future<CrodefResult<bool>> clientMkdir(String deviceId, String vpath) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId, vpath],
          (p) => b.clientMkdir(p[0], p[1]),
        ),
        _flag('created'),
      );

  @override
  Future<CrodefResult<bool>> clientRename(
    String deviceId,
    String oldVpath,
    String newVpath,
  ) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId, oldVpath, newVpath],
          (p) => b.clientRename(p[0], p[1], p[2]),
        ),
        _flag('renamed'),
      );

  @override
  Future<CrodefResult<bool>> clientDelete(
    String deviceId,
    String vpath, {
    bool recursive = false,
  }) =>
      _call(
        (b) => b.callWithStrings(
          [deviceId, vpath],
          (p) => b.clientDelete(p[0], p[1], recursive),
        ),
        _flag('deleted'),
      );
}
