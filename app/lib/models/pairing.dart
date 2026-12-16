import 'access_level.dart';
import 'device.dart';
import 'json_utils.dart';

/// Result of `crodef_start_qr_pairing`.
class PairingQrSession {
  const PairingQrSession({
    required this.sessionId,
    required this.qrUri,
    required this.port,
    required this.expiresAtUnix,
    required this.fingerprint,
  });

  factory PairingQrSession.fromJson(Map<String, dynamic> json) =>
      PairingQrSession(
        sessionId: jsonString(json, 'session_id'),
        qrUri: jsonString(json, 'qr_uri'),
        port: jsonInt(json, 'port'),
        expiresAtUnix: jsonInt(json, 'expires_at_unix'),
        fingerprint: jsonString(json, 'fingerprint'),
      );

  final String sessionId;
  final String qrUri;
  final int port;
  final int expiresAtUnix;
  final String fingerprint;
}

/// Pending 6-digit SAS confirmation prompt (`PendingSasInfo`).
class PendingSasPrompt {
  const PendingSasPrompt({
    required this.sessionId,
    required this.sasCode,
    required this.peerDeviceId,
    required this.peerName,
    this.peerOs = OsType.unknown,
    this.peerFingerprint = '',
    this.role = 'responder',
  });

  factory PendingSasPrompt.fromJson(Map<String, dynamic> json) =>
      PendingSasPrompt(
        sessionId: jsonString(json, 'session_id'),
        sasCode: jsonString(json, 'sas_code'),
        peerDeviceId: jsonString(json, 'peer_device_id'),
        peerName: jsonString(json, 'peer_name'),
        peerOs: OsType.fromWire(json['peer_os']),
        peerFingerprint: jsonString(json, 'peer_fingerprint'),
        role: jsonString(json, 'role', 'responder'),
      );

  final String sessionId;
  final String sasCode;
  final String peerDeviceId;
  final String peerName;
  final OsType peerOs;
  final String peerFingerprint;
  final String role;

  /// SAS code formatted as `XXX-XXX`.
  String get formattedCode => formatSasCode(sasCode);
}

/// Formats a 6-digit SAS (`123456` / `123-456` / `123 456`) as `123-456`.
String formatSasCode(String raw) {
  final digits = raw.replaceAll(RegExp(r'[^0-9]'), '');
  if (digits.length == 6) {
    return '${digits.substring(0, 3)}-${digits.substring(3)}';
  }
  return raw;
}

/// Result of `crodef_start_sas_pairing`.
class PairingSasSession {
  const PairingSasSession({
    required this.sessionId,
    required this.mode,
    required this.status,
    this.port,
    this.expiresAtUnix,
    this.prompt,
  });

  factory PairingSasSession.fromJson(Map<String, dynamic> json) =>
      PairingSasSession(
        sessionId: jsonString(json, 'session_id'),
        mode: jsonString(json, 'mode'),
        status: jsonString(json, 'status'),
        port: jsonIntOrNull(json, 'port'),
        expiresAtUnix: jsonIntOrNull(json, 'expires_at_unix'),
        prompt: json['prompt'] == null
            ? null
            : PendingSasPrompt.fromJson(asJsonMap(json['prompt'])),
      );

  final String sessionId;

  /// `listen` or `connect`.
  final String mode;

  /// `listening`, `connecting`, or `awaiting_approval`.
  final String status;
  final int? port;
  final int? expiresAtUnix;
  final PendingSasPrompt? prompt;
}

/// Result of `crodef_approve_sas_pairing`.
class SasApproveResult {
  const SasApproveResult({required this.sessionId, required this.approved});

  factory SasApproveResult.fromJson(Map<String, dynamic> json) =>
      SasApproveResult(
        sessionId: jsonString(json, 'session_id'),
        approved: jsonBool(json, 'approved'),
      );

  final String sessionId;
  final bool approved;
}

/// Active pairing window in the state snapshot (`ActivePairingInfo`).
class ActivePairing {
  const ActivePairing({
    required this.sessionId,
    required this.mode,
    required this.port,
    required this.expiresAtUnix,
    this.qrUri,
  });

  factory ActivePairing.fromJson(Map<String, dynamic> json) => ActivePairing(
        sessionId: jsonString(json, 'session_id'),
        mode: jsonString(json, 'mode'),
        port: jsonInt(json, 'port'),
        expiresAtUnix: jsonInt(json, 'expires_at_unix'),
        qrUri: jsonStringOrNull(json, 'qr_uri'),
      );

  final String sessionId;

  /// `qr_listen`, `sas_listen`, or `sas_connect`.
  final String mode;
  final int port;
  final int expiresAtUnix;
  final String? qrUri;
}

/// Last pairing outcome (`PairingOutcomeInfo`).
class PairingOutcome {
  const PairingOutcome({
    required this.sessionId,
    required this.success,
    this.device,
    this.error,
  });

  factory PairingOutcome.fromJson(Map<String, dynamic> json) => PairingOutcome(
        sessionId: jsonString(json, 'session_id'),
        success: jsonBool(json, 'success'),
        device: json['device'] == null
            ? null
            : TrustedDevice.fromJson(asJsonMap(json['device'])),
        error: jsonStringOrNull(json, 'error'),
      );

  final String sessionId;
  final bool success;
  final TrustedDevice? device;
  final String? error;
}

/// Parsed preview of a `crodef://pair?...` URI so the user can verify the fingerprint
/// before joining.
class PairingUriPreview {
  const PairingUriPreview({
    required this.ip,
    required this.port,
    required this.fingerprint,
    required this.deviceName,
    this.os,
    this.expiresAtUnix,
  });

  final String ip;
  final int port;
  final String fingerprint;
  final String deviceName;
  final OsType? os;
  final int? expiresAtUnix;

  /// Returns `null` when [raw] is not a well-formed `crodef://pair?` URI.
  static PairingUriPreview? tryParse(String raw) {
    final s = raw.trim();
    const prefix = 'crodef://pair?';
    if (!s.startsWith(prefix)) return null;
    final Map<String, String> q = {};
    for (final part in s.substring(prefix.length).split('&')) {
      if (part.isEmpty) continue;
      final idx = part.indexOf('=');
      if (idx <= 0) return null;
      try {
        q[part.substring(0, idx)] =
            Uri.decodeQueryComponent(part.substring(idx + 1));
      } catch (_) {
        return null;
      }
    }
    final ip = q['ip'];
    final port = int.tryParse(q['port'] ?? '');
    final fp = q['fp'];
    final tok = q['tok'];
    final name = q['name'];
    if (ip == null ||
        port == null ||
        fp == null ||
        fp.isEmpty ||
        tok == null ||
        tok.isEmpty ||
        name == null ||
        name.isEmpty) {
      return null;
    }
    return PairingUriPreview(
      ip: ip.replaceAll('[', '').replaceAll(']', ''),
      port: port,
      fingerprint: fp,
      deviceName: name,
      os: q['os'] == null ? null : OsType.fromWire(q['os']),
      expiresAtUnix: int.tryParse(q['exp'] ?? ''),
    );
  }
}
