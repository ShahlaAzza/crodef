import 'access_level.dart';
import 'json_utils.dart';

/// A paired, pinned peer stored in the local trust store (`crodef_types::TrustedDevice`).
class TrustedDevice {
  const TrustedDevice({
    required this.id,
    required this.name,
    required this.os,
    required this.fingerprint,
    this.ed25519Pubkey = const [],
    this.pairedAtUnix = 0,
    this.lastSeenUnix,
    this.lastAddrs = const [],
    this.defaultAccess = AccessLevel.none,
    this.revoked = false,
  });

  factory TrustedDevice.fromJson(Map<String, dynamic> json) => TrustedDevice(
        id: jsonString(json, 'id'),
        name: jsonString(json, 'name'),
        os: OsType.fromWire(json['os']),
        fingerprint: jsonString(json, 'fingerprint'),
        ed25519Pubkey: asJsonList(json['ed25519_pubkey'])
            .whereType<num>()
            .map((e) => e.toInt())
            .toList(growable: false),
        pairedAtUnix: jsonInt(json, 'paired_at_unix'),
        lastSeenUnix: jsonIntOrNull(json, 'last_seen_unix'),
        lastAddrs: jsonStringList(json, 'last_addrs'),
        defaultAccess: AccessLevel.fromWire(json['default_access']),
        revoked: jsonBool(json, 'revoked'),
      );

  final String id;
  final String name;
  final OsType os;
  final String fingerprint;
  final List<int> ed25519Pubkey;
  final int pairedAtUnix;
  final int? lastSeenUnix;
  final List<String> lastAddrs;
  final AccessLevel defaultAccess;
  final bool revoked;

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'os': os.wire,
        'ed25519_pubkey': ed25519Pubkey,
        'fingerprint': fingerprint,
        'paired_at_unix': pairedAtUnix,
        'last_seen_unix': lastSeenUnix,
        'last_addrs': lastAddrs,
        'default_access': defaultAccess.wire,
        'revoked': revoked,
      };

  TrustedDevice copyWith({bool? revoked, String? name}) => TrustedDevice(
        id: id,
        name: name ?? this.name,
        os: os,
        fingerprint: fingerprint,
        ed25519Pubkey: ed25519Pubkey,
        pairedAtUnix: pairedAtUnix,
        lastSeenUnix: lastSeenUnix,
        lastAddrs: lastAddrs,
        defaultAccess: defaultAccess,
        revoked: revoked ?? this.revoked,
      );
}

/// A LAN peer discovered via mDNS / Android `NsdManager` / manual entry.
class DiscoveredPeer {
  const DiscoveredPeer({
    required this.deviceId,
    required this.name,
    this.os = OsType.unknown,
    this.protocolVersion = 1,
    this.addrs = const [],
    this.sftpPort = 22440,
    this.pairPort,
    this.discoveredAtUnix = 0,
  });

  factory DiscoveredPeer.fromJson(Map<String, dynamic> json) => DiscoveredPeer(
        deviceId: jsonString(json, 'device_id'),
        name: jsonString(json, 'name'),
        os: OsType.fromWire(json['os']),
        protocolVersion: jsonInt(json, 'protocol_version', 1),
        addrs: jsonStringList(json, 'addrs'),
        sftpPort: jsonInt(json, 'sftp_port', 22440),
        pairPort: jsonIntOrNull(json, 'pair_port'),
        discoveredAtUnix: jsonInt(json, 'discovered_at_unix'),
      );

  final String deviceId;
  final String name;
  final OsType os;
  final int protocolVersion;
  final List<String> addrs;
  final int sftpPort;
  final int? pairPort;
  final int discoveredAtUnix;

  String? get primaryAddr => addrs.isEmpty ? null : addrs.first;

  Map<String, dynamic> toJson() => {
        'device_id': deviceId,
        'name': name,
        'os': os.wire,
        'protocol_version': protocolVersion,
        'addrs': addrs,
        'sftp_port': sftpPort,
        'pair_port': pairPort,
        'discovered_at_unix': discoveredAtUnix,
      };
}
