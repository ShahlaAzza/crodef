# Crodef Wire Protocol Specification

This document specifies the network discovery, pairing handshake, SSH2/SFTP v3 transport, and `crodef-ctrl` JSON-RPC protocols implemented by `crodef-protocol` and `crodef-client` (`protocol version = 1`).

---

## 1. Port & Transport Overview

| Port | Protocol | Lifecycle | Purpose |
| --- | --- | --- | --- |
| **UDP 5353** | mDNS / DNS-SD (`_crodef._tcp.local.`) | Active while online | Zero-conf LAN peer discovery (untrusted IP/port hints only) |
| **TCP 22440** | SSH2 (`sftp` v3 + `crodef-ctrl`) | Always listening when Host active | Authenticated encrypted file access and control RPC |
| **TCP 22441** | Crodef Pairing Protocol (TCP) | **Ephemeral (120s TTL)** | Active **only** while user opens a pairing window; closed at all other times |

> [!NOTE]
> All ports (`22440`, `22441`) are configurable in `settings.json`. Both mDNS and manual `IP:Port` entry resolve dynamically to the configured ports.

---

## 2. Device Identity & Fingerprints

Each Crodef installation generates one long-term **Ed25519** keypair (`pk` = 32 bytes, `sk` = 32-byte seed):

- **Digest**: `H = SHA-256(ed25519_public_key_32_bytes)` (32 bytes).
- **Canonical `DeviceId` (`id`)**: Lowercase hexadecimal encoding of the first 16 bytes (128 bits) of `H` (32 hex chars, e.g., `a3f90c21b84e7d1904c2e19a7712b80f`).
- **Display Fingerprint (`fp`)**: First 8 bytes (64 bits) of `H` formatted as 4 uppercase hex groups separated by hyphens:
  `XXXX-XXXX-XXXX-XXXX` (e.g., `A3F9-0C21-B84E-7D19`).

---

## 3. mDNS Service Discovery (`_crodef._tcp.local.`)

- **Service Type**: `_crodef._tcp.local.`
- **Instance Name**: `<SanitizedName>-<First8OfDeviceId>._crodef._tcp.local.` (UTF-8, truncated to <= 63 octets).
- **SRV Port**: Host's active `sftp_port` (default `22440`).
- **Address Records**: Host LAN IPv4 (and optionally non-temporary LAN IPv6) addresses.

### TXT Record Keys (Mandatory)

Every TXT key/value pair MUST remain compact (RFC 6763 <= 255 bytes per string):

| Key | Type / Format | Example | Description |
| --- | --- | --- | --- |
| `id` | 32-char lowercase hex | `a3f90c21b84e7d1904c2e19a7712b80f` | Canonical `DeviceId` derived from `SHA-256(pubkey)[0..16]`. |
| `name` | UTF-8 string (<= 64 bytes) | `Workstation` | Human-readable device display name. |
| `os` | Enum string | `linux` \| `windows` \| `android` | Lowercase `OsType` tag. |
| `ver` | Decimal integer | `1` | Crodef wire protocol version. |
| `sftp_port` | Decimal integer (`1..65535`) | `22440` | TCP port for SSH2 (`sftp` + `crodef-ctrl`). |
| `pair_port` | Decimal integer (`0` or `1..65535`) | `22441` or `0` | Pairing TCP port when a 120s pairing window is open; **`0`** when closed. |

### Platform Discovery Adapters

- **Linux / Windows**: `crodef-protocol` / `crodef-client` run pure-Rust `mdns-sd` for registration and browsing.
- **Android**: Kotlin `NsdManager` resolves `_crodef._tcp.` services (with scoped `WifiManager.MulticastLock` held only during active discovery) and pushes normalized peer records into Rust via JNI.
- **Manual `IP:Port`**: When multicast is blocked by AP client isolation or VLAN rules, users may supply `IP:Port` directly (targeting `pair_port` for pairing or `sftp_port` for an already-paired peer).

---

## 4. QR Pairing URI Schema

When the user opens QR pairing on a Host, Crodef opens port `22441` for **120 seconds**, generates a fresh **128-bit (16-byte) CSPRNG single-use token** (`tok`), and encodes the following URI as a QR code:

```text
crodef://pair?v=1&ip=192.168.1.42&port=22441&fp=A3F9-0C21-B84E-7D19&tok=9f4b8e21a07c4d638e12f90ab3c41d77&name=My%20Laptop
```

| Query Param | Required | Validation Rule |
| --- | --- | --- |
| `v` | Yes | Must equal `1`. |
| `ip` | Yes | Valid IPv4 address or RFC 3986 bracketed IPv6 literal (`[fe80::...]`). |
| `port` | Yes | Integer `1..=65535` (default `22441`). |
| `fp` | Yes | Exact `XXXX-XXXX-XXXX-XXXX` uppercase hex fingerprint of Host's Ed25519 key. |
| `tok` | Yes | Exactly 32 lowercase hex chars (`[0-9a-f]{32}`), representing the 128-bit single-use token. |
| `name` | Yes | Percent-encoded UTF-8 display name of the Host. |

Clients MUST ignore unrecognized query parameters for forward compatibility and reject any URI missing mandatory fields or expired tokens.

---

## 5. Pairing TCP Wire Protocol (Port `22441`)

### Framing

All messages over TCP port `22441` use length-prefixed UTF-8 JSON framing:

```text
+-------------------------------+-----------------------------------+
| length: u32 (big-endian)      | payload: UTF-8 JSON (length B)    |
+-------------------------------+-----------------------------------+
```

- **Maximum Frame Size**: `65,536` bytes (`64 KiB`). Frames exceeding `64 KiB` MUST trigger immediate connection close.
- **Window & Timeout Rules**:
  - Port `22441` MUST NOT bind or accept connections outside an active 120-second pairing window.
  - Unauthenticated idle timeout: `15 seconds`. Total session lifetime bounded by remaining pairing window TTL (`<= 120 seconds`).
  - Maximum 1 concurrent completed pairing per single-use token (`tok` invalidated immediately upon use or rejection).

### 5.1 QR Pairing Handshake

QR pairing authenticates **Host -> Client** via the out-of-band `fp` in the QR code and **Client -> Host** via possession of the 128-bit secret `tok`—without ever sending raw `tok` in cleartext over the LAN:

```mermaid
sequenceDiagram
    participant C as Client (QR Scanner)
    participant H as Host (Port 22441, 120s Window)

    Note over C: Scans QR (ip, port, fp, tok, name)
    C->>H: PairHello (mode="qr", id, name, os, ed25519_pk_c, x25519_epk_c, nonce_c)
    H->>C: PairServerHello (id, name, os, ed25519_pk_h, x25519_epk_h, nonce_h, sftp_port, host_sig)
    Note over C: Verify fp(ed25519_pk_h) == qr.fp<br/>Compute ECDH shared_secret<br/>Verify host_sig over transcript
    Note over H: Compute ECDH shared_secret
    C->>H: PairQrAuth (tok_mac, client_sig)
    Note over H: Constant-time verify tok_mac == HMAC-SHA256(tok, shared_secret || transcript)<br/>Verify client_sig; consume tok (single-use)
    H->>C: PairResult (status="accepted", sftp_port)
    Note over C,H: Both persist peer to TrustStore & close 22441
```

#### Message Definitions (QR Mode)

1. **`PairHello` (Client -> Host)**:
   ```json
   {
     "type": "PairHello",
     "version": 1,
     "mode": "qr",
     "device_id": "7b2e...",
     "name": "Pixel 9",
     "os": "android",
     "ed25519_pubkey": "<base64-32B>",
     "x25519_pubkey": "<base64-32B>",
     "nonce": "<base64-16B>"
   }
   ```
2. **`PairServerHello` (Host -> Client)**:
   ```json
   {
     "type": "PairServerHello",
     "version": 1,
     "device_id": "a3f9...",
     "name": "Workstation",
     "os": "linux",
     "ed25519_pubkey": "<base64-32B>",
     "x25519_pubkey": "<base64-32B>",
     "nonce": "<base64-16B>",
     "sftp_port": 22440,
     "host_sig": "<base64-Ed25519-64B>"
   }
   ```
   - `shared_secret = X25519(sk_eph, peer_x25519_pk)` (reject if all-zero).
   - `transcript = "crodef-qr-v1" || pk_c || pk_h || epk_c || epk_h || nonce_c || nonce_h` (with 4-byte BE length prefixes on variable fields).
   - `host_sig = Ed25519_Sign(host_ed25519_sk, SHA-256(transcript))`.
   - Client rejects immediately if `fingerprint(ed25519_pubkey) != qr.fp` or `host_sig` fails.
3. **`PairQrAuth` (Client -> Host)**:
   ```json
   {
     "type": "PairQrAuth",
     "tok_mac": "<base64-HMAC-SHA256-32B>",
     "client_sig": "<base64-Ed25519-64B>"
   }
   ```
   - `tok_mac = HMAC-SHA256(key = raw_16B_tok, msg = shared_secret || SHA-256(transcript))`.
   - `client_sig = Ed25519_Sign(client_ed25519_sk, SHA-256(transcript || tok_mac))`.
   - Host verifies `tok_mac` in constant time against the active token and immediately marks `tok` consumed so it cannot be replayed.
4. **`PairResult` (Host -> Client)**:
   ```json
   {
     "type": "PairResult",
     "status": "accepted",
     "reason": null
   }
   ```
   (`status` is `"accepted"`, `"rejected"`, `"expired"`, or `"error"`).

---

### 5.2 6-Digit SAS Pairing Handshake (`X25519 + HKDF-SHA256`)

SAS pairing requires no camera/QR and defends against active MitM via a 6-digit Short Authentication String (`XXX-XXX`) visually verified on both devices:

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder (Port 22441, 120s Window)

    I->>R: PairHello (mode="sas", id, name, os, ed25519_pk_i, x25519_epk_i, nonce_i)
    R->>I: PairServerHello (id, name, os, ed25519_pk_r, x25519_epk_r, nonce_r, sftp_port)
    Note over I,R: Both derive X25519 shared_secret + HKDF-SHA256<br/>Display 6-digit SAS (XXX-XXX) + Peer Fingerprint
    Note over I,R: Users visually compare codes and tap Confirm
    I->>R: PairSasConfirm (mac_i, ed25519_sig_i)
    R->>I: PairSasConfirm (mac_r, ed25519_sig_r)
    Note over I,R: Verify peer MAC & Ed25519 signature
    R->>I: PairResult (status="accepted")
    Note over I,R: Both persist peer to TrustStore & close 22441
```

#### SAS Key Derivation (`X25519 + HKDF-SHA256`)

1. Both sides compute `shared_secret = X25519(my_ephemeral_sk, peer_ephemeral_pk)` and abort if `shared_secret` is the all-zero low-order point.
2. Build canonical transcript:
   ```text
   transcript = "crodef-sas-v1"
             || u32_be(len(pk_i))  || pk_i
             || u32_be(len(pk_r))  || pk_r
             || u32_be(len(epk_i)) || epk_i
             || u32_be(len(epk_r)) || epk_r
             || nonce_i || nonce_r
   ```
3. Derive PRK and keys via **HKDF-SHA256**:
   - `salt = SHA-256(transcript)`
   - `PRK = HKDF-Extract(salt, ikm = shared_secret)`
   - `sas_bytes = HKDF-Expand(PRK, info = "crodef-sas-code-v1", len = 4)`
   - `auth_key  = HKDF-Expand(PRK, info = "crodef-sas-auth-v1", len = 32)`
4. Compute 6-digit display code:
   - `code_val = u32::from_be_bytes(sas_bytes) % 1_000_000`
   - Formatted as zero-padded `XXX-XXX` (e.g., `048-917`).
5. Display `XXX-XXX`, peer `name`, and peer fingerprint (`XXXX-XXXX-XXXX-XXXX`) on both screens. Only after local user confirmation:
   - Send `PairSasConfirm`:
     ```json
     {
       "type": "PairSasConfirm",
       "mac": "<base64-HMAC-SHA256-32B>",
       "ed25519_sig": "<base64-Ed25519-64B>"
     }
     ```
   - `mac = HMAC-SHA256(auth_key, role_tag || SHA-256(transcript))` where `role_tag` is `"init"` or `"resp"`.
   - `ed25519_sig = Ed25519_Sign(my_ed25519_sk, role_tag || SHA-256(transcript))`.
6. Both sides verify peer `mac` and `ed25519_sig` before emitting `PairResult { "status": "accepted" }` and committing to `TrustStore`. Any user rejection or timeout closes the session, zeroizes ephemeral secrets, and leaves `TrustStore` unchanged.

---

## 6. SSH2 & SFTP v3 Data Transport (Port `22440`)

All file access and control RPC operate over SSH2 (`russh`) on TCP `22440`:

### Cryptographic Suites & Authentication

- **Key Exchange**: `curve25519-sha256` / `curve25519-sha256@libssh.org`.
- **Host Key Algorithm**: Strictly `ssh-ed25519`.
- **AEAD Ciphers**: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`.
- **Client Authentication**: Strictly **`publickey`** (`ssh-ed25519`). `password`, `keyboard-interactive`, and `none` authentication methods MUST be disabled on the server.
- **Server Host-Key Pinning**: Client MUST reject any server whose `ssh-ed25519` host key does not match the exact `ed25519_pubkey` stored in `TrustStore` for that peer.
- **Authorization Gate**: Server resolves the authenticated `ssh-ed25519` public key to a `TrustedDevice`. Unknown or revoked keys fail authentication immediately.

### SFTP v3 Subsystem (`"sftp"`)

Implemented via `russh-sftp` (SFTP draft-02 / version 3) backed by `crodef-vfs`:

- **Virtual Root (`/`)**: Read-only synthesized directory listing every `SharedFolder` whose ACL for the authenticated `DeviceId` is `ReadOnly` or `ReadWrite`. Shares with `AccessLevel::None` are omitted.
- **Supported Operations**:
  - `INIT` (negotiates version `3`)
  - `OPENDIR`, `READDIR`, `CLOSE`
  - `STAT`, `LSTAT`, `FSTAT`, `REALPATH`, `READLINK` (sandboxed; never resolves outside share root)
  - `OPEN`, `READ`, `WRITE`, `SETSTAT`, `FSETSTAT`
  - `REMOVE`, `MKDIR`, `RMDIR`, `RENAME`
  - Optional `statvfs@openssh.com` extended packet for drive capacity reporting (`total_bytes`, `available_bytes`).
- **ACL Mapping to SFTP Status Codes**:
  - Any mutating request (`OPEN` with write/create/truncate flags, `WRITE`, `SETSTAT`, `FSETSTAT`, `REMOVE`, `MKDIR`, `RMDIR`, `RENAME`) on `/` or on a `ReadOnly` share returns `SSH_FX_PERMISSION_DENIED`.
  - Unknown paths or hidden (`AccessLevel::None`) shares return `SSH_FX_NO_SUCH_FILE`.
  - Symlink-escape or `..` traversal attempts outside share root return `SSH_FX_PERMISSION_DENIED`.

---

## 7. `crodef-ctrl` JSON-RPC Channel

Once authenticated on port `22440`, the client opens a second SSH2 session channel alongside `"sftp"` and requests SSH subsystem `"crodef-ctrl"`.

### Wire Framing

Messages over the `"crodef-ctrl"` SSH channel stream use the same `4-byte big-endian length` + `UTF-8 JSON-RPC 2.0` framing (max `64 KiB` per frame) to avoid newline parsing ambiguities.

### RPC Methods & Notifications

#### 1. `Ping` / `Pong` (Keepalive Heartbeat)

Client -> Host request (default interval `15s`, timeout `5s`):

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "Ping",
  "params": {
    "ts_ms": 1734350000123
  }
}
```

Host -> Client response:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "method": "Pong",
    "ts_ms": 1734350000123,
    "uptime_ms": 842100
  }
}
```

#### 2. `DeviceInfo`

Queries host identity, OS, and capabilities:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "DeviceInfo",
  "params": {}
}
```

Response:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "device_id": "a3f90c21b84e7d1904c2e19a7712b80f",
    "name": "Workstation",
    "os": "linux",
    "protocol_version": 1,
    "app_version": "0.1.0",
    "sftp_port": 22440
  }
}
```

#### 3. `ListShares`

Lists shares currently authorized for the authenticated client `DeviceId`:

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "ListShares",
  "params": {}
}
```

Response:

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "shares": [
      {
        "share_id": "sh_01J8X9Z2K4",
        "alias": "Documents",
        "access": "ReadWrite",
        "total_bytes": 512110190592,
        "available_bytes": 198432915456
      },
      {
        "share_id": "sh_01J8XA19Q0",
        "alias": "Photos",
        "access": "ReadOnly",
        "total_bytes": 512110190592,
        "available_bytes": 198432915456
      }
    ]
  }
}
```

#### 4. `SharesUpdated` (Server -> Client Push Notification)

JSON-RPC notification (omits `id`) pushed asynchronously over all active `"crodef-ctrl"` channels whenever the host adds, removes, renames, or updates per-device ACLs affecting that peer:

```json
{
  "jsonrpc": "2.0",
  "method": "SharesUpdated",
  "params": {
    "shares": [
      {
        "share_id": "sh_01J8X9Z2K4",
        "alias": "Documents",
        "access": "ReadOnly",
        "total_bytes": 512110190592,
        "available_bytes": 198432915456
      }
    ]
  }
}
```

Upon receipt, `crodef-client` immediately purges its cached `/` directory listing and share permissions for that peer and triggers OS explorer invalidation (FUSE/WinFsp cache refresh or Android `DocumentsContract` `notifyChange`).

### Standard JSON-RPC Error Codes

| Code | Meaning |
| --- | --- |
| `-32600` | Invalid JSON-RPC request frame |
| `-32601` | Unknown method |
| `-32602` | Invalid params |
| `-32001` | Unauthorized / peer revoked |
| `-32002` | Internal VFS or host error |
