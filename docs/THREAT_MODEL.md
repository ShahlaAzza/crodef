# Crodef Security & Threat Model

Crodef (`dev.crodef.app`) exposes local user storage directly over a local area network (LAN). This document defines the threat model, trust boundaries, cryptographic and filesystem mitigations, device revocation mechanics, and OS-specific security trade-offs across Linux, Windows, and Android.

---

## 1. Assets & Trust Boundaries

### Protected Assets

1. **Local Host Filesystem**: Unshared directories/system files (must remain strictly unreachable) and shared folders (constrained by per-device `None | ReadOnly | ReadWrite` ACLs).
2. **Device Identity Private Key (`identity.key`)**: Long-term Ed25519 private key authenticating the device on port `22440` and during pairing.
3. **`TrustStore` & Share ACL Database**: Maps trusted `DeviceId`s to pinned Ed25519 public keys and per-share access permissions.
4. **Ephemeral Pairing Secrets**: 128-bit single-use QR tokens (`tok`), X25519 ephemeral private keys, and 6-digit SAS session state.
5. **Data in Transit**: Directory metadata, filenames, and file contents transferred over the LAN.

### Trust Boundaries

- **Boundary A — Host vs. Untrusted LAN**: Any host on the local Wi-Fi/Ethernet subnet, including rogue devices, compromised IoT nodes, ARP/mDNS spoofers, or passive sniffers.
- **Boundary B — Host VFS vs. Authenticated Peer**: A legitimately paired device whose access must still be strictly confined to its authorized shares and ACLs (`None`, `ReadOnly`, `ReadWrite`) without escaping into the host OS.
- **Boundary C — App Sandbox vs. Device Storage (Android)**: The boundary enforced by Android Scoped Storage (`SAF`) versus optional full-storage grants (`MANAGE_EXTERNAL_STORAGE`).

---

## 2. LAN Threat Model & Adversary Capabilities

| Threat | Adversary Action | Impact if Unmitigated |
| --- | --- | --- |
| **T1: Passive LAN Eavesdropping** | Sniffs mDNS, pairing packets, or SFTP traffic on open/shared Wi-Fi. | Leaks files, credentials, or QR pairing tokens. |
| **T2: Active LAN MitM / Rogue Endpoint** | ARP poisoning, Evil Twin AP, or mDNS spoofing redirecting `22440` / `22441` to an attacker-controlled proxy. | Intercepts pairing or hijacks client file reads/writes. |
| **T3: Unauthorized Port Probing** | Scans port `22440` or `22441` on LAN to brute-force access or pair silently. | Unauthorized pairing or remote filesystem access. |
| **T4: Path Traversal & Symlink Escape** | Paired peer requests `/Share/../../etc/passwd` or creates/follows a symlink inside a shared folder pointing outside the share root. | Arbitrary host file read/write outside shared folders. |
| **T5: Compromised / Stolen Trusted Peer** | A previously paired laptop or phone is lost, stolen, or compromised. | Continued unauthorized read/write access to host shares. |
| **T6: Public Network Exposure (Windows)** | Laptop connects to untrusted coffee-shop/airport Wi-Fi while Crodef daemon runs. | Exposes listening sockets to hostile public subnets. |

---

## 3. Mitigations Against MitM, Spoofing & Unauthorized Access

### Ephemeral Pairing Attack Surface (`22441`)

- Port `22441` is **closed by default**. The listener binds and accepts connections **only** when the user explicitly enters Pairing mode and terminates automatically after **120 seconds** (or upon completion/cancellation).
- Outside pairing windows, mDNS advertises `pair_port=0` and port `22441` refuses all connections (`ECONNREFUSED`).

### QR Pairing MitM Defenses

- **Out-of-Band Host Key Pin (`fp`)**: The QR code carries the host's 64-bit Ed25519 fingerprint (`XXXX-XXXX-XXXX-XXXX`). During `PairServerHello`, the client verifies `fingerprint(host_ed25519_pk) == qr.fp` and verifies the host's Ed25519 signature over the ephemeral X25519 transcript. An active MitM without the host's Ed25519 private key cannot impersonate the host.
- **Zero-Exposure Token Proof (`tok`)**: The 128-bit single-use CSPRNG token (`tok`) is **never sent in cleartext** over the network. The client proves possession via `HMAC-SHA256(tok, x25519_shared_secret || SHA-256(transcript))`, preventing passive sniffers or active proxies from learning or replaying `tok`.
- **Single-Use & TTL Enforcement**: `tok` is invalidated in constant time immediately after the first authentication attempt or upon 120s expiry.

### 6-Digit SAS Pairing MitM Defenses (`X25519 + HKDF-SHA256`)

- Both peers perform ephemeral X25519 ECDH (`x25519-dalek`) and derive `XXX-XXX` via HKDF-SHA256 bound to **both** long-term Ed25519 keys, **both** ephemeral X25519 keys, and both 128-bit nonces.
- An active MitM attempting to split the X25519 exchange produces two independent shared secrets and cannot force matching 6-digit SAS codes without winning a 1-in-1,000,000 guess inside a single interactive 120s human-confirmed ceremony.
- Both users must inspect the peer's device name, fingerprint, and `XXX-XXX` code and explicitly tap **Confirm** before either side signs `PairSasConfirm` and writes to `TrustStore`.

### SSH2 Data Plane (`22440`) & Untrusted mDNS Handling

- **mDNS Untrusted Hint Model**: `_crodef._tcp.local.` TXT/A/SRV records are treated purely as untrusted IP/port hints. Spoofing mDNS cannot authenticate a peer or bypass encryption.
- **Strict Host-Key Pinning**: When connecting to port `22440`, `crodef-client` disables TOFU completely and aborts immediately if the server's `ssh-ed25519` host key differs byte-for-byte from the pinned `TrustedDevice.ed25519_pubkey` in `TrustStore`.
- **Public-Key-Only Client Auth**: `crodef-protocol` configures `russh` to allow **only** `ssh-ed25519` `publickey` authentication (`password`, `keyboard-interactive`, and `none` methods are disabled). Every connection is cryptographically tied to a `DeviceId` in `TrustStore`.
- **AEAD Transport Encryption**: All SFTP and `crodef-ctrl` traffic is protected by `curve25519-sha256` KEX and `chacha20-poly1305@openssh.com` / `aes256-gcm@openssh.com`.

---

## 4. VFS Sandbox, ACL Enforcement & Symlink-Escape Defenses

All SFTP operations pass through `crodef-vfs::VfsRouter` before reaching `HostStorageBackend`.

### Virtual Root (`/`) & Default-Deny ACLs

- `/` is a **synthesized read-only virtual root** computed dynamically per authenticated `DeviceId`.
- Each `SharedFolder` maps `DeviceId -> AccessLevel { None, ReadOnly, ReadWrite }`, defaulting strictly to **`None`**.
- Shares with `AccessLevel::None` are omitted from `/` `READDIR` results and return `SSH_FX_NO_SUCH_FILE` on direct `STAT`/`OPEN` attempts—preventing even existence enumeration.
- All mutating SFTP operations (`OPEN` with write/create/append/truncate flags, `WRITE`, `SETSTAT`, `FSETSTAT`, `REMOVE`, `MKDIR`, `RMDIR`, `RENAME`) are rejected with `SSH_FX_PERMISSION_DENIED` on `/` and on any `ReadOnly` share.

### Canonical Path & Symlink-Escape Defenses

Crodef enforces strict containment within each shared directory's canonical filesystem root (`share_root_canon`):

1. **Lexical Normalization & Bad Character Rejection**:
   - Reject NUL bytes (`\0`), invalid UTF-8, and path components attempting traversal above virtual share root (`..` resolving above `/<ShareAlias>`).
   - Reject Windows backslashes (`\`) inside virtual SFTP POSIX paths to prevent cross-platform separator confusion.
2. **Symlink-Escape Blocking (`PosixPath` Backend)**:
   - At share initialization, `share_root_canon = std::fs::canonicalize(root_path)` resolves all ancestor symlinks once.
   - Before any file/directory access, `crodef-vfs` resolves the requested path safely:
     - Existing paths are canonicalized (`canonicalize`) and checked with `resolved_path.starts_with(&share_root_canon)`.
     - Non-existent targets (for `create_file`, `mkdir`, `rename` destination) canonicalize the nearest existing ancestor directory, verify `ancestor_canon.starts_with(&share_root_canon)`, and validate remaining relative components contain no `..` or symlink traversal.
   - **No Arbitrary Symlink Creation / Following Out-of-Tree**: Crodef disables `SYMLINK` SFTP creation over the wire (`SSH_FX_OP_UNSUPPORTED` / `SSH_FX_PERMISSION_DENIED`) so a `ReadWrite` peer cannot plant an outbound symlink (e.g., `ln -s /etc/shadow secret`) and then read it back.
   - **Pre-existing Local Symlinks**: Any existing symlink inside a shared folder whose target canonicalizes outside `share_root_canon` is blocked (`SSH_FX_PERMISSION_DENIED`) on `OPEN`/`STAT`/`READDIR` traversal (and `O_NOFOLLOW` is used when opening terminal path components where supported by the OS).
   - **TOCTOU Mitigation**: Parent directories are verified and opened securely; file opens verify final descriptor/canonical invariants rather than blindly trusting a stale path string.

---

## 5. Device Revocation Lifecycle

When a user revokes a trusted device in the **Devices** screen (or via `crodef-cli`):

1. **Atomic Trust Removal**: `TrustStoreBackend::revoke_device(device_id)` removes the peer's public key from memory and atomically writes `trust_store.json` (`temp + fsync + rename`).
2. **ACL Purge**: Per-device ACL entries for that `device_id` across all `SharedFolder` records are stripped (`AccessLevel::None`).
3. **Immediate Active Session Termination**:
   - Host side (`crodef-protocol`): looks up all active SSH2 connections authenticated as `device_id` and immediately terminates their TCP/SSH2 sessions and open SFTP/control handles.
   - Client side (`crodef-client`): disconnects active SFTP sessions to that peer, unmounts `~/Crodef/<DeviceName>` / `\\crodef\<DeviceName>`, notifies Android `CrodefDocumentsProvider` to drop the root (`notifyChange`), and evicts all cached metadata and read-ahead buffers.
4. **Re-Authentication Requirement**: Subsequent reconnect attempts from the revoked key on port `22440` fail SSH2 `publickey` authentication immediately; re-enabling access requires a full fresh QR or SAS pairing ceremony.

---

## 6. Android Storage Security Trade-Offs: SAF vs. All Files Access

Android hosts run inside `CrodefHostService` (`ForegroundService`) with two selectable storage backends:

| Property | SAF (`ACTION_OPEN_DOCUMENT_TREE`) — **Default** | All Files Access (`MANAGE_EXTERNAL_STORAGE`) — **Optional** |
| --- | --- | --- |
| **Privilege Scope** | **Least privilege**: OS grants persistent access **only** to specific folder URI trees explicitly picked by the user. | **Broad storage access**: App UID can read/write all shared storage under `/storage/emulated/0` (excluding `/Android/data` & `/Android/obb` restricted dirs on modern Android). |
| **App Store Policy** | Compliant with Google Play scoped-storage policy by default. | Restricted permission requiring Google Play policy justification; best suited for sideload/enterprise/power users. |
| **Symlink & VFS Enforcement** | Enforced doubly: Android `DocumentsContract` provider isolates tree URIs, and `crodef-vfs` enforces virtual share root + per-device ACLs. | Relies entirely on Crodef's Rust `crodef-vfs` canonicalization, `O_NOFOLLOW`, and ACL sandbox (plus Linux UID isolation). |
| **Performance & POSIX Semantics** | Slower directory listing (`query` cursor over Binder IPC + JNI); some OEM DocumentProviders have limited random-access write or `rename` support. | Native Rust `tokio::fs` / POSIX I/O with zero JNI overhead per block, full seekable random writes, and deterministic symlink checks. |

**Security Guidance**:
- Crodef keeps **SAF as the strict default** so ordinary users never grant whole-device storage permissions.
- Regardless of backend selection, `crodef-vfs` enforces identical `None | ReadOnly | ReadWrite` per-device ACLs and path-confinement checks before any I/O is dispatched.

---

## 7. Windows Private-Profile-Only Firewall Rule

Windows Defender Firewall classifies every connected network interface as **`Domain`**, **`Private`**, or **`Public`**.

- Crodef configures inbound firewall rules for TCP `22440` (SSH2/SFTP) and TCP `22441` (ephemeral pairing, when active) scoped **exclusively to the `Private` profile** (`-Profile Private`), never `Public` or `Any`.
- **Why `Private`-Only**:
  - Prevents hostile peers on public Wi-Fi (airports, cafes, hotels) from even reaching TCP `22440` or `22441` SYN/ACK handshake paths, giving defense-in-depth ahead of Ed25519 authentication.
  - Matches Crodef's strict "LAN-only home/trusted network" design assumption.

### Reference PowerShell Rule Pattern (Applied by Installer / Tray Helper)

```powershell
New-NetFirewallRule `
  -DisplayName "Crodef P2P Filesystem (Private LAN)" `
  -Direction Inbound `
  -Action Allow `
  -Protocol TCP `
  -LocalPort 22440,22441 `
  -Profile Private `
  -Program "$env:LOCALAPPDATA\Programs\Crodef\crodef.exe"
```

> [!IMPORTANT]
> Windows defaults newly joined Wi-Fi networks to **Public**. If a Windows peer is unreachable from trusted LAN devices on a home network, the user should switch that network's Windows Network Profile from **Public** to **Private** in Windows Settings rather than opening the `Public` firewall profile.
