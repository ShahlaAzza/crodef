# Crodef — Cross-Device Filesystem

**Crodef** (`dev.crodef.app`) is a bidirectional, LAN-only peer-to-peer filesystem that bridges **Linux**, **Windows**, and **Android** devices directly into native OS file explorers—without cloud relays, user accounts, or external servers.

Every device acts as both a **Host** (exposing selected local folders through a sandboxed Virtual Filesystem) and a **Client** (mounting trusted peers' shared folders natively).

---

## Direct Downloads (Latest Release)

Download the latest release assets from **[GitHub Releases (Latest)](https://github.com/ShahlaAzza/crodef/releases/latest)**.

Every release asset includes the version tag (`crodef-vX.Y.Z-*`) in its filename so downloading a new release never overwrites previous downloads or creates duplicate-looking filenames.

| Platform | Package | Filename Pattern | Download |
| --- | --- | --- | --- |
| **Linux (x64, `.deb`)** | Debian/Ubuntu package with `crodef-cli` + `systemd` background boot service | `crodef-vX.Y.Z-linux-x64.deb` | [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) |
| **Linux (x64, portable)** | Portable tar.gz bundle (requires `fuse3` / `fusermount3`) | `crodef-vX.Y.Z-linux-x64.tar.gz` | [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) |
| **Windows (x64)** | Portable zip bundle (requires [WinFsp 2.1+](https://github.com/winfsp/winfsp/releases)) | `crodef-vX.Y.Z-windows-x64.zip` | [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) |
| **Android** | Universal APK (`arm64-v8a` & `x86_64`) | `crodef-vX.Y.Z-android.apk` | [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) |
| **Checksums** | SHA-256 verification file | `SHA256SUMS.txt` | [SHA256SUMS.txt](https://github.com/ShahlaAzza/crodef/releases/latest/download/SHA256SUMS.txt) |

---

## Key Specifications

| Property | Value |
| --- | --- |
| **Application ID** | `dev.crodef.app` |
| **mDNS Service Type** | `_crodef._tcp.local.` |
| **Data & Control Port** | `22440` (SSH2 / SFTP v3 + `crodef-ctrl` JSON-RPC channel) |
| **Pairing Port** | `22441` (ephemeral TCP pairing service, active only during 120s pairing window) |
| **Authentication** | Ed25519 `publickey` only (password auth disabled) + strict host-key pinning |
| **Identity Fingerprint** | `XXXX-XXXX-XXXX-XXXX` (derived from Ed25519 public key) |
| **Pairing Modes** | QR (`crodef://pair?v=1&...`, 128-bit single-use token, 120s TTL) & 6-digit SAS (`X25519` + `HKDF-SHA256`) |

---

## Native OS Explorer Integration

- **Linux (Client & Host):** Pure-Rust FUSE3 mount at `~/Crodef/<DeviceName>` (no `libfuse3-dev` build dependency; uses `/dev/fuse` and `fusermount3`).
- **Windows (Client & Host):** WinFsp Network Filesystem mapped at `\\crodef\<DeviceName>` (with optional drive letter mapping).
- **Android (Client):** `CrodefDocumentsProvider` (`dev.crodef.app.documents`) exposed directly in the Android System Files app using seekable `ProxyFileDescriptorCallback`.
- **Android (Host):** Dual backend running inside an Android `ForegroundService` (`CrodefHostService`):
  - **Default:** Storage Access Framework (`ACTION_OPEN_DOCUMENT_TREE` / SAF).
  - **Optional:** All Files Access (`MANAGE_EXTERNAL_STORAGE`) high-performance POSIX mode.

---

## Repository Layout

```text
crodef/
├── core/                      # Rust workspace (pure-Rust networking, crypto, VFS, adapters, FFI)
│   ├── crodef-types/          # Domain models, errors, wire messages, and async traits
│   ├── crodef-crypto/         # Ed25519 identity, trust store, QR & SAS (X25519 + HKDF) pairing
│   ├── crodef-vfs/            # Virtual root, per-device ACLs, symlink-safe path canonicalization
│   ├── crodef-protocol/       # Pure-Rust SSH2/SFTP server (russh/russh-sftp), crodef-ctrl, mDNS
│   ├── crodef-client/         # Remote SFTP client, connection/reconnect manager, read-ahead/cache
│   ├── crodef-linux-fuse/     # Linux pure-Rust FUSE3 mount adapter (~/Crodef/<DeviceName>)
│   ├── crodef-win-winfsp/     # Windows WinFsp network filesystem adapter
│   ├── crodef-cli/            # Headless daemon & CLI tooling
│   └── crodef-ffi/            # C ABI (dart:ffi) and Android JNI bindings (cdylib/rlib/staticlib)
├── app/                       # Flutter Material 3 UI (Devices, Shared Folders, Pairing, Settings)
├── docs/                      # Architecture, protocol, threat model, and dev setup docs
└── .github/workflows/         # CI workflows for Linux, Windows, Android, and Flutter
```

---

## Building & Testing

### Rust Core Workspace

Crodef's Rust core compiles with pure-Rust cryptography and SSH/SFTP (no `libssl-dev` or `libfuse3-dev` required on Linux):

```bash
cd core
cargo check --workspace
cargo test --workspace
```

### Flutter Application

```bash
cd app
flutter pub get
flutter analyze
flutter test
```

See [docs/DEV_SETUP.md](docs/DEV_SETUP.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/PROTOCOL.md](docs/PROTOCOL.md), and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for detailed guides and specifications.
