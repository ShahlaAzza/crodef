# Crodef — Cross-Device Filesystem

[![Crodef CI](https://github.com/ShahlaAzza/crodef/actions/workflows/ci.yml/badge.svg)](https://github.com/ShahlaAzza/crodef/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/ShahlaAzza/crodef?label=release)](https://github.com/ShahlaAzza/crodef/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license--third-party-notices)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20Android-informational.svg)](#direct-downloads-latest-release)

**Crodef** (`dev.crodef.app`) is a bidirectional, LAN-only peer-to-peer filesystem that bridges **Linux**, **Windows**, and **Android** devices directly into native OS file explorers—without cloud relays, user accounts, or external servers.

Every device acts as both a **Host** (exposing selected local folders through a sandboxed Virtual Filesystem) and a **Client** (mounting trusted peers' shared folders natively).

---

## Highlights

- **Zero-Cloud LAN Transport:** Pure-Rust SSH2 / SFTP v3 (`russh`, `russh-sftp`) + `crodef-ctrl` JSON-RPC over TCP `22440` with mDNS (`_crodef._tcp.local.`) peer discovery.
- **Strong Pairing & ACLs:** Ed25519 `publickey`-only auth, pinned host keys, 128-bit single-use QR tokens (`crodef://pair?...`), 6-digit SAS verification (`X25519` + `HKDF-SHA256`), and per-share `None` / `ReadOnly` / `ReadWrite` per-device permissions.
- **Native Explorer Integration:** FUSE3 on Linux (`~/Crodef/<DeviceName>`), WinFsp on Windows (`\\crodef\<DeviceName>`), and `CrodefDocumentsProvider` in Android System Files.
- **Background Operation & Tray Controls:** Linux `.deb` installs a `systemd --user` background service (`crodef.service`) with lingering for pre-login boot startup, an auto-started right-hand system tray monitor, and **Stop Service** controls; Windows `.exe` installs system-tray background startup on sign-in (`Start with Windows`), `crodef-cli` on `PATH`, WinFsp 2.1+, and a Private-network firewall rule.

---

## Direct Downloads (Latest Release)

Download the latest release installers from **[GitHub Releases (Latest)](https://github.com/ShahlaAzza/crodef/releases/latest)**.

Every release asset includes the version tag (`crodef-vX.Y.Z-*`) in its filename so downloading a new release never overwrites previous downloads.

| Platform | Installer / Package | Filename Pattern | Download |
| --- | --- | --- | --- |
| **Linux (x64)** | Debian/Ubuntu `.deb` (`crodef` GUI + `crodef-cli` + `systemd` boot service) | `crodef-vX.Y.Z-linux-x64.deb` | [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) |
| **Windows (x64)** | Windows `.exe` installer (`crodef.exe` + `crodef-cli.exe` on `PATH` + WinFsp 2.1+ + Private firewall + tray startup) | `crodef-vX.Y.Z-windows-x64-setup.exe` | [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) |
| **Android** | Universal `.apk` (`arm64-v8a` & `x86_64`, System Files + WebDAV Hub + Local Mirror) | `crodef-v0.1.5-android.apk` | [Android v0.1.5](https://github.com/ShahlaAzza/crodef/releases/tag/android-v0.1.5) |

> [!NOTE]
> Portable archives (`crodef-vX.Y.Z-linux-x64.tar.gz`, `crodef-vX.Y.Z-windows-x64.zip`) and `SHA256SUMS.txt` checksums are attached under **Assets** on the [Latest Release](https://github.com/ShahlaAzza/crodef/releases/latest) page.

---

## Quick Install

- **Linux (`.deb`):**
  ```bash
  sudo apt install ./crodef-vX.Y.Z-linux-x64.deb
  ```
  Installs `/usr/bin/crodef`, `/usr/bin/crodef-cli`, desktop integration (`dev.crodef.app`), an auto-started right-hand system tray monitor (`--background`), and enables `crodef.service` with lingering so Crodef runs in the background even before desktop login. Toggle or **Stop Service** anytime from the tray or **Settings → Host Sharing & Service**.
- **Windows (`.exe`):**
  Run `crodef-vX.Y.Z-windows-x64-setup.exe`. Installs `crodef.exe`, `crodef-cli.exe` (on system `PATH`), the official WinFsp 2.1+ runtime (if missing), a Private-profile Windows Firewall rule for TCP `22440`, and tray background startup on Windows sign-in (`crodef.exe --background`, toggleable under **Settings → Host Sharing & Service → Start with Windows**).
- **Android (`.apk`):**
  Install [`crodef-v0.1.5-android.apk`](https://github.com/ShahlaAzza/crodef/releases/tag/android-v0.1.5) (allow *Install unknown apps* if prompted). Signed with Crodef's persistent release key from `v0.1.3+` so `v0.1.5` updates in-place over `v0.1.3` and `v0.1.4` without losing paired devices (if upgrading from `v0.1.0`–`v0.1.2`, uninstall the older build once before installing). Access trusted peers in Android System Files (`FLAG_LOCAL_ONLY`), via the persistent **Localhost WebDAV Hub** (`http://127.0.0.1:22448/`) in Material Files, Solid Explorer, MiXplorer, VLC, and Kodi, or via **Local Folder Mirror** (`/storage/emulated/0/Crodef/<DeviceName>`) in ZArchiver and OEM file managers.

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
- **Android (Client):** Android Mounted Storage integrating paired peers into Android System Files (`CrodefDocumentsProvider`, `dev.crodef.app.documents`, `FLAG_LOCAL_ONLY`), a persistent **Localhost WebDAV Hub** (`http://127.0.0.1:22448/` with per-device subfolders and password rotation) for Material Files, Solid Explorer, MiXplorer, VLC, and Kodi, and **Local Folder Mirror** (`crodef-sync` Pull Only / Two-Way Sync into `/storage/emulated/0/Crodef/<DeviceName>`) for ZArchiver and OEM file managers.
- **Android (Host):** Dual backend running inside an Android `ForegroundService` (`CrodefHostService`, with Quick Settings Tile support):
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
│   ├── crodef-webdav/         # Localhost WebDAV server & persistent multi-peer WebDAV Hub
│   ├── crodef-sync/           # Pure-Rust Pull-Only / Two-Way local folder mirror engine
│   ├── crodef-cli/            # Headless daemon & CLI tooling
│   └── crodef-ffi/            # C ABI (dart:ffi) and Android JNI bindings (cdylib/rlib/staticlib)
├── app/                       # Flutter Material 3 UI (Devices, Shared Folders, Pairing, Settings)
├── packaging/                 # OS installer & package definitions
│   ├── linux/                 # Debian .deb builder, systemd user service, desktop entry
│   └── windows/               # Inno Setup 6 Windows .exe installer script & build helper
├── docs/                      # Architecture, protocol, threat model, and dev setup docs
└── .github/                   # CI workflows, issue forms, and PR template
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

---

## Documentation

- [Development Setup](docs/DEV_SETUP.md)
- [Technical Architecture](docs/ARCHITECTURE.md)
- [Wire Protocol Specification](docs/PROTOCOL.md)
- [Security & Threat Model](docs/THREAT_MODEL.md)
- [Changelog](CHANGELOG.md)

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks and pull request guidelines.
- To report a security vulnerability privately, see [SECURITY.md](SECURITY.md) or open a [GitHub Security Advisory](https://github.com/ShahlaAzza/crodef/security/advisories/new).

## License & Third-Party Notices

Crodef is dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

On Windows, Crodef integrates with and may distribute unmodified official binary releases of WinFsp under the WinFsp GPLv3 FLOSS Exception:

- `WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos` ([https://github.com/winfsp/winfsp](https://github.com/winfsp/winfsp))

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full details.
