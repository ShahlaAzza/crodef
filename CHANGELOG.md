# Changelog

All notable changes to Crodef are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [android-v0.1.5] - 2026-12-17

### Added
- **Persistent Android WebDAV Hub (`127.0.0.1:22448`):** Consolidated Android WebDAV mounts under a single stable localhost hub (`http://127.0.0.1:22448/` with per-peer `/<DeviceName>/` subfolders), persistent HTTP Basic credentials across restarts, live **Rotate Password** control in **Settings → Android Mounted Storage**, and **Copy Hub URL** / **Copy Device URL** actions on mounted device cards.
- **Local Folder Mirror (`crodef-sync` for ZArchiver & OEM File Managers):** Added pure-Rust streaming folder mirror engine (`Pull Only` and `Two-Way Sync`, `100 MB` / `500 MB` / `Unlimited` size limits, read-only push skip accounting, and `.conflict-*` dual-edit preservation) syncing into `/storage/emulated/0/Crodef/<DeviceName>` with **Sync Now**, **Open Folder**, **Settings**, **Remove** (optional local file deletion), background auto-sync in `CrodefHostService`, and `MediaScannerConnection` indexing.
- **Android Local-Only Picker Visibility:** Added `FLAG_LOCAL_ONLY` on `CrodefDocumentsProvider` roots so Android file pickers filtering for local-only providers surface Crodef mounts.

### Changed
- **Version & CI:** Bumped `app/pubspec.yaml` to `0.1.5+6` for seamless in-place upgrades over `v0.1.3`/`v0.1.4` and updated `.github/workflows/release-android.yml` (`rust-android`) to run `cargo test -p crodef-webdav -p crodef-sync -p crodef-ffi`.

## [android-v0.1.4] - 2026-12-17

### Added
- **Android Mounted Storage & System Files Control (Option A):** Added **Mount / Mounted** and **Auto-mount** chips for paired devices on Android, **Only show mounted devices in System Files** preference (enabled by default in `CrodefDocumentsProvider`), **Crodef Mount** Quick Settings Tile, **Pin Home Shortcut** per device card, and dual-keepalive `CrodefHostService` keeping active client mounts alive independently of host sharing.
- **Android Localhost WebDAV Bridge (Option B):** Added pure-Tokio `crodef-webdav` RFC 4918 WebDAV server bound strictly to `127.0.0.1` with chunked HTTP `Range` streaming, optional per-mount HTTP Basic Auth (`Protect local WebDAV with password` toggle in Settings), and 1-tap **Copy URL**, **Copy Password**, and **Copy Auth URL** actions for Material Files, Solid Explorer, MiXplorer, VLC, and Kodi.
- **Android-Only Release Workflow & Version Bump:** Added `.github/workflows/release-android.yml` (`android-v*` tags, publishing with `--latest=false` so Linux & Windows stay on `v0.1.3`) and bumped `app/pubspec.yaml` to `0.1.4+5` for seamless in-place upgrades over `v0.1.3`.

## [v0.1.3] - 2026-12-16

### Added
- **Persistent Android APK Release Signing (`v0.1.3+`):** Configured `app/android/app/build.gradle.kts` and CI release builds to sign release APKs with Crodef's persistent PKCS#12 release certificate (verified via `apksigner verify --print-certs`), enabling seamless in-place updates starting from `v0.1.3+` while preserving debug-signing fallback for local/PR dev builds. Users upgrading from debug-signed `v0.1.0`–`v0.1.2` must uninstall the older APK once before installing `v0.1.3+`.
- **Linux Right-Hand System Tray Monitor & Stop Service Controls:** Added XDG desktop autostart (`--background`) for the right-hand system tray monitor and **Stop Service** controls across the tray menu and Settings.

### Fixed
- **English Localization Audit:** Standardized remaining Android foreground service notification strings to English (`Crodef Sharing Active`).

## [v0.1.2] - 2026-12-16

### Added
- **Windows `.exe` Installer (`crodef-v0.1.2-windows-x64-setup.exe`):** Inno Setup 6 installer bundling `crodef.exe`, `crodef_ffi.dll`, `crodef-cli.exe` (added to `PATH`), optional unmodified WinFsp 2.1+ runtime MSI, Private-network firewall rule for TCP `22440`, and tray background startup on sign-in (`--background`).
- **Windows Single-Instance & Background Tray Startup:** Named Win32 mutex restores the existing window when re-launched normally, while `--background` / `--minimized` starts hidden in the system tray with Host Sharing and auto-mount active.
- **Repository & Community Files:** Added `LICENSE-MIT`, `LICENSE-APACHE`, `THIRD_PARTY_NOTICES.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and GitHub issue/PR templates.

### Fixed
- **Linux `.deb` Application Icon & Window Matching:** Renamed desktop entry to `dev.crodef.app.desktop` (`StartupWMClass=dev.crodef.app`, `Icon=dev.crodef.app`), installed exact-size `hicolor` PNG icons (`16x16` through `256x256`) plus `/usr/share/pixmaps`, added GTK window icon loading in the Linux runner, and ran `gtk-update-icon-cache` in `postinst`/`postrm`.

### Changed
- **Direct Downloads Presentation:** Streamlined `README.md` and GitHub Release Direct Downloads to `.deb`, `.exe`, and `.apk` (portable `.tar.gz`/`.zip` bundles and `SHA256SUMS.txt` remain available under Release Assets).

## [v0.1.1] - 2026-12-16

### Added
- **Linux `.deb` Package & `systemd` User Service:** `crodef-cli` + `crodef.service` with `SIGHUP` hot-reload (`ExecReload`), `loginctl enable-linger` pre-login boot startup, and Settings toggle.
- **Active Sessions & Disconnect:** Live tracking of authenticated incoming peer sessions (`device_id`, `device_name`, `remote_addr`, bytes read/written) and one-click disconnect in Settings.
- **Desktop Auto-Mount & In-App Remote Browser:** Persisted per-device auto-mount toggle on Linux/Windows and `RemoteBrowserScreen` with breadcrumbs, download, and external open.
- **Windows Sign-In Startup & Android Quick Tile:** `HKCU\...\Run` startup toggle in Settings and `CrodefQuickTileService` for 1-tap host sharing on Android.
- **Unified Icon & Versioned Release Assets:** Unified cross-OS icons and version-prefixed release assets (`crodef-vX.Y.Z-*`).

## [v0.1.0] - 2026-12-16

### Added
- Initial release of Crodef 3-OS LAN-only peer-to-peer filesystem for **Linux** (FUSE3), **Windows** (WinFsp), and **Android** (`CrodefDocumentsProvider` + SAF/POSIX host service) powered by pure-Rust SSH2/SFTP v3, Ed25519 identity pinning, mDNS discovery, and QR / 6-digit SAS pairing.
