# Third-Party Notices

Crodef (`dev.crodef.app`) incorporates and integrates with open-source components governed by their respective licenses.

---

## WinFsp (Windows File System Proxy)

On Windows, Crodef uses WinFsp (`crodef-win-winfsp`) to expose remote peer shares natively in Windows Explorer (`\\crodef\<DeviceName>`), and the official Windows `.exe` installer may bundle and invoke the unmodified official WinFsp MSI installer under the WinFsp GPLv3 FLOSS Exception:

- **Attribution:** `WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos`
- **Official Repository:** https://github.com/winfsp/winfsp
- **License:** GNU General Public License v3 (GPLv3) with the WinFsp FLOSS Exception (permitting linking with `winfsp-x64.dll` and redistribution of unmodified WinFsp installer binaries by OSI/FSF-compatible open-source projects).

---

## Rust & Flutter Dependencies

- Rust workspace dependencies are declared in [`core/Cargo.toml`](core/Cargo.toml) and pinned in [`core/Cargo.lock`](core/Cargo.lock).
- Flutter/Dart dependencies are declared in [`app/pubspec.yaml`](app/pubspec.yaml) and pinned in [`app/pubspec.lock`](app/pubspec.lock).
