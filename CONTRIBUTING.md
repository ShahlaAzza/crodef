# Contributing to Crodef

Contributions are welcome across the Rust core (`core/`), Flutter UI & platform bridges (`app/`), packaging (`packaging/`), and documentation (`docs/`).

## Development Setup

Follow [docs/DEV_SETUP.md](docs/DEV_SETUP.md) to set up Rust, Flutter, and optional platform dependencies (FUSE3 on Linux, WinFsp 2.1+ on Windows, Android NDK for JNI builds).

## Local Verification

Before opening a pull request, verify your changes locally:

```bash
# Rust core workspace
cd core
cargo fmt --check
cargo test --workspace
```

```bash
# Flutter app & platform tests
cd app
flutter pub get
flutter analyze
flutter test
```

If modifying Linux `.deb` packaging, also validate the desktop entry and build script:

```bash
bash -n packaging/linux/build-deb.sh
desktop-file-validate packaging/linux/dev.crodef.app.desktop
```

## Pull Requests

1. Keep changes focused and well-scoped.
2. Add or update unit/widget/integration tests for behavioral changes.
3. Update `README.md` or `docs/` when changing user-facing behavior or wire protocols.

## Licensing

Crodef is dual-licensed under **MIT OR Apache-2.0**. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Crodef is licensed under `MIT OR Apache-2.0` without additional terms or conditions.
