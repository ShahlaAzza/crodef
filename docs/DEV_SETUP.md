# Crodef Local Development Setup

This guide covers building and testing **Crodef** (`dev.crodef.app`) locally across **Linux**, **Windows**, and **Android**.

Crodef consists of two main directories:
- `core/` — Pure-Rust Cargo workspace (9 crates)
- `app/` — Flutter Material 3 application and native Android/Desktop runners

---

## 1. Linux Setup

### 1.1 Pure-Rust Core (Zero C Header Dependencies)

Crodef's Linux core compiles **without** `libfuse3-dev`, `libssl-dev`, or `pkg-config`:
- Cryptography and SSH2/SFTP use pure-Rust crates (`ed25519-dalek`, `x25519-dalek`, `hkdf`, `sha2`, `russh`, `russh-sftp`).
- Linux FUSE3 mounting (`crodef-linux-fuse`) uses the pure-Rust `fuse3` crate (`features = ["tokio-runtime", "unprivileged"]`), talking directly to `/dev/fuse` and `/usr/bin/fusermount3`.

1. **Install Rust (`rustup`, stable toolchain)** in userspace (no `sudo` required):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
   export PATH="$HOME/.cargo/bin:$PATH"
   rustc --version
   cargo --version
   ```
2. **Build and test the Rust workspace**:
   ```bash
   cd core
   cargo check --workspace
   cargo test --workspace
   cargo build -p crodef-ffi --release
   ```
   This outputs `core/target/release/libcrodef_ffi.so` and `core/target/release/libcrodef_ffi.a`.

3. **Runtime check for live FUSE3 mounts (`~/Crodef/<DeviceName>`)**:
   Unit tests run without mounting FUSE, while live mounting requires `/dev/fuse` access and the `fusermount3` binary (the runtime `fuse3` user tool, not `libfuse3-dev`):
   ```bash
   ls -l /dev/fuse
   fusermount3 --version
   ```

### 1.2 Flutter Desktop UI on Linux (Optional `apt` Packages)

1. **Install Flutter SDK (userspace)** into `$HOME/.local/flutter`:
   ```bash
   git clone --depth 1 -b stable https://github.com/flutter/flutter.git "$HOME/.local/flutter"
   export PATH="$HOME/.local/flutter/bin:$PATH"
   flutter config --no-analytics
   flutter --version
   dart --version
   ```

2. **Install Linux GTK desktop build packages (required ONLY for `flutter build linux`)**:
   Running `flutter analyze`, `flutter test`, and pure-Rust `cargo test` requires no system libraries. Compiling the native Linux GTK bundle requires:
   ```bash
   sudo apt-get update
   sudo apt-get install -y \
     clang \
     cmake \
     ninja-build \
     pkg-config \
     libgtk-3-dev \
     liblzma-dev \
     libstdc++-12-dev \
     libayatana-appindicator3-dev
   ```

3. **Verify & build Flutter Linux**:
   ```bash
   cd app
   flutter pub get
   flutter analyze
   flutter test
   flutter build linux --release
   ```
   Ensure `core/target/release/libcrodef_ffi.so` is placed in the Linux bundle's `lib/` directory (or on `LD_LIBRARY_PATH` during development).

---

## 2. Windows Setup (WinFsp + MSVC + Flutter)

### 2.1 Visual Studio / MSVC Toolchain

1. Install **Visual Studio 2022** (Community or Build Tools) with the **Desktop development with C++** workload:
   - MSVC v143 C++ x64/x86 build tools
   - Windows 10 or Windows 11 SDK
2. Install **Rust** via `rustup-init.exe` targeting `x86_64-pc-windows-msvc` (default).

### 2.2 WinFsp Runtime & Developer SDK

`crodef-win-winfsp` targets `winfsp` (`0.13.3+winfsp-2.1`), which links against the WinFsp Developer SDK at compile time:

1. Download the **WinFsp 2.1+** `.msi` installer from the official WinFsp GitHub Releases (`winfsp/winfsp`).
2. Install with **Developer** components enabled (required for `winfsp-x64.lib` and headers in `C:\Program Files (x86)\WinFsp\`):
   - Interactive installer: choose **Custom** and enable **Core**, **Developer**, and **FUSE** features.
   - Automated / CLI installer:
     ```powershell
     msiexec.exe /i winfsp-2.1.25156.msi /qn /norestart ADDLOCAL=ALL
     ```
3. Verify the SDK library exists:
   ```powershell
   Test-Path "C:\Program Files (x86)\WinFsp\lib\winfsp-x64.lib"
   ```

### 2.3 Build & Test Rust Core on Windows

```powershell
cd core
cargo test --workspace
cargo build -p crodef-win-winfsp -p crodef-ffi -p crodef-cli --release
```

Outputs `core\target\release\crodef_ffi.dll` and `core\target\release\crodef-cli.exe`.

### 2.4 Flutter Windows Desktop

1. Install the Flutter Windows SDK and add `flutter\bin` to `PATH`.
2. Enable Windows desktop and verify setup:
   ```powershell
   flutter config --enable-windows-desktop
   flutter doctor -v
   ```
3. Analyze, test, and build:
   ```powershell
   cd app
   flutter pub get
   flutter analyze
   flutter test
   flutter build windows --release
   ```
   Copy `core\target\release\crodef_ffi.dll` and `core\target\release\crodef-cli.exe` next to `app\build\windows\x64\runner\Release\crodef.exe` (handled by CI packaging).
4. Optional: build the standalone Windows `.exe` installer using **Inno Setup 6**:
   ```powershell
   .\packaging\windows\build-installer.ps1 `
     -BundleDir app\build\windows\x64\runner\Release `
     -OutputDir app\dist `
     -BaseFilename crodef-v0.1.3-windows-x64-setup `
     -Version 0.1.3
   ```
   Pass `-WinFspMsi <path-to-winfsp.msi>` to bundle the unmodified WinFsp 2.1+ installer.

> [!TIP]
> Ensure the active Windows network profile is set to **Private** when testing LAN discovery and pairing; Crodef's inbound firewall rule permits TCP `22440` and `22441` strictly on the `Private` profile.

---

## 3. Android Setup (SDK / NDK + `cargo-ndk` + Flutter)

Android builds can be cross-compiled from Linux, macOS, or Windows.

### 3.1 Android SDK, NDK & Java 17

1. Install **JDK 17** and **Android SDK Command-Line Tools** (or Android Studio).
2. Install required SDK packages and **Android NDK** (r27 recommended):
   ```bash
   sdkmanager --install \
     "platform-tools" \
     "platforms;android-35" \
     "build-tools;35.0.0" \
     "ndk;27.2.12479018"
   ```
3. Export environment variables:
   ```bash
   export ANDROID_HOME="$HOME/Android/Sdk"
   export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
   export PATH="$ANDROID_HOME/platform-tools:$PATH"
   ```

### 3.2 Rust Android Targets & `cargo-ndk`

Install the Android Rust targets and `cargo-ndk`:

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --locked
```

(`aarch64-linux-android` builds `arm64-v8a` for modern phones/tablets; `x86_64-linux-android` builds `x86_64` for Android emulators.)

### 3.3 Compile `libcrodef_ffi.so` for Android

Run `cargo ndk` from `core/` so the compiled JNI/FFI shared libraries land directly in `app/android/app/src/main/jniLibs`:

```bash
cd core
cargo ndk \
  -t arm64-v8a \
  -t x86_64 \
  -o ../app/android/app/src/main/jniLibs \
  build -p crodef-ffi --release
```

Verify both ABIs were generated:
- `app/android/app/src/main/jniLibs/arm64-v8a/libcrodef_ffi.so`
- `app/android/app/src/main/jniLibs/x86_64/libcrodef_ffi.so`

### 3.4 Build & Run Flutter Android APK

1. Ensure Flutter recognizes your Android SDK:
   ```bash
   flutter doctor --android-licenses
   flutter doctor -v
   ```
2. **Optional local release signing** (if omitted, local/PR builds fall back to Android debug signing):
   - Provide `app/android/key.properties` (gitignored):
     ```properties
     storeFile=/path/to/crodef-release.p12
     storeType=PKCS12
     storePassword=<keystore-password>
     keyAlias=crodef
     keyPassword=<key-password>
     ```
   - Or export environment variables: `CRODEF_KEYSTORE_PATH`, `CRODEF_KEYSTORE_PASSWORD`, `CRODEF_KEY_ALIAS`, `CRODEF_KEY_PASSWORD`.
   - Set `CRODEF_REQUIRE_RELEASE_SIGNING=true` (enforced automatically for `v*` tag builds in CI) to fail the Gradle build if release signing credentials are missing.
   - Never commit `*.p12`, `*.jks`, `*.keystore`, or `key.properties` to git.
3. Run checks and build the APK:
   ```bash
   cd app
   flutter pub get
   flutter analyze
   flutter test
   flutter build apk --release
   ```
   The release APK is written to `app/build/app/outputs/flutter-apk/app-release.apk`.
   Official `v0.1.3+` release APKs are signed with Crodef's persistent release key for in-place updates; if upgrading on Android from a debug-signed `v0.1.0`–`v0.1.2` build, uninstall the older APK once before installing `v0.1.3+`.

---

## 4. Common Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `winfsp-x64.lib` not found on Windows | WinFsp installed without Developer SDK feature | Re-run WinFsp MSI with `ADDLOCAL=ALL` or select Developer in Custom setup. |
| `cargo ndk` fails to find linker | `ANDROID_NDK_HOME` unset or wrong NDK path | Export `ANDROID_NDK_HOME="$ANDROID_HOME/ndk/<version>"`. |
| Linux `flutter build linux` fails missing `gtk+-3.0` | GTK dev headers not installed | Install the `apt` list in Section 1.2 (not needed for `cargo test`). |
| Android emulator doesn't see LAN mDNS peers | Android emulator uses virtual NAT that isolates multicast UDP `5353` | Test across physical devices on the same Wi-Fi, or enter peer `IP:Port` manually (`10.0.2.2:<port>` from emulator to host). |
| Linux live FUSE mount fails with permission denied | Missing `/dev/fuse` access or `fusermount3` | Check `ls -l /dev/fuse` (`0666`) and verify `fusermount3` runtime package is installed. |
