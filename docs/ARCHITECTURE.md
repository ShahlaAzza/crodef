# Crodef Technical Architecture

**Crodef** (`dev.crodef.app`) is a bidirectional, LAN-only peer-to-peer filesystem that exposes shared local folders across **Linux**, **Windows**, and **Android** devices directly inside each platform's native file explorer without cloud servers, accounts, or internet relays.

Every paired device acts simultaneously as a **Host** (serving authorized shares over SSH2/SFTP v3 + `crodef-ctrl`) and as a **Client** (discovering peers and mounting their shared folders natively).

---

## 1. Three-Layer Architecture

Crodef separates core protocol/security logic from OS filesystem adapters and presentation shells across three strict architectural layers:

```mermaid
flowchart TD
    subgraph L3["Layer 3: Presentation & Platform Shell (app/)"]
        FUI["Flutter Material 3 UI\n(Devices, Shared Folders, Pairing, Settings)"]
        TRAY["Desktop Tray & Launcher\n(Linux xdg-open / Windows Explorer)"]
        AND_CLIENT["Android CrodefDocumentsProvider\n(dev.crodef.app.documents + ProxyFileDescriptorCallback)"]
        AND_HOST["Android CrodefHostService\n(ForegroundService + NsdManager + SAF / All Files)"]
    end

    subgraph L2["Layer 2: Native OS Adapters & Dual Bridge"]
        FFI["crodef-ffi\nC ABI (dart:ffi) + Android JNI (jni crate)"]
        FUSE["crodef-linux-fuse\nPure-Rust FUSE3 (~/Crodef/<DeviceName>)"]
        WINFSP["crodef-win-winfsp\nWinFsp Network FS (\\\\crodef\\<DeviceName>, opt Z:)"]
        CLI["crodef-cli\nHeadless Daemon & CLI"]
    end

    subgraph L1["Layer 1: Pure-Rust Core Engine (core/)"]
        CLIENT["crodef-client\nSFTP Client, Reconnect Supervisor, Cache & Read-Ahead"]
        PROTO["crodef-protocol\nSSH2/SFTP v3 Server, crodef-ctrl JSON-RPC, mDNS, Pairing TCP"]
        VFS["crodef-vfs\nVirtual Root (/), Per-Device ACL, Canonical Sandbox"]
        CRYPTO["crodef-crypto\nEd25519 Identity, TrustStore, QR & X25519/HKDF SAS"]
        TYPES["crodef-types\nDomain Models, Errors, Async Traits"]
    end

    FUI -->|dart:ffi C ABI| FFI
    TRAY --> FFI
    AND_CLIENT -->|JNI| FFI
    AND_HOST -->|JNI / Reverse-JNI SAF| FFI

    FFI --> CLIENT
    FFI --> PROTO
    FFI --> CRYPTO
    FFI --> FUSE
    FFI --> WINFSP

    FUSE --> CLIENT
    WINFSP --> CLIENT
    CLI --> CLIENT
    CLI --> PROTO

    CLIENT --> PROTO
    CLIENT --> CRYPTO
    PROTO --> VFS
    PROTO --> CRYPTO
    VFS --> TYPES
    CRYPTO --> TYPES
    PROTO --> TYPES
    CLIENT --> TYPES
```

### Layer Responsibilities

1. **Layer 1 — Pure-Rust Core Engine (`core/crodef-types`, `crodef-crypto`, `crodef-vfs`, `crodef-protocol`, `crodef-client`)**
   - Implements cryptography, identity persistence, pairing state machines, VFS authorization, SSH2/SFTP transport, mDNS service advertisement/discovery, metadata caching, read-ahead buffering, and reconnection supervision.
   - Built strictly with pure-Rust dependencies so Linux builds succeed without `libssl-dev` or `libfuse3-dev`.

2. **Layer 2 — Native OS Adapters & Dual Bridge (`crodef-linux-fuse`, `crodef-win-winfsp`, `crodef-cli`, `crodef-ffi`)**
   - Bridges the asynchronous Tokio-based core engine to platform-specific filesystem APIs and UI/Android runtimes.
   - `crodef-ffi` exposes both a stable C ABI (`extern "C"`) for Flutter `dart:ffi` and Android JNI entry points (`jni` crate) so Android system services run headlessly even when Flutter is terminated.

3. **Layer 3 — Presentation & Platform Shell (`app/`)**
   - Minimal Flutter Material 3 interface containing four screens: **Devices**, **Shared Folders**, **Pairing**, and **Settings**.
   - Thin native shells for desktop system tray management (`xdg-open` / Explorer) and Android system components (`CrodefDocumentsProvider`, `CrodefHostService`, `NsdManager`, SAF tree picker).

---

## 2. Rust Core Workspace (9 Crates)

The Rust workspace resides in `core/Cargo.toml` and defines nine crates with strict acyclic dependencies:

```mermaid
flowchart LR
    TYPES[crodef-types]
    CRYPTO[crodef-crypto] --> TYPES
    VFS[crodef-vfs] --> TYPES
    PROTO[crodef-protocol] --> TYPES
    PROTO --> CRYPTO
    PROTO --> VFS
    CLIENT[crodef-client] --> TYPES
    CLIENT --> CRYPTO
    CLIENT --> PROTO
    FUSE[crodef-linux-fuse] --> TYPES
    FUSE --> CLIENT
    WINFSP[crodef-win-winfsp] --> TYPES
    WINFSP --> CLIENT
    CLI[crodef-cli] --> TYPES
    CLI --> CRYPTO
    CLI --> VFS
    CLI --> PROTO
    CLI --> CLIENT
    CLI --> FUSE
    CLI --> WINFSP
    FFI[crodef-ffi] --> TYPES
    FFI --> CRYPTO
    FFI --> VFS
    FFI --> PROTO
    FFI --> CLIENT
    FFI --> FUSE
    FFI --> WINFSP
```

| Crate | Purpose | Key Responsibilities & Dependencies |
| --- | --- | --- |
| **`crodef-types`** | Shared domain model & trait contracts | Defines `DeviceId`, `OsType`, `TrustedDevice`, `ShareId`, `AccessLevel` (`None`, `ReadOnly`, `ReadWrite`), `SharedFolder`, `ShareBackend` (`PosixPath`, `AndroidSaf`), `VfsNodeKind`, `VfsMetadata`, `VfsDirEntry`, `DiscoveredPeer`, `PairingQrPayload`, `ControlMessage`, `CrodefError`, `Result<T>`, plus async traits `TrustStoreBackend`, `HostStorageBackend`, `VfsRouter`, `RemoteFsClient`. |
| **`crodef-crypto`** | Identity, trust store & pairing crypto | Ed25519 device keypair generation & `XXXX-XXXX-XXXX-XXXX` fingerprint derivation (`ed25519-dalek`), `zeroize`-protected secrets, `TrustStore` atomic JSON persistence, 128-bit single-use QR token generation/verification, X25519 ECDH + HKDF-SHA256 6-digit SAS (`XXX-XXX`) derivation (`x25519-dalek`, `hkdf`, `sha2`). |
| **`crodef-vfs`** | Virtual filesystem router & sandbox | Synthesizes read-only virtual `/` listing per-peer authorized shares, enforces per-device `None \| ReadOnly \| ReadWrite` ACLs, canonicalizes paths and blocks symlink escapes (`O_NOFOLLOW` / prefix verification), dispatches I/O to `HostStorageBackend` (`PosixPath` or Android SAF bridge). |
| **`crodef-protocol`** | Network server, control & discovery | Pure-Rust SSH2 server (`russh`) with strict `publickey`-only Ed25519 auth (password disabled), SFTP v3 subsystem (`russh-sftp`) wired to `VfsRouter`, `crodef-ctrl` JSON-RPC subsystem (`Ping`/`Pong`, `ListShares`, `SharesUpdated`, `DeviceInfo`), mDNS `_crodef._tcp.local.` broadcaster (`mdns-sd` on desktop), ephemeral port `22441` pairing listener (120s window). |
| **`crodef-client`** | Remote peer client & cache layer | Peer discovery registry (merges desktop `mdns-sd`, Android JNI `NsdManager`, and manual `IP:Port`), SSH2/SFTP client with strict Ed25519 server host-key pinning, `crodef-ctrl` client, metadata/directory TTL cache, sequential read-ahead buffer, and keepalive/exponential-backoff reconnect supervisor. |
| **`crodef-linux-fuse`** | Linux FUSE3 adapter | Pure-Rust FUSE3 client mounting trusted peers at `~/Crodef/<DeviceName>` via `/dev/fuse` and `fusermount3` without `libfuse3-dev`, translating VFS/POSIX ops to `RemoteFsClient`, plus desktop tray & `xdg-open` integration. |
| **`crodef-win-winfsp`** | Windows WinFsp adapter | Target-gated (`cfg(windows)`) WinFsp Network Filesystem provider registering `\\crodef\<DeviceName>` (and optional `Z:` drive mapping), system tray helper, and Windows Private-profile firewall integration. |
| **`crodef-cli`** | Headless CLI & daemon | Standalone binary (`crodef`) for headless Linux/Windows servers or CI integration: init identity, start host daemon, initiate/accept QR or SAS pairing, manage shares/ACLs, inspect peer status, and mount remote peers. |
| **`crodef-ffi`** | Dual native bridge (`cdylib`, `rlib`, `staticlib`) | Owns the global Tokio runtime & engine lifecycle. Exposes C ABI (`extern "C"`) for Flutter `dart:ffi` and gated Android JNI (`cfg(target_os = "android")`) symbols for `CrodefDocumentsProvider`, `CrodefHostService`, SAF callbacks, and `NsdManager` peer feeds. |

### Core Async Trait Contracts (`crodef-types`)

Wave 2 and Wave 3 components program against four foundational async traits in `crodef-types`:

- **`TrustStoreBackend`**: CRUD & lookup for `TrustedDevice` records (`get_device`, `list_devices`, `upsert_device`, `revoke_device`, `update_last_seen`).
- **`HostStorageBackend`**: Abstract storage operations (`stat`, `readdir`, `read_at`, `write_at`, `create_file`, `mkdir`, `remove_file`, `remove_dir`, `rename`, `truncate`) implemented separately for local POSIX paths (`PosixPath`) and Android SAF URIs (`AndroidSaf` via reverse-JNI).
- **`VfsRouter`**: Authenticates a peer `DeviceId`, resolves a virtual path `/<ShareAlias>/...`, enforces ACL and symlink confinement, and delegates to `HostStorageBackend`.
- **`RemoteFsClient`**: Client-side SFTP abstraction (`stat`, `readdir`, `read_at`, `write_at`, `create`, `mkdir`, `unlink`, `rmdir`, `rename`, `truncate`, `statfs`) consumed identically by FUSE3, WinFsp, Android `CrodefDocumentsProvider`, and CLI.

---

## 3. Dual Bridge: Flutter C ABI (`dart:ffi`) + Android JNI

Crodef uses a **dual bridge** inside `libcrodef_ffi` rather than routing everything through Flutter platform channels (`MethodChannel`).

### Why a Dual Bridge Is Required

On Android, users expect two background behaviors even when the Flutter UI is closed or swiped from Recents:
1. **Client Explorer Integration (`CrodefDocumentsProvider`)**: Opening the Android System Files app (or another app's file picker) wakes `CrodefDocumentsProvider` directly via Android Binder IPC without starting `FlutterActivity` or a Dart isolate.
2. **Host Foreground Daemon (`CrodefHostService`)**: Serving local shares to LAN peers and listening on `22440` (and `22441` during pairing) runs inside an Android 14+ `ForegroundService` without keeping the UI engine alive.

Routing SFTP file blocks through a Dart isolate would fail when the UI is closed and add unnecessary GC/channel latency on every read/write call.

### Shared Singleton Engine Ownership

```mermaid
sequenceDiagram
    participant OS as Android System (Files / Service)
    participant Kotlin as Kotlin Layer (Provider / Service)
    participant JNI as libcrodef_ffi.so (JNI)
    participant Core as Rust Singleton Engine (Tokio)
    participant Dart as Flutter UI (dart:ffi)

    Note over OS,Core: Headless Boot / Explorer Open (Flutter UI closed)
    OS->>Kotlin: startForegroundService / queryRoots
    Kotlin->>JNI: nativeEnsureStarted(filesDir, safBridge)
    JNI->>Core: Init OnceLock<CrodefEngine> + Tokio Runtime

    Note over Core,Dart: Later, User Opens Flutter UI
    Dart->>JNI: crodef_engine_init(configJson)
    JNI-->>Dart: Attaches to existing OnceLock<CrodefEngine>
    Dart->>JNI: crodef_poll_events() / crodef_list_peers()
```

### C ABI (`dart:ffi`) Design

- **Lifecycle & Threading**: `crodef_init(config_dir_utf8)` initializes (or attaches to) a global `OnceLock<Arc<CrodefEngine>>` backed by a multi-threaded Tokio runtime. All C ABI functions are non-blocking or bounded-wait wrappers around runtime handles.
- **DTO & Memory Ownership**: Complex requests and responses cross the ABI as UTF-8 JSON C strings (`*const c_char` / `*mut c_char`) or flat C structs for high-frequency status reads. Heap-allocated strings returned by Rust MUST be freed by Dart via `crodef_free_string(ptr)`.
- **Event Notification**: Rust pushes state changes (`PeerDiscovered`, `PeerConnected`, `PairingPromptSas`, `SharesChanged`, `HostError`) into an internal bounded queue signaled to Dart via a registered `Dart_PostCObject_DL` native port or `crodef_poll_events()` stream.

### Android JNI (`jni` crate) Design

- **Inbound JNI Calls (Kotlin -> Rust)**:
  - `nativeInit(filesDir, deviceName, sdkInt)`: initializes engine and identity in `context.filesDir/crodef`.
  - `nativeOnNsdPeerDiscovered(...)` / `nativeOnNsdPeerLost(...)`: feeds `NsdManager` LAN discovery events into `crodef-client`.
  - `nativeListRoots()` / `nativeQueryChildren(peerId, path)` / `nativeStat(peerId, path)` / `nativeOpenHandle(...)` / `nativeReadAt(handle, offset, size)` / `nativeWriteAt(handle, offset, bytes)` / `nativeCloseHandle(handle)`: synchronous JNI wrappers (blocking on Tokio handle from Android binder/proxy worker threads) powering `CrodefDocumentsProvider`.
- **Reverse-JNI Calls (Rust -> Kotlin SAF Bridge)**:
  - When a share uses `ShareBackend::AndroidSaf { tree_uri }`, `crodef-vfs` invokes the `AndroidSafHostBackend`, which caches a `jni::JavaVM` and `GlobalRef` to the Kotlin `SafStorageBridge` object.
  - `SafStorageBridge` executes `DocumentsContract.buildChildDocumentsUriUsingTree(...)` for directory enumeration and `ContentResolver.openFileDescriptor(uri, mode)` (returning/manipulating seekable file descriptors or bounded byte slices) for file reads and writes.
  - When the user enables optional **All Files Access (`MANAGE_EXTERNAL_STORAGE`)**, the share uses `ShareBackend::PosixPath` and Rust performs direct `tokio::fs` / POSIX I/O with zero JNI overhead per block.

---

## 4. Native OS Explorer Adapters

### Linux (`crodef-linux-fuse`)

- **Mount Topology**: Each online trusted peer is mounted at `~/Crodef/<DeviceName>` (sanitized for filesystem safety; disambiguated with short fingerprint suffix if two paired devices share a display name).
- **Pure-Rust FUSE3 Implementation**: Communicates directly with `/dev/fuse` and invokes `/usr/bin/fusermount3` for unprivileged user mounts—requiring **no `libfuse3-dev` C headers or `pkg-config`** at compile time.
- **Root & Operations**:
  - Mount root maps to remote `/` (read-only list of authorized shares).
  - Translates `lookup`, `getattr`, `readdir`, `open`, `read`, `write`, `create`, `mkdir`, `unlink`, `rmdir`, `rename`, `setattr` (truncate/mtime), and `statfs` into `RemoteFsClient` calls.
- **Desktop Integration**: System tray displays peer connection counts and pairing state; clicking a peer runs `xdg-open ~/Crodef/<DeviceName>` to launch the user's native file manager (Nautilus, Dolphin, Thunar, etc.). Cleanly unmounts (`fusermount3 -u`) on peer disconnect or shutdown.

### Windows (`crodef-win-winfsp`)

- **Network Filesystem (`\\crodef\<DeviceName>`)**: Implemented via the `winfsp` crate (`cfg(windows)`), registering Crodef as a WinFsp Network Filesystem provider so Explorer renders peers natively under UNC paths `\\crodef\<DeviceName>\<ShareAlias>\...`.
- **Optional Drive Letter Mapping**: Configurable per-peer or unified root mapping (e.g., `Z:` mapped to `\\crodef\<DeviceName>` or `\\crodef`) via Windows network provider / `DefineDosDevice` / `WNetAddConnection2` helpers.
- **Explorer & Tray Integration**: System tray manages lifecycle, opens Explorer directly at `\\crodef\<DeviceName>`, and manages the Windows Defender Firewall inbound rules for TCP `22440` and `22441` scoped exclusively to the **`Private`** network profile.

### Android Client (`CrodefDocumentsProvider`)

- **Provider Registration**: Declared in `AndroidManifest.xml` with authority `dev.crodef.app.documents`, `android:exported="true"`, `android:grantUriPermissions="true"`, and `android.content.action.DOCUMENTS_PROVIDER` intent filter.
- **Roots & Tree Model**: Each paired peer appears as an independent Root in the Android System Files app (`queryRoots`), showing capacity/status and exposing authorized shares under its virtual root.
- **Seekable Streaming I/O (`openDocument`)**:
  - Uses `StorageManager.openProxyFileDescriptor(ParcelFileDescriptor.parseMode(mode), callback, handler)` with a seekable `ProxyFileDescriptorCallback`.
  - `onGetSize()`, `onRead(offset, size, data)`, `onWrite(offset, size, data)`, `onFsync()`, and `onRelease()` delegate directly over JNI to an open `crodef-client` SFTP file handle—enabling media players and document viewers to seek through large remote files without downloading the entire file upfront.
- **Direct System Files Launcher**: Inside the Flutter Devices screen, tapping "Browse Files" fires an `ACTION_VIEW` intent targeting `DocumentsContract.buildRootUri("dev.crodef.app.documents", rootId)` so users jump straight into that peer's System Files view.

### Android Host (`CrodefHostService`)

- **Foreground Service**: Runs as an Android 14+ `ForegroundService` (`CrodefHostService`, `foregroundServiceType="dataSync"`) displaying a persistent status notification (active shares count, connected peer count, and quick Stop action) so the OS does not throttle sockets or kill the host when the UI closes.
- **Dual Storage Backends**:
  1. **SAF (`ACTION_OPEN_DOCUMENT_TREE`) — Default**: Persists takeable URI permissions (`takePersistableUriPermission`) and bridges `crodef-vfs` calls through `DocumentsContract` + `ContentResolver.openFileDescriptor`. Works out-of-the-box within Android's scoped storage model.
  2. **All Files Access (`MANAGE_EXTERNAL_STORAGE`) — Optional Power Mode**: Enabled explicitly by user in Settings; switches new/configured folders to direct `PosixPath` storage inside Rust for maximum throughput, atomic renames, and native `O_NOFOLLOW` symlink checks.
- **Peer Discovery**: Runs Android `NsdManager` inside the host/app service to discover `_crodef._tcp.` services on Wi-Fi (acquiring a scoped `WifiManager.MulticastLock` only while active) and forwards peer IP/port/TXT updates to Rust via JNI.

---

## 5. State & Persistence Model

### Storage Locations by Platform

| Platform | Configuration & State Directory | Mount / Exposure Point |
| --- | --- | --- |
| **Linux** | `$XDG_CONFIG_HOME/crodef` (`~/.config/crodef`) & `$XDG_DATA_HOME/crodef` (`~/.local/share/crodef`) | `~/Crodef/<DeviceName>` |
| **Windows** | `%APPDATA%\crodef` & `%LOCALAPPDATA%\crodef` | `\\crodef\<DeviceName>` (opt. `Z:`) |
| **Android** | `context.filesDir/crodef` (app-private UID sandbox) | `dev.crodef.app.documents` |

### Persisted Files & Atomic Writes

All JSON state files are written atomically (`write temp file -> fsync -> atomic rename`) to prevent corruption across sudden power loss or process termination:

| Artifact | Schema / Contents | Protection |
| --- | --- | --- |
| **`identity.key`** | 32-byte Ed25519 private seed + derived public key & `DeviceId` | POSIX mode `0600` (`umask` restricted); Windows DACL restricted to current user; Android private `filesDir`; zeroized on drop (`zeroize`). |
| **`trust_store.json`** | Map of `DeviceId -> TrustedDevice` (`display_name`, `os_type`, `ed25519_pubkey`, `fingerprint`, `paired_at`, `last_seen`, `last_addrs`) | Loaded at startup into `RwLock<TrustStore>`; mutated only on pairing commit, metadata update, or explicit revocation. |
| **`shares.json`** | List of `SharedFolder` (`share_id`, `alias`, `backend: PosixPath \| AndroidSaf`, `acl: HashMap<DeviceId, AccessLevel>`) | Default ACL for unlisted devices is always `AccessLevel::None`. |
| **`settings.json`** | `device_name`, `sftp_port` (`22440`), `pair_port` (`22441`), `mount_root`, `win_drive_letter`, `android_host_backend` (`saf` \| `all_files`), cache/read-ahead sizes | Validated on load with safe defaults. |

### Ephemeral Runtime State (Memory-Only)

Never persisted to disk:
- Active pairing window state (`expires_at <= now + 120s`), single-use 128-bit QR token (`tok`), and ephemeral X25519 keypairs / SAS transcripts.
- Discovered mDNS peer cache (`_crodef._tcp.local.` endpoints + manual `IP:Port` hints).
- Active SSH2/SFTP connections, open remote file handles, metadata cache entries, and read-ahead buffers.

---

## 6. Caching, Read-Ahead & Reconnect Resilience

### Metadata & Directory Cache (`crodef-client`)

To keep desktop file explorers (which issue bursts of `getattr`/`lookup` calls) and Android `CrodefDocumentsProvider` snappy over Wi-Fi:
- **Stat & Lookup Cache**: Stores `VfsMetadata` keyed by `(DeviceId, virtual_path)` with a short configurable TTL (default **3 seconds**), plus a brief **1-second negative cache** for `ENOENT` paths to absorb probe storms (e.g., `.hidden`, `desktop.ini`, `.xdg-volume-info`).
- **Directory Listing Cache**: Caches `Vec<VfsDirEntry>` per directory path with a **3-second** TTL and populates child stat entries in bulk from `READDIR` attributes.
- **Immediate Invalidation**:
  - Local mutations (`write_at`, `create`, `mkdir`, `unlink`, `rmdir`, `rename`, `truncate`) synchronously invalidate affected parent and target cache entries before returning.
  - Remote `SharesUpdated` JSON-RPC notifications over `crodef-ctrl` immediately purge the peer's `/` root and share list cache and emit an OS refresh event (`notifyChange` on Android, directory mtime bump on FUSE/WinFsp).

### Read-Ahead & Pipelined Transfers

- **Sequential Stream Detector**: Each open client file handle tracks `(last_end_offset, sequential_bytes)`. Once sequential reads are detected (e.g., video playback, large file copy, or `ProxyFileDescriptorCallback` streaming), `crodef-client` launches background asynchronous SFTP `READ` requests ahead of the cursor.
- **Bounded Ring/Window Buffer**: Read-ahead defaults to a **512 KiB – 1 MiB** sliding window per sequential stream (capped globally across open files to protect mobile memory) split into pipelined **64 KiB** SFTP read packets (4–8 in-flight requests per stream) to hide LAN RTT.
- **Random-Access / Seek Behavior**: If a read offset jumps outside the prefetched window (e.g., seeking in a video or reading ZIP central directory), in-flight prefetch buffers for the old cursor are discarded cleanly and the exact requested range is fetched directly without over-reading.

### Keepalive & Reconnect Supervisor

LAN devices (especially laptops sleeping and phones roaming across APs) experience transient link drops:
1. **Heartbeat (`crodef-ctrl`)**: Client sends `Ping` every **15 seconds** (configurable) when idle; missing `Pong` within **5 seconds** marks the session dead. TCP keepalives catch half-open sockets at the OS level.
2. **State Machine**: `Disconnected -> Connecting -> Authenticating (Host-Key Pin) -> Connected -> Reconnecting`.
3. **Exponential Backoff with Jitter**: On unexpected drop, the supervisor transitions the peer to `Reconnecting` and retries at `500 ms -> 1 s -> 2 s -> 4 s -> 8 s -> 16 s -> 30 s` (+ up to 20% jitter), re-querying the latest mDNS address or fallback `last_addrs` for that `DeviceId`.
4. **Clean Handle Recovery**: In-flight unacknowledged writes fail fast with `EIO`/`ETIMEDOUT` (never silently dropping dirty data), while stateless metadata calls retry transparently once the pinned SSH2 session re-establishes and `ListShares` refreshes.
