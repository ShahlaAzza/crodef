use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crodef_types::{
    CrodefError, RemoteFsClient, Result, VfsDirEntry, VfsMetadata, VfsNodeKind, VfsStatFs,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::auth::{DEFAULT_WEBDAV_USERNAME, WebDavAuth};
use crate::dav::{LockManager, ServerState};
use crate::path::encode_href_path;
use crate::{bind_loopback, run_accept_loop};

/// Default loopback TCP port used by the unified multi-peer WebDAV hub on Android.
pub const DEFAULT_WEBDAV_HUB_PORT: u16 = 22448;

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const FORBIDDEN_FOLDER_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

/// Configuration options for starting the unified multi-peer [`WebDavHub`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavHubOptions {
    /// Preferred loopback TCP port (`127.0.0.1:<port>`). Defaults to [`DEFAULT_WEBDAV_HUB_PORT`].
    ///
    /// When `0`, an ephemeral loopback port (`127.0.0.1:0`) is selected. If a requested non-zero
    /// port is busy, starting the hub falls back to `127.0.0.1:0`.
    pub port: u16,
    /// Whether HTTP Basic Authentication (`crodef` + password) is enforced on every request.
    /// Defaults to `true`.
    pub auth_required: bool,
    /// Optional persistent password used when `auth_required` is `true`.
    ///
    /// When `None`, a fresh 16-character URL-safe alphanumeric CSPRNG password is generated.
    pub password: Option<String>,
}

impl Default for WebDavHubOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_WEBDAV_HUB_PORT,
            auth_required: true,
            password: None,
        }
    }
}

/// Mount metadata returned when attaching a peer to a [`WebDavHub`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavPeerMount {
    pub device_id: String,
    pub device_name: String,
    pub folder_name: String,
    pub hub_url: String,
    pub peer_url: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Clone)]
struct PeerEntry {
    device_id: String,
    #[allow(dead_code)]
    device_name: String,
    folder_name: String,
    client: Arc<dyn RemoteFsClient>,
    attached_at_unix: u64,
}

struct HubPeerTable {
    peers: Vec<PeerEntry>,
    created_at_unix: u64,
    modified_unix: u64,
}

impl HubPeerTable {
    fn new() -> Self {
        let now = now_unix_secs();
        Self {
            peers: Vec::new(),
            created_at_unix: now,
            modified_unix: now,
        }
    }
}

/// Virtual multi-peer filesystem router implementing [`RemoteFsClient`].
///
/// Exposes a read-only `/` root listing each attached peer's sanitized `folder_name`, routes
/// `/<PeerFolder>` and `/<PeerFolder>/...` to the corresponding peer's [`RemoteFsClient`], and
/// rejects mutations at `/`, `/<PeerFolder>`, or cross-peer `rename`.
pub struct HubRouterFs {
    table: StdRwLock<HubPeerTable>,
}

impl Default for HubRouterFs {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for HubRouterFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .len();
        f.debug_struct("HubRouterFs")
            .field("peer_count", &count)
            .finish()
    }
}

impl HubRouterFs {
    /// Creates an empty [`HubRouterFs`] with no attached peers.
    pub fn new() -> Self {
        Self {
            table: StdRwLock::new(HubPeerTable::new()),
        }
    }

    fn peer_count(&self) -> usize {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .len()
    }

    fn mounted_device_ids(&self) -> Vec<String> {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .iter()
            .map(|p| p.device_id.clone())
            .collect()
    }

    fn attach_peer(
        &self,
        device_id: &str,
        device_name: &str,
        client: Arc<dyn RemoteFsClient>,
    ) -> Result<(String, String, Option<String>)> {
        if device_id.trim().is_empty() {
            return Err(CrodefError::InvalidInput(
                "device_id must not be empty".into(),
            ));
        }
        let clean_name = {
            let trimmed = device_name.trim();
            if trimmed.is_empty() {
                "Device".to_string()
            } else {
                trimmed.to_string()
            }
        };
        let base_folder = sanitize_peer_folder_name(&clean_name);

        let mut guard = self.table.write().unwrap_or_else(|e| e.into_inner());
        let folder_name = pick_unique_folder_name(&guard.peers, device_id, &base_folder);
        let now = now_unix_secs();
        guard.modified_unix = now;

        if let Some(existing) = guard.peers.iter_mut().find(|p| p.device_id == device_id) {
            let prev_folder = if existing.folder_name != folder_name {
                Some(existing.folder_name.clone())
            } else {
                None
            };
            existing.device_name = clean_name.clone();
            existing.folder_name = folder_name.clone();
            existing.client = client;
            existing.attached_at_unix = now;
            Ok((clean_name, folder_name, prev_folder))
        } else {
            guard.peers.push(PeerEntry {
                device_id: device_id.to_string(),
                device_name: clean_name.clone(),
                folder_name: folder_name.clone(),
                client,
                attached_at_unix: now,
            });
            Ok((clean_name, folder_name, None))
        }
    }

    fn detach_peer(&self, device_id: &str) -> Option<String> {
        let mut guard = self.table.write().unwrap_or_else(|e| e.into_inner());
        let idx = guard.peers.iter().position(|p| p.device_id == device_id)?;
        let removed = guard.peers.remove(idx);
        guard.modified_unix = now_unix_secs();
        Some(removed.folder_name)
    }

    fn lookup_peer(&self, folder_name: &str, full_path: &str) -> Result<(Arc<dyn RemoteFsClient>, u64)> {
        let guard = self.table.read().unwrap_or_else(|e| e.into_inner());
        guard
            .peers
            .iter()
            .find(|p| p.folder_name == folder_name)
            .map(|p| (p.client.clone(), p.attached_at_unix))
            .ok_or_else(|| CrodefError::NotFound(format!("path '{full_path}' not found")))
    }

    fn root_metadata(&self) -> VfsMetadata {
        let guard = self.table.read().unwrap_or_else(|e| e.into_inner());
        VfsMetadata {
            kind: VfsNodeKind::Directory,
            size: 0,
            permissions: 0o555,
            modified_unix: guard.modified_unix,
            accessed_unix: None,
            created_unix: Some(guard.created_at_unix),
            readonly: true,
        }
    }

    fn snapshot_root_entries(&self) -> Vec<VfsDirEntry> {
        let guard = self.table.read().unwrap_or_else(|e| e.into_inner());
        let mut entries: Vec<VfsDirEntry> = guard
            .peers
            .iter()
            .map(|p| VfsDirEntry {
                name: p.folder_name.clone(),
                metadata: peer_root_metadata(p.attached_at_unix),
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
    }

    fn resolve_subpath_peer(
        &self,
        path: &str,
        action: &str,
    ) -> Result<(Arc<dyn RemoteFsClient>, String)> {
        match parse_hub_path(path)? {
            HubPath::Root => Err(CrodefError::PermissionDenied(format!(
                "virtual root '/' is read-only ({action} denied)"
            ))),
            HubPath::Peer {
                is_peer_mount: true,
                ..
            } => Err(CrodefError::PermissionDenied(format!(
                "peer mount directory '{path}' is read-only ({action} denied)"
            ))),
            HubPath::Peer {
                folder_name,
                inner_path,
                is_peer_mount: false,
            } => {
                let (client, _) = self.lookup_peer(&folder_name, path)?;
                Ok((client, inner_path))
            }
        }
    }
}

#[async_trait::async_trait]
impl RemoteFsClient for HubRouterFs {
    async fn stat(&self, path: &str) -> Result<VfsMetadata> {
        match parse_hub_path(path)? {
            HubPath::Root => Ok(self.root_metadata()),
            HubPath::Peer {
                folder_name,
                inner_path,
                is_peer_mount,
            } => {
                let (client, attached_at) = self.lookup_peer(&folder_name, path)?;
                let mut meta = client.stat(&inner_path).await?;
                if is_peer_mount {
                    meta.kind = VfsNodeKind::Directory;
                    meta.readonly = true;
                    meta.permissions &= !0o222;
                    if meta.modified_unix == 0 {
                        meta.modified_unix = attached_at;
                    }
                }
                Ok(meta)
            }
        }
    }

    async fn readdir(&self, path: &str) -> Result<Vec<VfsDirEntry>> {
        match parse_hub_path(path)? {
            HubPath::Root => Ok(self.snapshot_root_entries()),
            HubPath::Peer {
                folder_name,
                inner_path,
                ..
            } => {
                let (client, _) = self.lookup_peer(&folder_name, path)?;
                client.readdir(&inner_path).await
            }
        }
    }

    async fn read_at(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
        match parse_hub_path(path)? {
            HubPath::Root => Err(CrodefError::IsADirectory(
                "cannot read virtual hub root '/'".into(),
            )),
            HubPath::Peer {
                folder_name,
                inner_path,
                is_peer_mount,
            } => {
                let (client, _) = self.lookup_peer(&folder_name, path)?;
                if is_peer_mount {
                    return Err(CrodefError::IsADirectory(format!(
                        "cannot read peer directory '/{folder_name}'"
                    )));
                }
                client.read_at(&inner_path, offset, len).await
            }
        }
    }

    async fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32> {
        let (client, inner_path) = self.resolve_subpath_peer(path, "write_at")?;
        client.write_at(&inner_path, offset, data).await
    }

    async fn create(&self, path: &str, permissions: u32, truncate: bool) -> Result<()> {
        let (client, inner_path) = self.resolve_subpath_peer(path, "create")?;
        client.create(&inner_path, permissions, truncate).await
    }

    async fn mkdir(&self, path: &str, permissions: u32) -> Result<()> {
        let (client, inner_path) = self.resolve_subpath_peer(path, "mkdir")?;
        client.mkdir(&inner_path, permissions).await
    }

    async fn unlink(&self, path: &str) -> Result<()> {
        let (client, inner_path) = self.resolve_subpath_peer(path, "unlink")?;
        client.unlink(&inner_path).await
    }

    async fn rmdir(&self, path: &str) -> Result<()> {
        let (client, inner_path) = self.resolve_subpath_peer(path, "rmdir")?;
        client.rmdir(&inner_path).await
    }

    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let from_parsed = parse_hub_path(from)?;
        let to_parsed = parse_hub_path(to)?;

        let (from_folder, from_inner) = match from_parsed {
            HubPath::Peer {
                folder_name,
                inner_path,
                is_peer_mount: false,
            } => (folder_name, inner_path),
            _ => {
                return Err(CrodefError::PermissionDenied(
                    "virtual root '/' and peer mount folders cannot be renamed".into(),
                ));
            }
        };

        let (to_folder, to_inner) = match to_parsed {
            HubPath::Peer {
                folder_name,
                inner_path,
                is_peer_mount: false,
            } => (folder_name, inner_path),
            _ => {
                return Err(CrodefError::PermissionDenied(
                    "cannot rename into virtual root '/' or peer mount folder".into(),
                ));
            }
        };

        if from_folder != to_folder {
            return Err(CrodefError::PermissionDenied(
                "cross-peer rename is not supported".into(),
            ));
        }

        let (client, _) = self.lookup_peer(&from_folder, from)?;
        client.rename(&from_inner, &to_inner).await
    }

    async fn truncate(&self, path: &str, new_size: u64) -> Result<()> {
        let (client, inner_path) = self.resolve_subpath_peer(path, "truncate")?;
        client.truncate(&inner_path, new_size).await
    }

    async fn statfs(&self, path: &str) -> Result<VfsStatFs> {
        match parse_hub_path(path)? {
            HubPath::Root => Ok(VfsStatFs {
                total_bytes: 0,
                free_bytes: 0,
                available_bytes: 0,
                block_size: 4096,
                max_name_len: 255,
            }),
            HubPath::Peer {
                folder_name,
                inner_path,
                ..
            } => {
                let (client, _) = self.lookup_peer(&folder_name, path)?;
                client.statfs(&inner_path).await
            }
        }
    }
}

/// Active multi-peer loopback WebDAV hub handle (`Send + Sync`).
///
/// Serves all dynamically attached peers under a single stable endpoint
/// (`http://127.0.0.1:<port>/<PeerFolder>/`) and supports live credential rotation via
/// [`WebDavHub::set_credentials`] without restarting the TCP listener.
pub struct WebDavHub {
    url: String,
    port: u16,
    auth: Arc<StdRwLock<WebDavAuth>>,
    router: Arc<HubRouterFs>,
    locks: Arc<LockManager>,
    active: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    server_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for WebDavHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavHub")
            .field("url", &self.url)
            .field("port", &self.port)
            .field("auth_required", &self.auth_required())
            .field("active", &self.is_active())
            .field("peer_count", &self.peer_count())
            .finish()
    }
}

impl WebDavHub {
    /// Returns the base loopback WebDAV hub URL (e.g. `http://127.0.0.1:22448/`).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the bound loopback TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns `true` when HTTP Basic Authentication is currently enabled.
    pub fn auth_required(&self) -> bool {
        self.auth
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_enabled()
    }

    /// Returns the HTTP Basic username (`Some("crodef")`) when authentication is enabled.
    pub fn username(&self) -> Option<&str> {
        if self.auth_required() {
            Some(DEFAULT_WEBDAV_USERNAME)
        } else {
            None
        }
    }

    /// Returns a copy of the active HTTP Basic password when authentication is enabled.
    pub fn password(&self) -> Option<String> {
        self.auth
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .password()
            .map(ToOwned::to_owned)
    }

    /// Returns `true` while the WebDAV hub listener is actively serving requests.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Returns the number of currently attached peer mounts.
    pub fn peer_count(&self) -> usize {
        self.router.peer_count()
    }

    /// Returns the device IDs currently attached to this hub.
    pub fn mounted_device_ids(&self) -> Vec<String> {
        self.router.mounted_device_ids()
    }

    /// Attaches (or updates) a peer's [`RemoteFsClient`] under `/<folder_name>/`.
    pub fn attach_peer(
        &self,
        device_id: &str,
        device_name: &str,
        client: Arc<dyn RemoteFsClient>,
    ) -> Result<WebDavPeerMount> {
        if !self.is_active() {
            return Err(CrodefError::Disconnected(
                "WebDAV hub is no longer active".into(),
            ));
        }

        let (clean_name, folder_name, prev_folder) =
            self.router.attach_peer(device_id, device_name, client)?;
        if let Some(old_folder) = prev_folder {
            self.locks.remove_subtree(&format!("/{old_folder}"));
        }

        let encoded_path = encode_href_path(&format!("/{folder_name}"), true);
        let peer_url = format!("http://127.0.0.1:{}{}", self.port, encoded_path);

        Ok(WebDavPeerMount {
            device_id: device_id.to_string(),
            device_name: clean_name,
            folder_name,
            hub_url: self.url.clone(),
            peer_url,
            port: self.port,
            username: self.username().map(ToOwned::to_owned),
            password: self.password(),
        })
    }

    /// Detaches a peer by `device_id`, returning `true` if it was present.
    pub fn detach_peer(&self, device_id: &str) -> bool {
        if let Some(folder_name) = self.router.detach_peer(device_id) {
            self.locks.remove_subtree(&format!("/{folder_name}"));
            true
        } else {
            false
        }
    }

    /// Rotates or disables live HTTP Basic authentication without restarting the listener.
    ///
    /// Returns the new `(username, password)` pair.
    pub fn set_credentials(
        &self,
        auth_required: bool,
        password: Option<String>,
    ) -> (Option<String>, Option<String>) {
        let next_auth = WebDavAuth::with_password(auth_required, password);
        let creds = (
            next_auth.username().map(ToOwned::to_owned),
            next_auth.password().map(ToOwned::to_owned),
        );
        let mut guard = self.auth.write().unwrap_or_else(|e| e.into_inner());
        *guard = next_auth;
        creds
    }

    /// Cleanly stops the WebDAV hub, closes the listener socket, and awaits task cleanup.
    pub async fn shutdown(mut self) -> Result<()> {
        self.active.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
        Ok(())
    }
}

impl Drop for WebDavHub {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(task) = self.server_task.take() {
            drop(task);
        }
    }
}

/// Starts a pure-Tokio multi-peer loopback HTTP/1.1 + RFC 4918 WebDAV hub.
///
/// Binds strictly to `127.0.0.1:<opts.port>`, falling back to `127.0.0.1:0` if `opts.port > 0`
/// is already in use. Never binds `0.0.0.0`.
pub async fn start_webdav_hub(opts: WebDavHubOptions) -> Result<WebDavHub> {
    let listener = bind_loopback(Some(opts.port)).await?;
    let local_addr = listener.local_addr().map_err(|e| {
        CrodefError::from_io_classified(e, "query local address of WebDAV hub listener")
    })?;
    if !local_addr.ip().is_loopback() {
        return Err(CrodefError::PermissionDenied(
            "WebDAV hub listener must bind strictly to 127.0.0.1".into(),
        ));
    }

    let port = local_addr.port();
    let url = format!("http://127.0.0.1:{port}/");
    let auth = Arc::new(StdRwLock::new(WebDavAuth::with_password(
        opts.auth_required,
        opts.password,
    )));
    let router = Arc::new(HubRouterFs::new());
    let locks = Arc::new(LockManager::default());

    let state = Arc::new(ServerState {
        client: router.clone(),
        device_name: "Crodef".to_string(),
        port,
        auth: auth.clone(),
        locks: locks.clone(),
        is_hub: true,
    });

    let active = Arc::new(AtomicBool::new(true));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task_active = active.clone();

    let server_task = tokio::spawn(async move {
        run_accept_loop(listener, state, shutdown_rx, task_active).await;
    });

    debug!(url = %url, auth_required = opts.auth_required, "started loopback WebDAV hub");

    Ok(WebDavHub {
        url,
        port,
        auth,
        router,
        locks,
        active,
        shutdown_tx,
        server_task: Some(server_task),
    })
}

enum HubPath {
    Root,
    Peer {
        folder_name: String,
        inner_path: String,
        is_peer_mount: bool,
    },
}

fn parse_hub_path(path: &str) -> Result<HubPath> {
    if path.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "virtual path must not contain NUL bytes".into(),
        ));
    }
    if path.contains('\\') {
        return Err(CrodefError::PathTraversal(
            "backslashes are not permitted in virtual paths".into(),
        ));
    }

    let mut segments = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CrodefError::PathTraversal(format!(
                "path traversal ('..') blocked in virtual path: {path}"
            )));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok(HubPath::Root);
    }

    let folder_name = segments[0].to_string();
    if segments.len() == 1 {
        Ok(HubPath::Peer {
            folder_name,
            inner_path: "/".to_string(),
            is_peer_mount: true,
        })
    } else {
        Ok(HubPath::Peer {
            folder_name,
            inner_path: format!("/{}", segments[1..].join("/")),
            is_peer_mount: false,
        })
    }
}

fn peer_root_metadata(attached_at_unix: u64) -> VfsMetadata {
    VfsMetadata {
        kind: VfsNodeKind::Directory,
        size: 0,
        permissions: 0o555,
        modified_unix: attached_at_unix,
        accessed_unix: None,
        created_unix: Some(attached_at_unix),
        readonly: true,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_peer_folder_name(device_name: &str) -> String {
    let trimmed = device_name.trim();
    if trimmed.is_empty() {
        return "Device".to_string();
    }

    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if (ch as u32) <= 0x1F || FORBIDDEN_FOLDER_CHARS.contains(&ch) {
            out.push('_');
        } else {
            out.push(ch);
        }
    }

    while out.ends_with(' ') || out.ends_with('.') {
        out.pop();
    }

    if out.is_empty() || out == "." || out == ".." {
        return "Device".to_string();
    }

    let stem = out.split('.').next().unwrap_or(&out).trim_end();
    if WINDOWS_RESERVED_STEMS
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        out.insert(0, '_');
    }

    if out.encode_utf16().count() > 200 {
        let mut truncated = String::new();
        let mut utf16_len = 0usize;
        for ch in out.chars() {
            let need = ch.len_utf16();
            if utf16_len + need > 200 {
                break;
            }
            truncated.push(ch);
            utf16_len += need;
        }
        while truncated.ends_with(' ') || truncated.ends_with('.') {
            truncated.pop();
        }
        if truncated.is_empty() || truncated == "." || truncated == ".." {
            return "Device".to_string();
        }
        return truncated;
    }

    out
}

fn pick_unique_folder_name(peers: &[PeerEntry], device_id: &str, base: &str) -> String {
    let is_taken = |candidate: &str| {
        peers
            .iter()
            .any(|p| p.device_id != device_id && p.folder_name.eq_ignore_ascii_case(candidate))
    };

    if !is_taken(base) {
        return base.to_string();
    }

    for suffix in 2usize.. {
        let candidate = format!("{base} ({suffix})");
        if !is_taken(&candidate) {
            return candidate;
        }
    }

    unreachable!("unbounded suffix range always finds an unused folder name")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockClient;

    #[async_trait::async_trait]
    impl RemoteFsClient for MockClient {
        async fn stat(&self, _path: &str) -> Result<VfsMetadata> {
            Ok(VfsMetadata::directory(100))
        }
        async fn readdir(&self, _path: &str) -> Result<Vec<VfsDirEntry>> {
            Ok(Vec::new())
        }
        async fn read_at(&self, _path: &str, _offset: u64, _len: u32) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        async fn write_at(&self, _path: &str, _offset: u64, data: &[u8]) -> Result<u32> {
            Ok(data.len() as u32)
        }
        async fn create(&self, _path: &str, _permissions: u32, _truncate: bool) -> Result<()> {
            Ok(())
        }
        async fn mkdir(&self, _path: &str, _permissions: u32) -> Result<()> {
            Ok(())
        }
        async fn unlink(&self, _path: &str) -> Result<()> {
            Ok(())
        }
        async fn rmdir(&self, _path: &str) -> Result<()> {
            Ok(())
        }
        async fn rename(&self, _from: &str, _to: &str) -> Result<()> {
            Ok(())
        }
        async fn truncate(&self, _path: &str, _new_size: u64) -> Result<()> {
            Ok(())
        }
        async fn statfs(&self, _path: &str) -> Result<VfsStatFs> {
            Ok(VfsStatFs {
                total_bytes: 0,
                free_bytes: 0,
                available_bytes: 0,
                block_size: 4096,
                max_name_len: 255,
            })
        }
    }

    #[test]
    fn hub_types_are_send_and_sync_with_expected_defaults() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<WebDavHub>();
        assert_send_sync::<HubRouterFs>();

        let opts = WebDavHubOptions::default();
        assert_eq!(opts.port, DEFAULT_WEBDAV_HUB_PORT);
        assert_eq!(opts.port, 22448);
        assert!(opts.auth_required);
        assert_eq!(opts.password, None);
    }

    #[test]
    fn sanitizes_peer_folder_names_and_disambiguates_collisions() {
        assert_eq!(sanitize_peer_folder_name("  Pixel 9 Pro "), "Pixel 9 Pro");
        assert_eq!(sanitize_peer_folder_name("CON"), "_CON");
        assert_eq!(sanitize_peer_folder_name("a:b/c\\d*e?"), "a_b_c_d_e_");
        assert_eq!(sanitize_peer_folder_name("..."), "Device");
        assert_eq!(sanitize_peer_folder_name("   "), "Device");

        let router = HubRouterFs::new();
        let client: Arc<dyn RemoteFsClient> = Arc::new(MockClient);

        let (_, f1, _) = router.attach_peer("id-1", "Pixel 9", client.clone()).unwrap();
        let (_, f2, _) = router.attach_peer("id-2", "Pixel 9", client.clone()).unwrap();
        let (_, f3, _) = router.attach_peer("id-3", "pixel 9", client.clone()).unwrap();
        assert_eq!(f1, "Pixel 9");
        assert_eq!(f2, "Pixel 9 (2)");
        assert_eq!(f3, "pixel 9 (3)");

        // Re-attaching id-1 keeps its folder name without bumping.
        let (_, f1_again, prev) = router.attach_peer("id-1", "Pixel 9", client.clone()).unwrap();
        assert_eq!(f1_again, "Pixel 9");
        assert_eq!(prev, None);
        assert_eq!(router.peer_count(), 3);

        // Detaching id-1 frees "Pixel 9" for future attachments.
        assert_eq!(router.detach_peer("id-1"), Some("Pixel 9".to_string()));
        let (_, f4, _) = router.attach_peer("id-4", "Pixel 9", client).unwrap();
        assert_eq!(f4, "Pixel 9");
    }

    #[tokio::test]
    async fn hub_router_rejects_root_peer_mutations_and_cross_peer_rename() {
        let router = HubRouterFs::new();
        let client: Arc<dyn RemoteFsClient> = Arc::new(MockClient);
        router.attach_peer("dev-a", "PeerA", client.clone()).unwrap();
        router.attach_peer("dev-b", "PeerB", client).unwrap();

        for target in ["/", "/PeerA"] {
            assert!(matches!(
                router.write_at(target, 0, b"x").await,
                Err(CrodefError::PermissionDenied(_))
            ));
            assert!(matches!(
                router.create(target, 0o644, true).await,
                Err(CrodefError::PermissionDenied(_))
            ));
            assert!(matches!(
                router.mkdir(target, 0o755).await,
                Err(CrodefError::PermissionDenied(_))
            ));
            assert!(matches!(
                router.unlink(target).await,
                Err(CrodefError::PermissionDenied(_))
            ));
            assert!(matches!(
                router.rmdir(target).await,
                Err(CrodefError::PermissionDenied(_))
            ));
            assert!(matches!(
                router.truncate(target, 0).await,
                Err(CrodefError::PermissionDenied(_))
            ));
            assert!(matches!(
                router.rename(target, "/PeerB/rw/x").await,
                Err(CrodefError::PermissionDenied(_))
            ));
        }

        assert!(matches!(
            router.rename("/PeerA/rw/a.txt", "/PeerB/rw/b.txt").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            router.stat("/PeerA/../PeerB/rw/a.txt").await,
            Err(CrodefError::PathTraversal(_))
        ));
        assert!(matches!(
            router.attach_peer("   ", "BlankId", Arc::new(MockClient)),
            Err(CrodefError::InvalidInput(_))
        ));

        let root_meta = router.stat("/").await.unwrap();
        assert_eq!(root_meta.kind, VfsNodeKind::Directory);
        assert!(root_meta.readonly);

        let root_entries = router.readdir("/").await.unwrap();
        let names: Vec<String> = root_entries.into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["PeerA".to_string(), "PeerB".to_string()]);

        let peer_meta = router.stat("/PeerA").await.unwrap();
        assert_eq!(peer_meta.kind, VfsNodeKind::Directory);
        assert!(peer_meta.readonly);

        assert!(matches!(
            router.read_at("/", 0, 16).await,
            Err(CrodefError::IsADirectory(_))
        ));
        assert!(matches!(
            router.read_at("/PeerA", 0, 16).await,
            Err(CrodefError::IsADirectory(_))
        ));
        assert!(matches!(
            router.stat("/MissingPeer").await,
            Err(CrodefError::NotFound(_))
        ));
        assert_eq!(router.statfs("/").await.unwrap().block_size, 4096);
    }
}
