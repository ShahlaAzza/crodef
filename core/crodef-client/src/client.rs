use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use crodef_crypto::{derive_fingerprint, DeviceIdentity};
use crodef_types::{
    CrodefError, DeviceId, RemoteFsClient, RemoteShareInfo, Result, TrustStoreBackend,
    VfsDirEntry, VfsMetadata, VfsNodeKind, VfsStatFs, CTRL_CHANNEL_NAME,
};
use rand::RngExt as _;
use russh::client::{self, AuthResult, Config as RusshClientConfig, Handler as RusshClientHandler};
use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{cipher, kex, Disconnect, Preferred};
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, mpsc, watch, Mutex, Notify, RwLock};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

use crate::cache::{
    join_virtual_path, normalize_remote_path, MetadataCache,
};
use crate::ctrl_client::{CtrlClient, RemoteDeviceInfo};
use crate::read_ahead::{
    ReadAheadBuffer, DEFAULT_MAX_FILE_CACHE_BYTES, DEFAULT_MAX_TOTAL_CACHE_BYTES,
    DEFAULT_READ_AHEAD_CHUNK_SIZE,
};

const MAX_WRITE_CHUNK_SIZE: usize = 200 * 1024;
const BACKOFF_STEPS_MS: &[u64] = &[500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000];

/// Connection lifecycle states for a remote Crodef peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Authenticating,
    Connected,
    Reconnecting,
}

/// Asynchronous events emitted by [`CrodefSftpClient`].
#[derive(Debug, Clone)]
pub enum ClientEvent {
    StateChanged(ConnectionState),
    SharesUpdated(Vec<RemoteShareInfo>),
    Error(String),
}

/// Configuration for [`CrodefSftpClient`].
#[derive(Clone)]
pub struct CrodefClientConfig {
    pub peer_device_id: DeviceId,
    pub addrs: Vec<SocketAddr>,
    pub local_ed25519_seed: [u8; 32],
    pub trust_store: Arc<dyn TrustStoreBackend>,
    pub io_timeout: Duration,
    pub cache_ttl: Duration,
    pub negative_cache_ttl: Duration,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub read_ahead_chunk_size: usize,
    pub max_read_ahead_bytes_per_file: usize,
    pub max_total_read_cache_bytes: usize,
    pub auto_reconnect: bool,
}

impl Drop for CrodefClientConfig {
    fn drop(&mut self) {
        self.local_ed25519_seed.zeroize();
    }
}

impl CrodefClientConfig {
    pub fn new(
        peer_device_id: DeviceId,
        addrs: Vec<SocketAddr>,
        local_ed25519_seed: [u8; 32],
        trust_store: Arc<dyn TrustStoreBackend>,
    ) -> Self {
        Self {
            peer_device_id,
            addrs,
            local_ed25519_seed,
            trust_store,
            io_timeout: Duration::from_secs(8),
            cache_ttl: Duration::from_secs(3),
            negative_cache_ttl: Duration::from_secs(1),
            heartbeat_interval: Duration::from_secs(5),
            heartbeat_timeout: Duration::from_secs(5),
            read_ahead_chunk_size: DEFAULT_READ_AHEAD_CHUNK_SIZE,
            max_read_ahead_bytes_per_file: DEFAULT_MAX_FILE_CACHE_BYTES,
            max_total_read_cache_bytes: DEFAULT_MAX_TOTAL_CACHE_BYTES,
            auto_reconnect: true,
        }
    }

    pub fn from_identity(
        peer_device_id: DeviceId,
        addrs: Vec<SocketAddr>,
        identity: &DeviceIdentity,
        trust_store: Arc<dyn TrustStoreBackend>,
    ) -> Self {
        Self::new(peer_device_id, addrs, *identity.seed_bytes(), trust_store)
    }
}

struct ActiveSession {
    active_addr: SocketAddr,
    ssh: client::Handle<SshClientHandler>,
    sftp: Arc<RawSftpSession>,
    ctrl: Arc<CtrlClient>,
}

struct ClientShared {
    config: CrodefClientConfig,
    addrs: RwLock<Vec<SocketAddr>>,
    active: RwLock<Option<Arc<ActiveSession>>>,
    connect_lock: Mutex<()>,
    state_tx: watch::Sender<ConnectionState>,
    _state_rx: watch::Receiver<ConnectionState>,
    events_tx: broadcast::Sender<ClientEvent>,
    cache: MetadataCache,
    read_ahead: ReadAheadBuffer,
    reconnect_notify: Notify,
    closed: AtomicBool,
}

impl ClientShared {
    fn set_state(&self, next: ConnectionState) {
        let prev = *self.state_tx.borrow();
        if prev != next {
            self.state_tx.send_replace(next);
            let _ = self.events_tx.send(ClientEvent::StateChanged(next));
        }
    }

    async fn clear_active_session(&self, next_state: ConnectionState) {
        let prev = {
            let mut guard = self.active.write().await;
            guard.take()
        };
        if let Some(sess) = prev {
            sess.ctrl.shutdown();
            let _ = sess.sftp.close_session();
            let _ = sess
                .ssh
                .disconnect(Disconnect::ByApplication, "session closed", "en-US")
                .await;
        }
        self.read_ahead.invalidate_all().await;
        self.cache.invalidate_all().await;
        self.set_state(next_state);
    }

    async fn ensure_connected(self: &Arc<Self>) -> Result<Arc<ActiveSession>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CrodefError::Disconnected("client is closed".into()));
        }
        if let Some(sess) = self.active.read().await.clone() {
            if !sess.ssh.is_closed() {
                self.set_state(ConnectionState::Connected);
                return Ok(sess);
            }
        }
        self.reconnect_internal().await
    }

    async fn reconnect_internal(self: &Arc<Self>) -> Result<Arc<ActiveSession>> {
        let _guard = self.connect_lock.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(CrodefError::Disconnected("client is closed".into()));
        }
        if let Some(sess) = self.active.read().await.clone() {
            if !sess.ssh.is_closed() {
                self.set_state(ConnectionState::Connected);
                return Ok(sess);
            }
        }

        self.clear_active_session(ConnectionState::Connecting).await;

        let (sess, shares_rx, ctrl_disc_rx) = establish_session(self).await.map_err(|err| {
            self.set_state(ConnectionState::Disconnected);
            err
        })?;

        let sess = Arc::new(sess);
        *self.active.write().await = Some(sess.clone());
        self.set_state(ConnectionState::Connected);

        // Bridge session-level notifications into the shared supervisor.
        self.spawn_session_bridges(sess.clone(), shares_rx, ctrl_disc_rx);
        Ok(sess)
    }

    fn spawn_session_bridges(
        self: &Arc<Self>,
        sess: Arc<ActiveSession>,
        mut shares_rx: mpsc::Receiver<Vec<RemoteShareInfo>>,
        mut ctrl_disc_rx: mpsc::Receiver<()>,
    ) {
        let shared = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_shares = shares_rx.recv() => {
                        match maybe_shares {
                            Some(shares) => {
                                shared.cache.invalidate_all().await;
                                shared.read_ahead.invalidate_all().await;
                                let _ = shared.events_tx.send(ClientEvent::SharesUpdated(shares));
                            }
                            None => break,
                        }
                    }
                    _ = ctrl_disc_rx.recv() => {
                        let is_current = shared
                            .active
                            .read()
                            .await
                            .as_ref()
                            .is_some_and(|cur| Arc::ptr_eq(cur, &sess));
                        if is_current && !shared.closed.load(Ordering::SeqCst) {
                            let next = if shared.config.auto_reconnect {
                                ConnectionState::Reconnecting
                            } else {
                                ConnectionState::Disconnected
                            };
                            shared.clear_active_session(next).await;
                            shared.reconnect_notify.notify_one();
                        }
                        break;
                    }
                }
            }
        });
    }
}

/// Pure-Rust SSH2/SFTP client implementing [`RemoteFsClient`] with strict host-key pinning,
/// short-TTL metadata caching, 256 KiB sequential read-ahead, `crodef-ctrl` heartbeat,
/// and exponential-backoff auto-reconnect.
#[derive(Clone)]
pub struct CrodefSftpClient {
    shared: Arc<ClientShared>,
    supervisor_task: Arc<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for CrodefSftpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrodefSftpClient")
            .field("peer_device_id", &self.shared.config.peer_device_id)
            .field("state", &self.state())
            .finish()
    }
}

impl CrodefSftpClient {
    /// Connects immediately to the configured peer, verifying its Ed25519 host key against
    /// `TrustStoreBackend` and authenticating via Ed25519 `publickey`, then starts the
    /// background heartbeat and reconnect supervisor.
    pub async fn connect(config: CrodefClientConfig) -> Result<Self> {
        let (state_tx, _state_rx) = watch::channel(ConnectionState::Disconnected);
        let (events_tx, _) = broadcast::channel(64);
        let initial_addrs = config.addrs.clone();

        let cache = MetadataCache::new(config.cache_ttl, config.negative_cache_ttl);
        let read_ahead = ReadAheadBuffer::new(
            config.read_ahead_chunk_size,
            config.max_read_ahead_bytes_per_file,
            config.max_total_read_cache_bytes,
        );

        let shared = Arc::new(ClientShared {
            config,
            addrs: RwLock::new(initial_addrs),
            active: RwLock::new(None),
            connect_lock: Mutex::new(()),
            state_tx,
            _state_rx,
            events_tx,
            cache,
            read_ahead,
            reconnect_notify: Notify::new(),
            closed: AtomicBool::new(false),
        });

        shared.reconnect_internal().await?;

        let supervisor_task = Arc::new(spawn_supervisor(shared.clone()));
        Ok(Self {
            shared,
            supervisor_task,
        })
    }

    pub fn peer_device_id(&self) -> &DeviceId {
        &self.shared.config.peer_device_id
    }

    pub fn state(&self) -> ConnectionState {
        *self.shared.state_tx.borrow()
    }

    pub fn subscribe_state(&self) -> watch::Receiver<ConnectionState> {
        self.shared.state_tx.subscribe()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ClientEvent> {
        self.shared.events_tx.subscribe()
    }

    pub async fn active_addr(&self) -> Option<SocketAddr> {
        self.shared
            .active
            .read()
            .await
            .as_ref()
            .map(|s| s.active_addr)
    }

    /// Updates the peer's candidate addresses (e.g., from mDNS / `NsdManager` IP rotation).
    /// If the currently connected address is no longer in `new_addrs`, triggers immediate reconnect.
    pub async fn update_addrs(&self, new_addrs: Vec<SocketAddr>) {
        let current_addr = self.active_addr().await;
        *self.shared.addrs.write().await = new_addrs.clone();

        let active_changed = current_addr.is_some_and(|cur| !new_addrs.contains(&cur));
        if active_changed {
            let next = if self.shared.config.auto_reconnect {
                ConnectionState::Reconnecting
            } else {
                ConnectionState::Disconnected
            };
            self.shared.clear_active_session(next).await;
            self.shared.reconnect_notify.notify_one();
        } else if self.state() != ConnectionState::Connected {
            self.shared.reconnect_notify.notify_one();
        }
    }

    /// Sends a `crodef-ctrl` `Ping` and returns the measured RTT.
    pub async fn ping(&self) -> Result<Duration> {
        let sess = self.shared.ensure_connected().await?;
        sess.ctrl.ping(self.shared.config.heartbeat_timeout).await
    }

    /// Queries remote host metadata over `crodef-ctrl`.
    pub async fn device_info(&self) -> Result<RemoteDeviceInfo> {
        let sess = self.shared.ensure_connected().await?;
        sess.ctrl.device_info(self.shared.config.io_timeout).await
    }

    /// Lists shares visible to this device over `crodef-ctrl`.
    pub async fn list_shares(&self) -> Result<Vec<RemoteShareInfo>> {
        let sess = self.shared.ensure_connected().await?;
        sess.ctrl.list_shares(self.shared.config.io_timeout).await
    }

    /// Clears all client metadata and read-ahead caches immediately.
    pub async fn invalidate_caches(&self) {
        self.shared.cache.invalidate_all().await;
        self.shared.read_ahead.invalidate_all().await;
    }

    /// Cleanly disconnects the peer session and stops the reconnect supervisor.
    pub async fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        self.shared.reconnect_notify.notify_waiters();
        self.supervisor_task.abort();
        self.shared
            .clear_active_session(ConnectionState::Disconnected)
            .await;
    }

    async fn run_idempotent_sftp<T, F, Fut>(&self, op: F) -> Result<T>
    where
        F: Fn(Arc<RawSftpSession>) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let sess = self.shared.ensure_connected().await?;
        match tokio::time::timeout(self.shared.config.io_timeout, op(sess.sftp.clone())).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) if is_retryable_transport_err(&err) && self.shared.config.auto_reconnect => {
                debug!(error = %err, "idempotent SFTP call hit transport error; reconnecting");
                self.shared
                    .clear_active_session(ConnectionState::Reconnecting)
                    .await;
                let sess2 = self.shared.reconnect_internal().await?;
                match tokio::time::timeout(self.shared.config.io_timeout, op(sess2.sftp.clone()))
                    .await
                {
                    Ok(res) => res,
                    Err(_) => Err(CrodefError::Timeout("SFTP operation timed out".into())),
                }
            }
            Ok(Err(err)) => Err(err),
            Err(_) => {
                if self.shared.config.auto_reconnect {
                    self.shared
                        .clear_active_session(ConnectionState::Reconnecting)
                        .await;
                    self.shared.reconnect_notify.notify_one();
                }
                Err(CrodefError::Timeout("SFTP operation timed out".into()))
            }
        }
    }

    async fn invalidate_path_read_ahead(&self, path: &str) {
        let sftp_opt = self
            .shared
            .active
            .read()
            .await
            .as_ref()
            .map(|s| s.sftp.clone());
        self.shared
            .read_ahead
            .invalidate_path(sftp_opt.as_deref(), path)
            .await;
    }

    async fn invalidate_subtree_read_ahead(&self, path: &str) {
        let sftp_opt = self
            .shared
            .active
            .read()
            .await
            .as_ref()
            .map(|s| s.sftp.clone());
        self.shared
            .read_ahead
            .invalidate_subtree(sftp_opt.as_deref(), path)
            .await;
    }

    async fn invalidate_path_all_caches(&self, path: &str) {
        self.invalidate_path_read_ahead(path).await;
        self.shared.cache.invalidate_path(path).await;
    }

    async fn invalidate_subtree_all_caches(&self, path: &str) {
        self.invalidate_subtree_read_ahead(path).await;
        self.shared.cache.invalidate_subtree(path).await;
    }

    async fn run_mutating_sftp<T, F, Fut>(&self, op: F) -> Result<T>
    where
        F: FnOnce(Arc<RawSftpSession>) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let sess = self.shared.ensure_connected().await?;
        match tokio::time::timeout(self.shared.config.io_timeout, op(sess.sftp.clone())).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => {
                if is_retryable_transport_err(&err) {
                    let next = if self.shared.config.auto_reconnect {
                        ConnectionState::Reconnecting
                    } else {
                        ConnectionState::Disconnected
                    };
                    self.shared.clear_active_session(next).await;
                    self.shared.reconnect_notify.notify_one();
                }
                Err(err)
            }
            Err(_) => {
                let next = if self.shared.config.auto_reconnect {
                    ConnectionState::Reconnecting
                } else {
                    ConnectionState::Disconnected
                };
                self.shared.clear_active_session(next).await;
                self.shared.reconnect_notify.notify_one();
                Err(CrodefError::Timeout("SFTP write/mutation timed out".into()))
            }
        }
    }
}

#[async_trait]
impl RemoteFsClient for CrodefSftpClient {
    async fn stat(&self, path: &str) -> Result<VfsMetadata> {
        let norm = normalize_remote_path(path)?;
        match self.shared.cache.get_stat(&norm).await {
            Some(Ok(meta)) => return Ok(meta),
            Some(Err(())) => return Err(CrodefError::NotFound(norm)),
            None => {}
        }

        let norm_req = norm.clone();
        let res = self
            .run_idempotent_sftp(|sftp| {
                let p = norm_req.clone();
                async move {
                    let attrs = sftp.stat(p).await.map_err(map_sftp_error)?.attrs;
                    Ok(sftp_attrs_to_vfs_metadata(&attrs))
                }
            })
            .await;

        match &res {
            Ok(meta) => self.shared.cache.put_stat(&norm, meta.clone()).await,
            Err(CrodefError::NotFound(_)) => self.shared.cache.put_not_found(&norm).await,
            _ => {}
        }
        res
    }

    async fn readdir(&self, path: &str) -> Result<Vec<VfsDirEntry>> {
        let norm = normalize_remote_path(path)?;
        if let Some(cached) = self.shared.cache.get_readdir(&norm).await {
            return Ok(cached);
        }

        let norm_req = norm.clone();
        let entries = self
            .run_idempotent_sftp(|sftp| {
                let p = norm_req.clone();
                async move {
                    let handle = sftp.opendir(p).await.map_err(map_sftp_error)?.handle;
                    let mut out = Vec::new();
                    loop {
                        match sftp.readdir(handle.clone()).await {
                            Ok(name_pkt) => {
                                for f in name_pkt.files {
                                    if f.filename == "." || f.filename == ".." {
                                        continue;
                                    }
                                    out.push(VfsDirEntry {
                                        name: f.filename,
                                        metadata: sftp_attrs_to_vfs_metadata(&f.attrs),
                                    });
                                }
                            }
                            Err(SftpClientError::Status(st))
                                if st.status_code == StatusCode::Eof =>
                            {
                                break;
                            }
                            Err(err) => {
                                let _ = sftp.close(handle).await;
                                return Err(map_sftp_error(err));
                            }
                        }
                    }
                    let _ = sftp.close(handle).await;
                    Ok(out)
                }
            })
            .await?;

        self.shared.cache.put_readdir(&norm, &entries).await;
        Ok(entries)
    }

    async fn read_at(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
        let norm = normalize_remote_path(path)?;
        let read_ahead = &self.shared.read_ahead;
        self.run_idempotent_sftp(|sftp| {
            let p = norm.clone();
            async move { read_ahead.read_at(&sftp, &p, offset, len).await }
        })
        .await
    }

    async fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32> {
        let norm = normalize_remote_path(path)?;
        self.invalidate_path_read_ahead(&norm).await;

        let payload = data.to_vec();
        let norm_req = norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                let handle = sftp
                    .open(norm_req, OpenFlags::WRITE, FileAttributes::empty())
                    .await
                    .map_err(map_sftp_error)?
                    .handle;

                let mut written = 0usize;
                while written < payload.len() {
                    let end = (written + MAX_WRITE_CHUNK_SIZE).min(payload.len());
                    if let Err(err) = sftp
                        .write(
                            handle.clone(),
                            offset.saturating_add(written as u64),
                            payload[written..end].to_vec(),
                        )
                        .await
                    {
                        let _ = sftp.close(handle).await;
                        return Err(map_sftp_error(err));
                    }
                    written = end;
                }
                let _ = sftp.close(handle).await;
                Ok(written as u32)
            })
            .await;

        self.invalidate_path_all_caches(&norm).await;
        res
    }

    async fn create(&self, path: &str, permissions: u32, truncate: bool) -> Result<()> {
        let norm = normalize_remote_path(path)?;
        self.invalidate_path_read_ahead(&norm).await;

        let mut flags = OpenFlags::CREATE | OpenFlags::WRITE;
        if truncate {
            flags |= OpenFlags::TRUNCATE;
        }
        let attrs = FileAttributes {
            permissions: Some(permissions & 0o777),
            ..Default::default()
        };
        let norm_req = norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                let handle = sftp
                    .open(norm_req, flags, attrs)
                    .await
                    .map_err(map_sftp_error)?
                    .handle;
                sftp.close(handle).await.map_err(map_sftp_error)?;
                Ok(())
            })
            .await;

        self.invalidate_path_all_caches(&norm).await;
        res
    }

    async fn mkdir(&self, path: &str, permissions: u32) -> Result<()> {
        let norm = normalize_remote_path(path)?;
        let attrs = FileAttributes {
            permissions: Some(permissions & 0o777),
            ..Default::default()
        };
        let norm_req = norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                sftp.mkdir(norm_req, attrs).await.map_err(map_sftp_error)?;
                Ok(())
            })
            .await;

        self.invalidate_path_all_caches(&norm).await;
        res
    }

    async fn unlink(&self, path: &str) -> Result<()> {
        let norm = normalize_remote_path(path)?;
        self.invalidate_path_read_ahead(&norm).await;

        let norm_req = norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                sftp.remove(norm_req).await.map_err(map_sftp_error)?;
                Ok(())
            })
            .await;

        self.invalidate_path_all_caches(&norm).await;
        res
    }

    async fn rmdir(&self, path: &str) -> Result<()> {
        let norm = normalize_remote_path(path)?;
        self.invalidate_subtree_read_ahead(&norm).await;

        let norm_req = norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                sftp.rmdir(norm_req).await.map_err(map_sftp_error)?;
                Ok(())
            })
            .await;

        self.invalidate_subtree_all_caches(&norm).await;
        res
    }

    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let from_norm = normalize_remote_path(from)?;
        let to_norm = normalize_remote_path(to)?;
        self.invalidate_subtree_read_ahead(&from_norm).await;
        self.invalidate_subtree_read_ahead(&to_norm).await;

        let from_req = from_norm.clone();
        let to_req = to_norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                sftp.rename(from_req, to_req)
                    .await
                    .map_err(map_sftp_error)?;
                Ok(())
            })
            .await;

        self.invalidate_subtree_all_caches(&from_norm).await;
        self.invalidate_subtree_all_caches(&to_norm).await;
        res
    }

    async fn truncate(&self, path: &str, new_size: u64) -> Result<()> {
        let norm = normalize_remote_path(path)?;
        self.invalidate_path_read_ahead(&norm).await;

        let attrs = FileAttributes {
            size: Some(new_size),
            ..Default::default()
        };
        let norm_req = norm.clone();
        let res = self
            .run_mutating_sftp(|sftp| async move {
                sftp.setstat(norm_req, attrs).await.map_err(map_sftp_error)?;
                Ok(())
            })
            .await;

        self.invalidate_path_all_caches(&norm).await;
        res
    }

    async fn statfs(&self, path: &str) -> Result<VfsStatFs> {
        let norm = normalize_remote_path(path)?;
        let norm_req = norm.clone();
        self.run_idempotent_sftp(|sftp| {
            let p = norm_req.clone();
            async move {
                let svfs = sftp.statvfs(p).await.map_err(map_sftp_error)?;
                let bsize = svfs.fragment_size.max(svfs.block_size).max(1);
                Ok(VfsStatFs {
                    total_bytes: svfs.blocks.saturating_mul(bsize),
                    free_bytes: svfs.blocks_free.saturating_mul(bsize),
                    available_bytes: svfs.blocks_avail.saturating_mul(bsize),
                    block_size: bsize.min(u32::MAX as u64) as u32,
                    max_name_len: svfs.name_max.min(u32::MAX as u64) as u32,
                })
            }
        })
        .await
    }
}

/// Convenience helper for joining virtual paths.
pub fn join_client_path(parent: &str, child: &str) -> String {
    join_virtual_path(parent, child)
}

fn spawn_supervisor(shared: Arc<ClientShared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff_idx = 0usize;
        let hb_interval = shared.config.heartbeat_interval.max(Duration::from_millis(200));
        let mut hb_tick = tokio::time::interval(hb_interval);
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate initial tick right after connect.
        hb_tick.tick().await;

        loop {
            if shared.closed.load(Ordering::SeqCst) {
                break;
            }

            let cur_state = *shared.state_tx.borrow();
            if cur_state == ConnectionState::Connected {
                tokio::select! {
                    _ = hb_tick.tick() => {
                        let active = shared.active.read().await.clone();
                        if let Some(sess) = active {
                            if let Err(err) = sess.ctrl.ping(shared.config.heartbeat_timeout).await {
                                warn!(peer = %shared.config.peer_device_id, error = %err, "crodef-ctrl heartbeat failed");
                                let next = if shared.config.auto_reconnect {
                                    ConnectionState::Reconnecting
                                } else {
                                    ConnectionState::Disconnected
                                };
                                shared.clear_active_session(next).await;
                            } else {
                                backoff_idx = 0;
                            }
                        }
                    }
                    _ = shared.reconnect_notify.notified() => {}
                }
                continue;
            }

            if !shared.config.auto_reconnect {
                shared.reconnect_notify.notified().await;
                continue;
            }

            // Check trust store before reconnecting; stop if peer was revoked or deleted.
            match shared
                .config
                .trust_store
                .get_device(&shared.config.peer_device_id)
                .await
            {
                Ok(Some(dev)) if !dev.revoked => {}
                _ => {
                    shared.clear_active_session(ConnectionState::Disconnected).await;
                    let _ = shared.events_tx.send(ClientEvent::Error(
                        "peer trust revoked or removed; stopping reconnect".into(),
                    ));
                    shared.reconnect_notify.notified().await;
                    continue;
                }
            }

            shared.set_state(ConnectionState::Reconnecting);
            match shared.reconnect_internal().await {
                Ok(_) => {
                    backoff_idx = 0;
                    info!(peer = %shared.config.peer_device_id, "reconnected to Crodef peer");
                }
                Err(err) => {
                    let _ = shared
                        .events_tx
                        .send(ClientEvent::Error(format!("reconnect failed: {err}")));
                    if matches!(
                        err,
                        CrodefError::HostKeyMismatch { .. } | CrodefError::UntrustedPeer(_)
                    ) {
                        shared.set_state(ConnectionState::Disconnected);
                        shared.reconnect_notify.notified().await;
                        continue;
                    }
                    let base_ms = BACKOFF_STEPS_MS[backoff_idx.min(BACKOFF_STEPS_MS.len() - 1)];
                    backoff_idx = (backoff_idx + 1).min(BACKOFF_STEPS_MS.len() - 1);
                    let jitter_ms = rand::rng().random_range(0..=(base_ms / 5).max(1));
                    let delay = Duration::from_millis(base_ms + jitter_ms);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = shared.reconnect_notify.notified() => {
                            backoff_idx = 0;
                        }
                    }
                }
            }
        }
    })
}

struct SshClientHandler {
    peer_device_id: DeviceId,
    trust_store: Arc<dyn TrustStoreBackend>,
    rejection_reason: Arc<Mutex<Option<CrodefError>>>,
}

impl RusshClientHandler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        if server_public_key.certificate().is_some() {
            *self.rejection_reason.lock().await = Some(CrodefError::UntrustedPeer(
                "SSH host certificates are not accepted by Crodef key pinning".into(),
            ));
            return Ok(false);
        }

        let pk = server_public_key.public_key();
        let actual_bytes = match pk.key_data() {
            KeyData::Ed25519(ed) => ed.0,
            _ => {
                *self.rejection_reason.lock().await = Some(CrodefError::UntrustedPeer(
                    "server host key is not Ed25519".into(),
                ));
                return Ok(false);
            }
        };

        let device = match self.trust_store.get_device(&self.peer_device_id).await {
            Ok(Some(dev)) => dev,
            Ok(None) => {
                *self.rejection_reason.lock().await = Some(CrodefError::UntrustedPeer(format!(
                    "unknown peer {}",
                    self.peer_device_id
                )));
                return Ok(false);
            }
            Err(err) => {
                *self.rejection_reason.lock().await = Some(err);
                return Ok(false);
            }
        };

        if device.revoked {
            *self.rejection_reason.lock().await = Some(CrodefError::UntrustedPeer(format!(
                "peer {} ({}) is revoked",
                device.name, device.id
            )));
            return Ok(false);
        }

        if !bool::from(device.ed25519_pubkey.ct_eq(&actual_bytes)) {
            *self.rejection_reason.lock().await = Some(CrodefError::HostKeyMismatch {
                expected: derive_fingerprint(&device.ed25519_pubkey),
                actual: derive_fingerprint(&actual_bytes),
            });
            return Ok(false);
        }

        Ok(true)
    }
}

async fn establish_session(
    shared: &ClientShared,
) -> Result<(
    ActiveSession,
    mpsc::Receiver<Vec<RemoteShareInfo>>,
    mpsc::Receiver<()>,
)> {
    // Check trust store before making any outbound network connection.
    let device = shared
        .config
        .trust_store
        .get_device(&shared.config.peer_device_id)
        .await?
        .ok_or_else(|| {
            CrodefError::UntrustedPeer(format!("unknown peer {}", shared.config.peer_device_id))
        })?;
    if device.revoked {
        return Err(CrodefError::UntrustedPeer(format!(
            "peer {} ({}) is revoked",
            device.name, device.id
        )));
    }

    let addrs = shared.addrs.read().await.clone();
    if addrs.is_empty() {
        return Err(CrodefError::Network(format!(
            "no addresses available for peer {}",
            shared.config.peer_device_id
        )));
    }

    let ssh_cfg = Arc::new(RusshClientConfig {
        preferred: preferred_ssh_algorithms(),
        inactivity_timeout: Some(Duration::from_secs(120)),
        nodelay: true,
        ..Default::default()
    });

    let mut last_err: Option<CrodefError> = None;
    let mut connected: Option<(SocketAddr, client::Handle<SshClientHandler>)> = None;

    for addr in addrs {
        let rejection_reason = Arc::new(Mutex::new(None));
        let handler = SshClientHandler {
            peer_device_id: shared.config.peer_device_id.clone(),
            trust_store: shared.config.trust_store.clone(),
            rejection_reason: rejection_reason.clone(),
        };

        match tokio::time::timeout(
            shared.config.io_timeout,
            client::connect(ssh_cfg.clone(), addr, handler),
        )
        .await
        {
            Ok(Ok(handle)) => {
                connected = Some((addr, handle));
                break;
            }
            Ok(Err(err)) => {
                if let Some(pinned_err) = rejection_reason.lock().await.take() {
                    return Err(pinned_err);
                }
                last_err = Some(CrodefError::Network(format!(
                    "SSH connect to {addr} failed: {err}"
                )));
            }
            Err(_) => {
                if let Some(pinned_err) = rejection_reason.lock().await.take() {
                    return Err(pinned_err);
                }
                last_err = Some(CrodefError::Timeout(format!(
                    "SSH connect to {addr} timed out"
                )));
            }
        }
    }

    let (active_addr, mut ssh) = connected.ok_or_else(|| {
        last_err.unwrap_or_else(|| CrodefError::Network("all peer addresses failed".into()))
    })?;

    shared.set_state(ConnectionState::Authenticating);
    let priv_key = russh_private_key_from_ed25519_seed(&shared.config.local_ed25519_seed)?;
    let auth_res = tokio::time::timeout(
        shared.config.io_timeout,
        ssh.authenticate_publickey("crodef", PrivateKeyWithHashAlg::new(Arc::new(priv_key), None)),
    )
    .await
    .map_err(|_| CrodefError::Timeout("SSH authentication timed out".into()))?
    .map_err(|e| CrodefError::Disconnected(format!("SSH authentication failed: {e}")))?;

    if !matches!(auth_res, AuthResult::Success) {
        let _ = ssh
            .disconnect(Disconnect::ByApplication, "auth rejected", "en-US")
            .await;
        return Err(CrodefError::PermissionDenied(
            "remote host rejected client Ed25519 public key".into(),
        ));
    }

    // Open SFTP channel.
    let sftp_ch = tokio::time::timeout(shared.config.io_timeout, ssh.channel_open_session())
        .await
        .map_err(|_| CrodefError::Timeout("open SFTP channel timed out".into()))?
        .map_err(|e| CrodefError::Disconnected(format!("open SFTP channel failed: {e}")))?;
    tokio::time::timeout(
        shared.config.io_timeout,
        sftp_ch.request_subsystem(true, "sftp"),
    )
    .await
    .map_err(|_| CrodefError::Timeout("request sftp subsystem timed out".into()))?
    .map_err(|e| CrodefError::Protocol(format!("request sftp subsystem failed: {e}")))?;

    let sftp_cfg = russh_sftp::client::Config {
        max_packet_len: 512 * 1024,
        max_concurrent_reads: 16,
        max_concurrent_writes: 16,
        max_write_packet_len: 256 * 1024,
        request_timeout_secs: shared.config.io_timeout.as_secs().max(1),
    };
    let sftp = RawSftpSession::new_with_config(sftp_ch.into_stream(), sftp_cfg);
    tokio::time::timeout(shared.config.io_timeout, sftp.init())
        .await
        .map_err(|_| CrodefError::Timeout("SFTP init timed out".into()))?
        .map_err(map_sftp_error)?;
    let sftp = Arc::new(sftp);

    // Open crodef-ctrl channel.
    let ctrl_ch = tokio::time::timeout(shared.config.io_timeout, ssh.channel_open_session())
        .await
        .map_err(|_| CrodefError::Timeout("open ctrl channel timed out".into()))?
        .map_err(|e| CrodefError::Disconnected(format!("open ctrl channel failed: {e}")))?;
    tokio::time::timeout(
        shared.config.io_timeout,
        ctrl_ch.request_subsystem(true, CTRL_CHANNEL_NAME),
    )
    .await
    .map_err(|_| CrodefError::Timeout("request crodef-ctrl subsystem timed out".into()))?
    .map_err(|e| CrodefError::Protocol(format!("request crodef-ctrl subsystem failed: {e}")))?;

    let (shares_tx, shares_rx) = mpsc::channel(32);
    let (ctrl_disc_tx, ctrl_disc_rx) = mpsc::channel(1);
    let ctrl = Arc::new(CtrlClient::start(
        ctrl_ch.into_stream(),
        shares_tx,
        ctrl_disc_tx,
    ));

    Ok((
        ActiveSession {
            active_addr,
            ssh,
            sftp,
            ctrl,
        },
        shares_rx,
        ctrl_disc_rx,
    ))
}

fn russh_private_key_from_ed25519_seed(seed: &[u8; 32]) -> Result<PrivateKey> {
    let mut copy = *seed;
    let ed_priv = Ed25519PrivateKey::from_bytes(&copy);
    copy.zeroize();
    let kp = Ed25519Keypair::from(ed_priv);
    Ok(PrivateKey::from(kp))
}

fn preferred_ssh_algorithms() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(&[
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Borrowed(&[Algorithm::Ed25519]),
        cipher: Cow::Borrowed(&[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]),
        mac: Preferred::DEFAULT.mac,
        compression: Preferred::DEFAULT.compression,
    }
}

pub(crate) fn sftp_attrs_to_vfs_metadata(attrs: &FileAttributes) -> VfsMetadata {
    let kind = match attrs.file_type() {
        FileType::Dir => VfsNodeKind::Directory,
        FileType::Symlink => VfsNodeKind::Symlink,
        _ => VfsNodeKind::File,
    };
    let default_perms = if kind == VfsNodeKind::Directory {
        0o755
    } else {
        0o644
    };
    let permissions = attrs.permissions.map(|p| p & 0o777).unwrap_or(default_perms);
    let readonly = attrs
        .permissions
        .is_some_and(|_| attrs.permissions().is_readonly());

    VfsMetadata {
        kind,
        size: attrs.size.unwrap_or(0),
        permissions,
        modified_unix: attrs.mtime.unwrap_or(0) as u64,
        accessed_unix: attrs.atime.map(|a| a as u64),
        created_unix: None,
        readonly,
    }
}

pub(crate) fn map_sftp_error(err: SftpClientError) -> CrodefError {
    match err {
        SftpClientError::Status(status) => {
            let msg = status.error_message;
            match status.status_code {
                StatusCode::NoSuchFile => CrodefError::NotFound(msg),
                StatusCode::PermissionDenied => {
                    let lower = msg.to_ascii_lowercase();
                    if lower.contains("symlink escape") {
                        CrodefError::SymlinkEscape(msg)
                    } else if lower.contains("path traversal") {
                        CrodefError::PathTraversal(msg)
                    } else {
                        CrodefError::PermissionDenied(msg)
                    }
                }
                StatusCode::OpUnsupported => CrodefError::Unsupported(msg),
                StatusCode::BadMessage => CrodefError::InvalidInput(msg),
                StatusCode::NoConnection | StatusCode::ConnectionLost => {
                    CrodefError::Disconnected(msg)
                }
                StatusCode::Failure => {
                    let lower = msg.to_ascii_lowercase();
                    if lower.starts_with("already exists:") {
                        CrodefError::AlreadyExists(msg)
                    } else if lower.starts_with("is a directory:") {
                        CrodefError::IsADirectory(msg)
                    } else if lower.starts_with("not a directory:") {
                        CrodefError::NotADirectory(msg)
                    } else if lower.starts_with("directory not empty:") {
                        CrodefError::DirectoryNotEmpty(msg)
                    } else if lower.starts_with("timeout:") {
                        CrodefError::Timeout(msg)
                    } else {
                        CrodefError::Protocol(msg)
                    }
                }
                StatusCode::Ok | StatusCode::Eof => CrodefError::Protocol(msg),
            }
        }
        SftpClientError::Timeout => CrodefError::Timeout("SFTP request timed out".into()),
        SftpClientError::IO(msg) => CrodefError::Disconnected(format!("SFTP I/O error: {msg}")),
        SftpClientError::Limited(msg) => CrodefError::Protocol(format!("SFTP limit: {msg}")),
        SftpClientError::UnexpectedPacket => {
            CrodefError::Protocol("unexpected SFTP response packet".into())
        }
        SftpClientError::UnexpectedBehavior(msg) => {
            if msg.contains("closed") || msg.contains("SendError") || msg.contains("RecvError") {
                CrodefError::Disconnected(msg)
            } else {
                CrodefError::Protocol(msg)
            }
        }
    }
}

fn is_retryable_transport_err(err: &CrodefError) -> bool {
    matches!(
        err,
        CrodefError::Disconnected(_) | CrodefError::Timeout(_) | CrodefError::Network(_)
    )
}
