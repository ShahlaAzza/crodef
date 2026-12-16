use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crodef_types::{
    ActiveSessionInfo, DeviceId, OsType, RemoteShareInfo, Result, TrustStoreBackend, TrustedDevice,
    VfsRouter, CTRL_CHANNEL_NAME,
};
use russh::server::{
    Auth, ChannelOpenHandle, Config as RusshServerConfig, Handler as RusshHandler, Msg,
    PublicKeyOffer, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::ctrl::{serve_ctrl_channel, HostControlInfo};
use crate::identity::{
    derive_device_id, extract_ed25519_pubkey, lookup_trusted_device_by_pubkey,
    preferred_ssh_algorithms, russh_private_key_from_ed25519_seed,
};
use crate::sftp::{CrodefSftpHandler, SessionByteCounters};

#[derive(Debug)]
pub struct ServerHandlerError(pub russh::Error);

impl std::fmt::Display for ServerHandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ServerHandlerError {}

impl From<russh::Error> for ServerHandlerError {
    fn from(err: russh::Error) -> Self {
        Self(err)
    }
}

/// Configuration for the embedded Crodef SSH2/SFTP + `crodef-ctrl` server.
#[derive(Clone)]
pub struct CrodefServerConfig {
    pub bind_addr: SocketAddr,
    pub device_name: String,
    pub os: OsType,
    pub ed25519_seed: [u8; 32],
    pub trust_store: Arc<dyn TrustStoreBackend>,
    pub vfs: Arc<dyn VfsRouter>,
    pub auth_rejection_time: Duration,
    pub inactivity_timeout: Option<Duration>,
    pub max_sftp_packet_len: u32,
}

impl CrodefServerConfig {
    pub fn new(
        bind_addr: SocketAddr,
        device_name: impl Into<String>,
        os: OsType,
        ed25519_seed: [u8; 32],
        trust_store: Arc<dyn TrustStoreBackend>,
        vfs: Arc<dyn VfsRouter>,
    ) -> Self {
        Self {
            bind_addr,
            device_name: device_name.into(),
            os,
            ed25519_seed,
            trust_store,
            vfs,
            auth_rejection_time: Duration::from_millis(50),
            inactivity_timeout: Some(Duration::from_secs(600)),
            max_sftp_packet_len: 512 * 1024,
        }
    }
}

struct ActiveConnection {
    device_id: DeviceId,
    device_name: String,
    remote_addr: SocketAddr,
    connected_at_unix: u64,
    counters: Arc<SessionByteCounters>,
    handle: russh::server::Handle,
    ctrl_updates: Vec<mpsc::Sender<Vec<RemoteShareInfo>>>,
    ctrl_shutdowns: Vec<mpsc::Sender<()>>,
}

#[derive(Default)]
struct SessionRegistry {
    next_conn_id: AtomicU64,
    connections: Mutex<HashMap<u64, ActiveConnection>>,
}

impl SessionRegistry {
    fn next_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn register_session(
        &self,
        conn_id: u64,
        device_id: DeviceId,
        device_name: String,
        remote_addr: SocketAddr,
        connected_at_unix: u64,
        counters: Arc<SessionByteCounters>,
        handle: russh::server::Handle,
    ) {
        let mut guard = self.connections.lock().await;
        guard.insert(
            conn_id,
            ActiveConnection {
                device_id,
                device_name,
                remote_addr,
                connected_at_unix,
                counters,
                handle,
                ctrl_updates: Vec::new(),
                ctrl_shutdowns: Vec::new(),
            },
        );
    }

    async fn register_ctrl_channel(
        &self,
        conn_id: u64,
        updates_tx: mpsc::Sender<Vec<RemoteShareInfo>>,
        shutdown_tx: mpsc::Sender<()>,
    ) {
        let mut guard = self.connections.lock().await;
        if let Some(conn) = guard.get_mut(&conn_id) {
            conn.ctrl_updates.push(updates_tx);
            conn.ctrl_shutdowns.push(shutdown_tx);
        }
    }

    async fn unregister(&self, conn_id: u64) {
        let removed = {
            let mut guard = self.connections.lock().await;
            guard.remove(&conn_id)
        };
        if let Some(conn) = removed {
            for tx in conn.ctrl_shutdowns {
                let _ = tx.try_send(());
            }
        }
    }

    async fn disconnect_device(&self, device_id: &DeviceId) -> usize {
        let targets: Vec<(russh::server::Handle, Vec<mpsc::Sender<()>>)> = {
            let mut guard = self.connections.lock().await;
            let matching_ids: Vec<u64> = guard
                .iter()
                .filter(|(_, conn)| &conn.device_id == device_id)
                .map(|(id, _)| *id)
                .collect();
            matching_ids
                .into_iter()
                .filter_map(|id| guard.remove(&id))
                .map(|conn| (conn.handle, conn.ctrl_shutdowns))
                .collect()
        };

        let count = targets.len();
        for (handle, shutdowns) in targets {
            for tx in shutdowns {
                let _ = tx.try_send(());
            }
            let _ = handle
                .disconnect(
                    Disconnect::ByApplication,
                    "device trust revoked".into(),
                    "en-US".into(),
                )
                .await;
        }
        count
    }

    async fn push_shares_to_peer(&self, peer_id: &DeviceId, shares: &[RemoteShareInfo]) {
        let senders: Vec<mpsc::Sender<Vec<RemoteShareInfo>>> = {
            let guard = self.connections.lock().await;
            guard
                .values()
                .filter(|conn| &conn.device_id == peer_id)
                .flat_map(|conn| conn.ctrl_updates.iter().cloned())
                .collect()
        };
        for tx in senders {
            let _ = tx.send(shares.to_vec()).await;
        }
    }

    async fn connected_devices(&self) -> Vec<DeviceId> {
        let guard = self.connections.lock().await;
        let mut ids: Vec<DeviceId> = guard.values().map(|c| c.device_id.clone()).collect();
        ids.sort();
        ids.dedup();
        ids
    }

    async fn active_sessions(&self) -> Vec<ActiveSessionInfo> {
        let guard = self.connections.lock().await;
        let mut sessions: Vec<ActiveSessionInfo> = guard
            .values()
            .map(|conn| ActiveSessionInfo {
                device_id: conn.device_id.clone(),
                device_name: conn.device_name.clone(),
                remote_addr: conn.remote_addr.to_string(),
                connected_at_unix: conn.connected_at_unix,
                bytes_read: conn.counters.bytes_read.load(Ordering::Relaxed),
                bytes_written: conn.counters.bytes_written.load(Ordering::Relaxed),
            })
            .collect();
        sessions.sort_by(|a, b| {
            a.connected_at_unix
                .cmp(&b.connected_at_unix)
                .then_with(|| a.device_id.cmp(&b.device_id))
                .then_with(|| a.remote_addr.cmp(&b.remote_addr))
        });
        sessions
    }
}

/// Handle to a running Crodef SSH2/SFTP server.
#[derive(Clone)]
pub struct CrodefServerHandle {
    local_addr: SocketAddr,
    host_device_id: DeviceId,
    shutdown_tx: broadcast::Sender<String>,
    registry: Arc<SessionRegistry>,
    vfs: Arc<dyn VfsRouter>,
}

impl CrodefServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn host_device_id(&self) -> &DeviceId {
        &self.host_device_id
    }

    /// Immediately terminates all active SSH2/SFTP/`crodef-ctrl` sessions for a revoked device.
    pub async fn disconnect_device(&self, device_id: &DeviceId) -> usize {
        self.registry.disconnect_device(device_id).await
    }

    /// Pushes `ControlMessage::SharesUpdated` over all active `crodef-ctrl` channels for `peer_id`.
    pub async fn notify_shares_updated(&self, peer_id: &DeviceId) -> Result<()> {
        let shares = self.vfs.list_shares(peer_id).await?;
        self.registry.push_shares_to_peer(peer_id, &shares).await;
        Ok(())
    }

    /// Pushes `ControlMessage::SharesUpdated` to every currently connected trusted peer.
    pub async fn notify_all_shares_updated(&self) -> Result<()> {
        for peer_id in self.registry.connected_devices().await {
            if let Ok(shares) = self.vfs.list_shares(&peer_id).await {
                self.registry.push_shares_to_peer(&peer_id, &shares).await;
            }
        }
        Ok(())
    }

    pub async fn connected_devices(&self) -> Vec<DeviceId> {
        self.registry.connected_devices().await
    }

    /// Returns a snapshot of all currently active authenticated incoming peer sessions.
    pub async fn active_sessions(&self) -> Vec<ActiveSessionInfo> {
        self.registry.active_sessions().await
    }

    /// Requests graceful shutdown of the SSH listener and active connections.
    pub fn shutdown(&self) {
        let _ = self
            .shutdown_tx
            .send("crodef host server shutting down".into());
    }
}

/// Embedded Crodef SSH2/SFTP server.
pub struct CrodefServer {
    _private: (),
}

impl CrodefServer {
    /// Binds and starts the embedded SSH2/SFTP + `crodef-ctrl` server in the background.
    pub async fn start(config: CrodefServerConfig) -> Result<CrodefServerHandle> {
        let host_pubkey = crate::identity::ed25519_pubkey_from_seed(&config.ed25519_seed);
        let host_device_id = derive_device_id(&host_pubkey);
        let host_ssh_key = russh_private_key_from_ed25519_seed(&config.ed25519_seed)?;

        let russh_cfg = Arc::new(RusshServerConfig {
            methods: MethodSet::from(&[MethodKind::PublicKey][..]),
            auth_rejection_time: config.auth_rejection_time,
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_ssh_key],
            preferred: preferred_ssh_algorithms(),
            inactivity_timeout: config.inactivity_timeout,
            nodelay: true,
            ..Default::default()
        });

        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let registry = Arc::new(SessionRegistry::default());
        let host_info = HostControlInfo::new(host_device_id.clone(), config.device_name, config.os);
        let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<String>(4);
        let shutdown_tx_loop = shutdown_tx.clone();

        let trust_store = config.trust_store;
        let vfs_loop = config.vfs.clone();
        let registry_loop = registry.clone();
        let max_sftp_packet_len = config.max_sftp_packet_len;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => {
                        debug!(%local_addr, "Crodef SSH server shutdown requested");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((socket, peer_addr)) => {
                                let conn_id = registry_loop.next_id();
                                debug!(conn_id, %peer_addr, "incoming SSH connection");
                                let mut conn_shutdown_rx = shutdown_tx_loop.subscribe();
                                let cfg = russh_cfg.clone();
                                let handler = CrodefSshHandler {
                                    conn_id,
                                    peer_addr,
                                    host_info: host_info.clone(),
                                    trust_store: trust_store.clone(),
                                    vfs: vfs_loop.clone(),
                                    registry: registry_loop.clone(),
                                    counters: Arc::new(SessionByteCounters::default()),
                                    max_sftp_packet_len,
                                    authenticated_device: None,
                                    channels: HashMap::new(),
                                };
                                tokio::spawn(async move {
                                    if cfg.nodelay {
                                        let _ = socket.set_nodelay(true);
                                    }
                                    let session = match russh::server::run_stream(cfg, socket, handler).await {
                                        Ok(s) => s,
                                        Err(err) => {
                                            debug!(conn_id, error = %err, "SSH session setup failed");
                                            return;
                                        }
                                    };
                                    let handle = session.handle();
                                    tokio::select! {
                                        reason = conn_shutdown_rx.recv() => {
                                            let _ = handle.disconnect(
                                                Disconnect::ByApplication,
                                                reason.unwrap_or_else(|_| "server shutting down".into()),
                                                "en-US".into(),
                                            ).await;
                                        }
                                        res = session => {
                                            if let Err(err) = res {
                                                debug!(conn_id, error = %err, "SSH session closed with error");
                                            }
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%local_addr, error = %err, "SSH listener accept failed");
                                break;
                            }
                        }
                    }
                }
            }
        });

        info!(%local_addr, device_id = %host_device_id, "Crodef SSH2/SFTP server listening");

        Ok(CrodefServerHandle {
            local_addr,
            host_device_id,
            shutdown_tx,
            registry,
            vfs: config.vfs,
        })
    }
}

struct CrodefSshHandler {
    conn_id: u64,
    peer_addr: SocketAddr,
    host_info: HostControlInfo,
    trust_store: Arc<dyn TrustStoreBackend>,
    vfs: Arc<dyn VfsRouter>,
    registry: Arc<SessionRegistry>,
    counters: Arc<SessionByteCounters>,
    max_sftp_packet_len: u32,
    authenticated_device: Option<TrustedDevice>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Drop for CrodefSshHandler {
    fn drop(&mut self) {
        let registry = self.registry.clone();
        let conn_id = self.conn_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                registry.unregister(conn_id).await;
            });
        }
    }
}

fn publickey_only_reject() -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
        partial_success: false,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl RusshHandler for CrodefSshHandler {
    type Error = ServerHandlerError;

    async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
        Ok(publickey_only_reject())
    }

    async fn auth_password(
        &mut self,
        _user: &str,
        _password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(publickey_only_reject())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(publickey_only_reject())
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        _certificate: &russh::keys::Certificate,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(publickey_only_reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        if *offer.algorithm != russh::keys::Algorithm::Ed25519 {
            return Ok(publickey_only_reject());
        }
        let Some(pubkey_bytes) = extract_ed25519_pubkey(offer.public_key) else {
            return Ok(publickey_only_reject());
        };
        match lookup_trusted_device_by_pubkey(&*self.trust_store, &pubkey_bytes).await {
            Ok(Some(dev)) if !dev.revoked => Ok(Auth::Accept),
            _ => Ok(publickey_only_reject()),
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        if *key.algorithm != russh::keys::Algorithm::Ed25519 {
            return Ok(publickey_only_reject());
        }
        let Some(pubkey_bytes) = extract_ed25519_pubkey(key.public_key) else {
            return Ok(publickey_only_reject());
        };

        match lookup_trusted_device_by_pubkey(&*self.trust_store, &pubkey_bytes).await {
            Ok(Some(dev)) if !dev.revoked => {
                let _ = self
                    .trust_store
                    .update_last_seen(&dev.id, now_unix())
                    .await;
                self.authenticated_device = Some(dev);
                Ok(Auth::Accept)
            }
            _ => Ok(publickey_only_reject()),
        }
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> std::result::Result<(), Self::Error> {
        if let Some(ref dev) = self.authenticated_device {
            self.registry
                .register_session(
                    self.conn_id,
                    dev.id.clone(),
                    dev.name.clone(),
                    self.peer_addr,
                    now_unix(),
                    self.counters.clone(),
                    session.handle(),
                )
                .await;
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.authenticated_device.is_none() {
            reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        }
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let Some(dev) = self.authenticated_device.clone() else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        // Re-check revocation before starting any subsystem.
        match self.trust_store.get_device(&dev.id).await {
            Ok(Some(latest)) if !latest.revoked => {}
            _ => {
                session.channel_failure(channel_id)?;
                session.disconnect(
                    Disconnect::ByApplication,
                    "device revoked".into(),
                    "en-US".into(),
                )?;
                return Ok(());
            }
        }

        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        if name == "sftp" {
            session.channel_success(channel_id)?;
            let handler =
                CrodefSftpHandler::with_counters(dev.id, self.vfs.clone(), self.counters.clone());
            let sftp_cfg = russh_sftp::server::Config {
                max_client_packet_len: self.max_sftp_packet_len,
            };
            russh_sftp::server::run_with_config(channel.into_stream(), handler, sftp_cfg).await;
        } else if name == CTRL_CHANNEL_NAME {
            session.channel_success(channel_id)?;
            let (updates_tx, updates_rx) = mpsc::channel(32);
            let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
            self.registry
                .register_ctrl_channel(self.conn_id, updates_tx, shutdown_tx)
                .await;
            let host_info = self.host_info.clone();
            let trust_store = self.trust_store.clone();
            let vfs = self.vfs.clone();
            tokio::spawn(serve_ctrl_channel(
                channel.into_stream(),
                dev.id,
                host_info,
                trust_store,
                vfs,
                updates_rx,
                shutdown_rx,
            ));
        } else {
            session.channel_failure(channel_id)?;
        }

        Ok(())
    }
}
