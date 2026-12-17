use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crodef_client::{ConnectionState, CrodefClientConfig, CrodefSftpClient};
use crodef_crypto::{
    parse_pairing_uri_checked, DeviceIdentity, FileTrustStore, DEFAULT_IDENTITY_FILENAME,
    DEFAULT_TRUST_STORE_FILENAME,
};
use crodef_protocol::{
    CrodefServer, CrodefServerConfig, CrodefServerHandle, LocalServiceAnnouncement,
    MdnsDiscoveryService, PairingClient, PairingIdentity, PairingServer, PairingWindowConfig,
    PairingWindowHandle, SasApprovalHandler, SasPrompt, SasRole,
};
use crodef_sync::{MirrorConfig, MirrorRegistry, MirrorStatus, DEFAULT_MIRRORS_FILENAME};
use crodef_types::{
    AccessLevel, ActiveSessionInfo, CrodefError, DeviceId, DiscoveredPeer, HostStorageBackend,
    OsType, RemoteFsClient, Result, ShareBackend, ShareId, SharedFolder, TrustStoreBackend,
    TrustedDevice, VfsDirEntry, VfsMetadata, VfsNodeKind, DEFAULT_PAIRING_PORT, DEFAULT_SFTP_PORT,
    PAIRING_TTL_SECS, PROTOCOL_VERSION,
};
use crodef_vfs::{
    generate_share_id, LocalPosixBackend, ShareRegistry, VirtualFs, DEFAULT_SHARES_FILENAME,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Mutex as AsyncMutex, Notify};

#[cfg(not(target_os = "android"))]
use crate::mounts::mount_peer;
#[cfg(target_os = "android")]
use crate::mounts::webdav_hub_mount_info;
use crate::mounts::{
    query_desktop_env_status, ActiveMount, DesktopEnvStatus, MountInfo, MountOptionsInput,
    WebDavHubInfo,
};
use crate::saf::{SafBackendAdapter, SafBridgeDispatcher};

const SETTINGS_FILENAME: &str = "settings.json";
const MAX_FFI_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_FFI_WRITE_BYTES: usize = 16 * 1024 * 1024;

static GLOBAL_NODE: OnceLock<StdMutex<Option<Arc<CrodefNode>>>> = OnceLock::new();
static NEXT_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_session_id(prefix: &str) -> String {
    let seq = NEXT_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{seq}_{:08x}", now_unix())
}

fn global_slot() -> &'static StdMutex<Option<Arc<CrodefNode>>> {
    GLOBAL_NODE.get_or_init(|| StdMutex::new(None))
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct InitConfig {
    #[serde(default)]
    pub data_dir: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub os: Option<OsType>,
    #[serde(default)]
    pub bind_ip: Option<String>,
    #[serde(default)]
    pub advertise_ip: Option<IpAddr>,
    #[serde(default)]
    pub sftp_port: Option<u16>,
    #[serde(default)]
    pub pair_port: Option<u16>,
    #[serde(default)]
    pub enable_mdns: Option<bool>,
    #[serde(default)]
    pub auto_start_host: Option<bool>,
    #[serde(default)]
    pub android_host_backend: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSettings {
    pub device_name: String,
    pub os: OsType,
    pub bind_ip: String,
    #[serde(default)]
    pub advertise_ip: Option<IpAddr>,
    pub sftp_port: u16,
    pub pair_port: u16,
    #[serde(default = "default_enable_mdns")]
    pub enable_mdns: bool,
    #[serde(default = "default_android_backend")]
    pub android_host_backend: String,
    #[serde(default)]
    pub peer_sftp_ports: BTreeMap<String, u16>,
    #[serde(default = "default_webdav_hub_port")]
    pub webdav_hub_port: u16,
    #[serde(default = "default_true")]
    pub webdav_auth_required: bool,
    #[serde(default)]
    pub webdav_password: Option<String>,
}

fn default_enable_mdns() -> bool {
    !cfg!(target_os = "android")
}

fn default_android_backend() -> String {
    "saf".to_string()
}

fn default_webdav_hub_port() -> u16 {
    crodef_webdav::DEFAULT_WEBDAV_HUB_PORT
}

impl Default for NodeSettings {
    fn default() -> Self {
        Self {
            device_name: default_device_name(),
            os: detect_os(),
            bind_ip: "0.0.0.0".to_string(),
            advertise_ip: None,
            sftp_port: DEFAULT_SFTP_PORT,
            pair_port: DEFAULT_PAIRING_PORT,
            enable_mdns: default_enable_mdns(),
            android_host_backend: default_android_backend(),
            peer_sftp_ports: BTreeMap::new(),
            webdav_hub_port: default_webdav_hub_port(),
            webdav_auth_required: true,
            webdav_password: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivePairingInfo {
    pub session_id: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qr_uri: Option<String>,
    pub port: u16,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingSasInfo {
    pub session_id: String,
    pub sas_code: String,
    pub peer_device_id: DeviceId,
    pub peer_name: String,
    pub peer_os: OsType,
    pub peer_fingerprint: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairingOutcomeInfo {
    pub session_id: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<TrustedDevice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientConnInfo {
    pub device_id: DeviceId,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeStateSnapshot {
    pub initialized: bool,
    pub data_dir: String,
    pub device_id: DeviceId,
    pub fingerprint: String,
    pub device_name: String,
    pub os: OsType,
    pub bind_ip: String,
    pub sftp_port: u16,
    pub pair_port: u16,
    pub host_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_addr: Option<String>,
    pub connected_devices: Vec<DeviceId>,
    pub active_sessions: Vec<ActiveSessionInfo>,
    pub shares: Vec<SharedFolder>,
    pub trusted_devices: Vec<TrustedDevice>,
    pub discovered_peers: Vec<DiscoveredPeer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_pairing: Option<ActivePairingInfo>,
    pub pending_sas: Vec<PendingSasInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_pairing_outcome: Option<PairingOutcomeInfo>,
    pub client_connections: Vec<ClientConnInfo>,
    pub mounts: Vec<MountInfo>,
    pub android_host_backend: String,
    pub mirrors: Vec<MirrorStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_hub: Option<WebDavHubInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostStartInfo {
    pub addr: String,
    pub port: u16,
    pub device_id: DeviceId,
}

#[derive(Debug, Clone, Serialize)]
pub struct QrPairingStartInfo {
    pub session_id: String,
    pub qr_uri: String,
    pub port: u16,
    pub expires_at_unix: u64,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SasPairingStartInfo {
    pub session_id: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<PendingSasInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SasApproveResult {
    pub session_id: String,
    pub approved: bool,
}

#[derive(Debug, Deserialize)]
struct AddShareInput {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    path: Option<PathBuf>,
    #[serde(default)]
    tree_uri: Option<String>,
    #[serde(default)]
    backend: Option<ShareBackend>,
    #[serde(default)]
    default_access: Option<String>,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    per_device_access: BTreeMap<DeviceId, AccessLevel>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    upsert: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
struct StartSasInput {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    listen: Option<bool>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    ip: Option<IpAddr>,
    #[serde(default)]
    addr: Option<SocketAddr>,
    #[serde(default)]
    device_id: Option<DeviceId>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct InjectPeerInput {
    device_id: DeviceId,
    name: String,
    #[serde(default)]
    os: Option<OsType>,
    #[serde(default)]
    protocol_version: Option<u16>,
    #[serde(default)]
    addrs: Vec<IpAddr>,
    #[serde(default)]
    ip: Option<IpAddr>,
    #[serde(default)]
    sftp_port: Option<u16>,
    #[serde(default)]
    pair_port: Option<u16>,
    #[serde(default)]
    discovered_at_unix: Option<u64>,
}

struct ActivePairingState {
    info: ActivePairingInfo,
    handle: Option<PairingWindowHandle>,
    client_task: Option<tokio::task::JoinHandle<()>>,
}

struct PendingSasEntry {
    info: PendingSasInfo,
    decision_tx: Option<oneshot::Sender<bool>>,
}

/// Thread-safe singleton engine owning the Tokio runtime, identity, trust store, shares/VFS,
/// SSH2/SFTP server, pairing windows, discovery registry, SFTP client pool, and desktop mounts.
pub struct CrodefNode {
    runtime: tokio::runtime::Runtime,
    data_dir: PathBuf,
    settings: StdRwLock<NodeSettings>,
    identity: DeviceIdentity,
    trust_store: Arc<FileTrustStore>,
    share_registry: Arc<ShareRegistry>,
    vfs: Arc<VirtualFs>,
    saf_dispatcher: StdRwLock<Option<Arc<dyn SafBridgeDispatcher>>>,
    discovery: Arc<MdnsDiscoveryService>,
    host_server: AsyncMutex<Option<CrodefServerHandle>>,
    active_pairing: AsyncMutex<Option<ActivePairingState>>,
    pending_sas: Arc<StdMutex<HashMap<String, PendingSasEntry>>>,
    last_pairing_outcome: Arc<StdMutex<Option<PairingOutcomeInfo>>>,
    clients: AsyncMutex<HashMap<DeviceId, Arc<CrodefSftpClient>>>,
    mounts: AsyncMutex<HashMap<DeviceId, ActiveMount>>,
    #[cfg(target_os = "android")]
    webdav_hub: AsyncMutex<Option<crodef_webdav::WebDavHub>>,
    mirror_registry: Arc<MirrorRegistry>,
    mirror_manifest_dir: PathBuf,
    mirror_cancels: StdMutex<HashMap<DeviceId, oneshot::Sender<()>>>,
}

impl CrodefNode {
    /// Initializes or attaches to the global [`CrodefNode`] singleton.
    pub fn init_global(cfg: InitConfig) -> Result<NodeStateSnapshot> {
        let mut slot = global_slot()
            .lock()
            .map_err(|_| CrodefError::Backend("global node mutex poisoned".into()))?;

        let requested_dir = resolve_data_dir(cfg.data_dir.as_deref())?;
        if let Some(existing) = slot.as_ref() {
            if cfg.data_dir.is_none() || existing.data_dir == requested_dir {
                return existing.get_state_snapshot();
            }
            return Err(CrodefError::AlreadyExists(format!(
                "CrodefNode already initialized at {}; call crodef_shutdown() first",
                existing.data_dir.display()
            )));
        }

        let node = Arc::new(Self::create(requested_dir, cfg)?);
        let snapshot = node.get_state_snapshot()?;
        *slot = Some(node);
        Ok(snapshot)
    }

    /// Returns a cloned handle to the currently initialized global [`CrodefNode`].
    pub fn global() -> Result<Arc<Self>> {
        let slot = global_slot()
            .lock()
            .map_err(|_| CrodefError::Backend("global node mutex poisoned".into()))?;
        slot.clone().ok_or_else(|| {
            CrodefError::NotFound("CrodefNode is not initialized; call crodef_init() first".into())
        })
    }

    /// Shuts down and clears the global [`CrodefNode`] singleton.
    pub fn shutdown_global() -> Result<bool> {
        let taken = {
            let mut slot = global_slot()
                .lock()
                .map_err(|_| CrodefError::Backend("global node mutex poisoned".into()))?;
            slot.take()
        };
        let Some(node) = taken else {
            return Ok(false);
        };
        node.shutdown_internal()?;
        drop(node);
        Ok(true)
    }

    fn create(data_dir: PathBuf, cfg: InitConfig) -> Result<Self> {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();
        std::fs::create_dir_all(&data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
        }

        let settings_path = data_dir.join(SETTINGS_FILENAME);
        let mut settings = if settings_path.exists() {
            let raw = std::fs::read(&settings_path)?;
            serde_json::from_slice::<NodeSettings>(&raw)?
        } else {
            NodeSettings::default()
        };

        if let Some(name) = cfg.device_name {
            validate_device_name(&name)?;
            settings.device_name = name.trim().to_string();
        }
        if let Some(os) = cfg.os {
            settings.os = os;
        }
        if let Some(ip) = cfg.bind_ip {
            let _: IpAddr = ip
                .parse()
                .map_err(|e| CrodefError::InvalidInput(format!("invalid bind_ip '{ip}': {e}")))?;
            settings.bind_ip = ip;
        }
        if let Some(adv_ip) = cfg.advertise_ip {
            settings.advertise_ip = Some(adv_ip);
        }
        if let Some(p) = cfg.sftp_port {
            settings.sftp_port = p;
        }
        if let Some(p) = cfg.pair_port {
            settings.pair_port = p;
        }
        if let Some(mdns) = cfg.enable_mdns {
            settings.enable_mdns = mdns;
        }
        if let Some(backend) = cfg.android_host_backend {
            settings.android_host_backend = backend;
        }
        if settings.webdav_hub_port == 0 {
            settings.webdav_hub_port = default_webdav_hub_port();
        }
        if settings
            .webdav_password
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
        {
            settings.webdav_password = Some(crodef_webdav::generate_webdav_password());
        }
        save_settings_atomic(&settings_path, &settings)?;

        let identity = load_or_generate_identity(&data_dir)?;
        let trust_store =
            Arc::new(FileTrustStore::open(data_dir.join(DEFAULT_TRUST_STORE_FILENAME))?);
        let share_registry =
            Arc::new(ShareRegistry::open(data_dir.join(DEFAULT_SHARES_FILENAME))?);
        let mirror_registry =
            Arc::new(MirrorRegistry::open(data_dir.join(DEFAULT_MIRRORS_FILENAME))?);
        let mirror_manifest_dir = data_dir.join("mirror_manifests");
        std::fs::create_dir_all(&mirror_manifest_dir)?;
        let vfs = Arc::new(VirtualFs::with_trust_store(
            share_registry.clone(),
            trust_store.clone(),
        ));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("crodef-core")
            .build()
            .map_err(|e| CrodefError::Backend(format!("failed to create Tokio runtime: {e}")))?;

        let ann = LocalServiceAnnouncement::new(
            identity.device_id().clone(),
            &settings.device_name,
            settings.os,
            settings.sftp_port,
        );
        // Enter Tokio runtime because `MdnsDiscoveryService::start` spawns a browse task when mDNS is enabled.
        let discovery = {
            let _guard = runtime.enter();
            if settings.enable_mdns {
                match MdnsDiscoveryService::start(ann.clone(), true) {
                    Ok(svc) => Arc::new(svc),
                    Err(err) => {
                        tracing::warn!(error = %err, "mDNS unavailable; starting registry-only discovery");
                        Arc::new(MdnsDiscoveryService::start(ann, false)?)
                    }
                }
            } else {
                Arc::new(MdnsDiscoveryService::start(ann, false)?)
            }
        };

        let node = Self {
            runtime,
            data_dir,
            settings: StdRwLock::new(settings),
            identity,
            trust_store,
            share_registry,
            vfs,
            saf_dispatcher: StdRwLock::new(None),
            discovery,
            host_server: AsyncMutex::new(None),
            active_pairing: AsyncMutex::new(None),
            pending_sas: Arc::new(StdMutex::new(HashMap::new())),
            last_pairing_outcome: Arc::new(StdMutex::new(None)),
            clients: AsyncMutex::new(HashMap::new()),
            mounts: AsyncMutex::new(HashMap::new()),
            #[cfg(target_os = "android")]
            webdav_hub: AsyncMutex::new(None),
            mirror_registry,
            mirror_manifest_dir,
            mirror_cancels: StdMutex::new(HashMap::new()),
        };

        if cfg.auto_start_host.unwrap_or(false) {
            node.start_host()?;
        }

        Ok(node)
    }

    fn shutdown_internal(&self) -> Result<()> {
        if let Ok(mut cancels) = self.mirror_cancels.lock() {
            for (_, tx) in cancels.drain() {
                let _ = tx.send(());
            }
        }
        self.runtime.block_on(async {
            // 1. Unmount any active desktop mounts cleanly.
            let mounts: Vec<(DeviceId, ActiveMount)> = {
                let mut guard = self.mounts.lock().await;
                guard.drain().collect()
            };
            for (dev_id, mount) in mounts {
                if let Err(err) = mount.unmount().await {
                    tracing::warn!(device_id = %dev_id, error = %err, "unmount failed during shutdown");
                }
            }
            #[cfg(target_os = "android")]
            if let Some(hub) = self.webdav_hub.lock().await.take() {
                if let Err(err) = hub.shutdown().await {
                    tracing::warn!(error = %err, "WebDAV hub shutdown failed");
                }
            }

            // 2. Close all active remote SFTP client sessions.
            let clients: Vec<Arc<CrodefSftpClient>> = {
                let mut guard = self.clients.lock().await;
                guard.drain().map(|(_, c)| c).collect()
            };
            for client in clients {
                client.close().await;
            }

            // 3. Cancel active pairing window/client and clear pending SAS prompts.
            if let Some(mut pairing) = self.active_pairing.lock().await.take() {
                if let Some(ref mut handle) = pairing.handle {
                    handle.cancel();
                }
                if let Some(task) = pairing.client_task.take() {
                    task.abort();
                }
            }
            if let Ok(mut pending) = self.pending_sas.lock() {
                for (_, mut entry) in pending.drain() {
                    if let Some(tx) = entry.decision_tx.take() {
                        let _ = tx.send(false);
                    }
                }
            }

            // 4. Stop mDNS discovery & host SSH2/SFTP server.
            self.discovery.shutdown();
            if let Some(server) = self.host_server.lock().await.take() {
                server.shutdown();
            }
        });
        Ok(())
    }

    /// Registers a host SAF dispatcher (e.g. Android JNI `SafStorageBridge`) and wires all
    /// configured `ShareBackend::AndroidSaf` shares into [`VirtualFs`].
    pub fn register_saf_dispatcher(&self, dispatcher: Arc<dyn SafBridgeDispatcher>) -> Result<()> {
        {
            let mut guard = self
                .saf_dispatcher
                .write()
                .map_err(|_| CrodefError::Backend("saf dispatcher lock poisoned".into()))?;
            *guard = Some(dispatcher.clone());
        }
        self.runtime.block_on(async {
            let shares = self.share_registry.list_shares().await?;
            for share in shares {
                if let ShareBackend::AndroidSaf { tree_uri } = share.backend {
                    let adapter = Arc::new(SafBackendAdapter::new(tree_uri, dispatcher.clone()));
                    self.vfs.register_custom_backend(share.id, adapter).await;
                }
            }
            Ok(())
        })
    }

    /// Registers an explicit [`HostStorageBackend`] implementation directly for `share_id`.
    pub fn register_host_storage_backend(
        &self,
        share_id: ShareId,
        backend: Arc<dyn HostStorageBackend>,
    ) {
        self.runtime.block_on(async {
            self.vfs.register_custom_backend(share_id, backend).await;
        });
    }

    pub fn get_state_snapshot(&self) -> Result<NodeStateSnapshot> {
        let settings = self
            .settings
            .read()
            .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?
            .clone();

        let (
            host_running,
            host_addr,
            host_port,
            connected_devices,
            active_sessions,
            shares,
            trusted_devices,
            active_pairing,
            client_connections,
            mounts,
            webdav_hub,
        ) = self.runtime.block_on(async {
            let (host_running, host_addr, host_port, connected_devices, active_sessions) = {
                let guard = self.host_server.lock().await;
                if let Some(ref srv) = *guard {
                    let addr = srv.local_addr();
                    let devs = srv.connected_devices().await;
                    let sessions = srv.active_sessions().await;
                    (true, Some(addr.to_string()), addr.port(), devs, sessions)
                } else {
                    (false, None, settings.sftp_port, Vec::new(), Vec::new())
                }
            };

            let shares = self.share_registry.list_shares().await?;
            let trusted_devices = self.trust_store.list_devices().await?;
            let active_pairing = self
                .active_pairing
                .lock()
                .await
                .as_ref()
                .map(|p| p.info.clone());

            let client_connections = {
                let guard = self.clients.lock().await;
                let mut list = Vec::with_capacity(guard.len());
                for (dev_id, client) in guard.iter() {
                    list.push(ClientConnInfo {
                        device_id: dev_id.clone(),
                        state: format!("{:?}", client.state()),
                        active_addr: client.active_addr().await.map(|a| a.to_string()),
                    });
                }
                list
            };

            #[cfg(target_os = "android")]
            let (mounts, webdav_hub) = {
                let hub_guard = self.webdav_hub.lock().await;
                let hub_info = Self::build_webdav_hub_info(hub_guard.as_ref(), &settings);
                let guard = self.mounts.lock().await;
                let mounts = guard
                    .iter()
                    .map(|(dev_id, m)| match m {
                        ActiveMount::AndroidWebDavHub {
                            device_name,
                            peer_url,
                        } => webdav_hub_mount_info(
                            dev_id.as_str(),
                            device_name,
                            peer_url,
                            hub_info.username.clone(),
                            hub_info.password.clone(),
                            hub_info.active,
                        ),
                    })
                    .collect::<Vec<_>>();
                (mounts, Some(hub_info))
            };

            #[cfg(not(target_os = "android"))]
            let (mounts, webdav_hub) = {
                let guard = self.mounts.lock().await;
                let mounts = guard
                    .iter()
                    .map(|(dev_id, m)| m.info(dev_id.as_str()))
                    .collect::<Vec<_>>();
                (mounts, None)
            };

            Ok::<_, CrodefError>((
                host_running,
                host_addr,
                host_port,
                connected_devices,
                active_sessions,
                shares,
                trusted_devices,
                active_pairing,
                client_connections,
                mounts,
                webdav_hub,
            ))
        })?;

        let discovered_peers = self.discovery.registry().list_peers();
        let pending_sas = self
            .pending_sas
            .lock()
            .map_err(|_| CrodefError::Backend("pending_sas lock poisoned".into()))?
            .values()
            .map(|e| e.info.clone())
            .collect();
        let last_pairing_outcome = self
            .last_pairing_outcome
            .lock()
            .map_err(|_| CrodefError::Backend("last_pairing_outcome lock poisoned".into()))?
            .clone();

        let pair_port = active_pairing
            .as_ref()
            .map(|p| p.port)
            .filter(|&p| p > 0)
            .unwrap_or(settings.pair_port);

        let mirrors = self.mirror_registry.list_statuses();

        Ok(NodeStateSnapshot {
            initialized: true,
            data_dir: self.data_dir.display().to_string(),
            device_id: self.identity.device_id().clone(),
            fingerprint: self.identity.fingerprint().to_string(),
            device_name: settings.device_name,
            os: settings.os,
            bind_ip: settings.bind_ip,
            sftp_port: host_port,
            pair_port,
            host_running,
            host_addr,
            connected_devices,
            active_sessions,
            shares,
            trusted_devices,
            discovered_peers,
            active_pairing,
            pending_sas,
            last_pairing_outcome,
            client_connections,
            mounts,
            android_host_backend: settings.android_host_backend,
            mirrors,
            webdav_hub,
        })
    }

    pub fn set_device_name(&self, name: &str) -> Result<NodeStateSnapshot> {
        validate_device_name(name)?;
        let trimmed = name.trim().to_string();
        {
            let mut guard = self
                .settings
                .write()
                .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?;
            guard.device_name = trimmed;
            save_settings_atomic(&self.data_dir.join(SETTINGS_FILENAME), &guard)?;
        }
        self.get_state_snapshot()
    }

    pub fn start_host(&self) -> Result<HostStartInfo> {
        let settings = self
            .settings
            .read()
            .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?
            .clone();
        let ip: IpAddr = settings.bind_ip.parse().map_err(|e| {
            CrodefError::InvalidInput(format!("invalid bind_ip '{}': {e}", settings.bind_ip))
        })?;
        let bind_addr = SocketAddr::new(ip, settings.sftp_port);

        self.runtime.block_on(async {
            let mut guard = self.host_server.lock().await;
            if let Some(ref existing) = *guard {
                let addr = existing.local_addr();
                return Ok(HostStartInfo {
                    addr: addr.to_string(),
                    port: addr.port(),
                    device_id: self.identity.device_id().clone(),
                });
            }

            let srv_cfg = CrodefServerConfig::new(
                bind_addr,
                &settings.device_name,
                settings.os,
                *self.identity.seed_bytes(),
                self.trust_store.clone(),
                self.vfs.clone(),
            );
            let handle = CrodefServer::start(srv_cfg).await?;
            let local_addr = handle.local_addr();
            if let Err(err) = self.discovery.update_sftp_port(local_addr.port()) {
                tracing::debug!(error = %err, "failed to update mDNS sftp_port");
            }
            *guard = Some(handle);
            Ok(HostStartInfo {
                addr: local_addr.to_string(),
                port: local_addr.port(),
                device_id: self.identity.device_id().clone(),
            })
        })
    }

    pub fn stop_host(&self) -> Result<bool> {
        self.runtime.block_on(async {
            let mut guard = self.host_server.lock().await;
            if let Some(handle) = guard.take() {
                handle.shutdown();
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    pub fn add_share(&self, share_json: &str) -> Result<SharedFolder> {
        let input: AddShareInput = serde_json::from_str(share_json)?;
        let id = match input.id {
            Some(s) if !s.trim().is_empty() => ShareId::new(s.trim()),
            _ => generate_share_id(),
        };

        let backend = match (input.backend, input.path, input.tree_uri) {
            (Some(b), _, _) => b,
            (None, Some(path), _) => ShareBackend::PosixPath(path),
            (None, None, Some(tree_uri)) => ShareBackend::AndroidSaf { tree_uri },
            (None, None, None) => {
                return Err(CrodefError::InvalidInput(
                    "share_json must specify 'path', 'tree_uri', or 'backend'".into(),
                ));
            }
        };

        let backend = match backend {
            ShareBackend::PosixPath(p) => {
                // Validate directory and canonicalize upfront so symlinked base paths fail early.
                let posix = LocalPosixBackend::new(&p)?;
                ShareBackend::PosixPath(posix.root_canon().to_path_buf())
            }
            ShareBackend::AndroidSaf { tree_uri } => ShareBackend::AndroidSaf { tree_uri },
        };

        let default_access = match input.default_access.or(input.access) {
            Some(ref raw) => parse_access_level(raw)?,
            None => AccessLevel::None,
        };

        let share = SharedFolder {
            id,
            name: input.name,
            backend,
            default_access,
            per_device_access: input.per_device_access,
            enabled: input.enabled,
        };

        let saf_disp = self
            .saf_dispatcher
            .read()
            .map_err(|_| CrodefError::Backend("saf dispatcher lock poisoned".into()))?
            .clone();

        self.runtime.block_on(async {
            if input.upsert && self.share_registry.get_share(&share.id).await?.is_some() {
                self.share_registry.update_share(share.clone()).await?;
            } else {
                self.share_registry.add_share(share.clone()).await?;
            }

            if let ShareBackend::AndroidSaf { ref tree_uri } = share.backend {
                if let Some(disp) = saf_disp {
                    let adapter = Arc::new(SafBackendAdapter::new(tree_uri.clone(), disp));
                    self.vfs
                        .register_custom_backend(share.id.clone(), adapter)
                        .await;
                }
            }

            if let Some(ref srv) = *self.host_server.lock().await {
                let _ = srv.notify_all_shares_updated().await;
            }
            Ok(share)
        })
    }

    pub fn remove_share(&self, share_id_or_name: &str) -> Result<bool> {
        self.runtime.block_on(async {
            let id = self.resolve_share_id(share_id_or_name).await?;
            let removed = self.share_registry.remove_share(&id).await?;
            if removed {
                if let Some(ref srv) = *self.host_server.lock().await {
                    let _ = srv.notify_all_shares_updated().await;
                }
            }
            Ok(removed)
        })
    }

    pub fn set_share_access(
        &self,
        share_id_or_name: &str,
        device_id: Option<&str>,
        access_level: &str,
    ) -> Result<()> {
        let access = parse_access_level(access_level)?;
        self.runtime.block_on(async {
            let id = self.resolve_share_id(share_id_or_name).await?;
            match device_id {
                Some(dev) => {
                    if dev.trim().is_empty() {
                        return Err(CrodefError::InvalidInput(
                            "device_id must not be empty when non-null".into(),
                        ));
                    }
                    self.share_registry
                        .set_device_access(&id, DeviceId::new(dev.trim()), access)
                        .await?;
                }
                None => {
                    self.share_registry.set_default_access(&id, access).await?;
                }
            }
            if let Some(ref srv) = *self.host_server.lock().await {
                let _ = srv.notify_all_shares_updated().await;
            }
            Ok(())
        })
    }

    async fn resolve_share_id(&self, share_id_or_name: &str) -> Result<ShareId> {
        let q = share_id_or_name.trim();
        if q.is_empty() {
            return Err(CrodefError::InvalidInput("share_id must not be empty".into()));
        }
        let candidate = ShareId::new(q);
        if self.share_registry.get_share(&candidate).await?.is_some() {
            return Ok(candidate);
        }
        if let Some(by_name) = self.share_registry.get_share_by_name(q).await? {
            return Ok(by_name.id);
        }
        Ok(candidate)
    }

    pub fn start_qr_pairing(&self, port: u16) -> Result<QrPairingStartInfo> {
        let settings = self
            .settings
            .read()
            .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?
            .clone();
        let bind_ip: IpAddr = settings.bind_ip.parse().map_err(|e| {
            CrodefError::InvalidInput(format!("invalid bind_ip '{}': {e}", settings.bind_ip))
        })?;
        let advertise_ip = resolve_advertise_ip(settings.advertise_ip, bind_ip);

        self.runtime.block_on(async {
            self.cancel_active_pairing_locked().await;

            let sftp_port = self
                .host_server
                .lock()
                .await
                .as_ref()
                .map(|s| s.local_addr().port())
                .unwrap_or(settings.sftp_port);

            let pair_id = PairingIdentity::from_device_identity(
                &self.identity,
                &settings.device_name,
                settings.os,
                sftp_port,
            );
            let mut p_cfg = PairingWindowConfig::new(SocketAddr::new(bind_ip, port));
            p_cfg.advertise_ip = Some(advertise_ip);
            p_cfg.ttl = Duration::from_secs(PAIRING_TTL_SECS);

            let (mut handle, payload) =
                PairingServer::open_qr(pair_id, self.trust_store.clone(), p_cfg).await?;
            let bound_port = handle.local_addr().port();
            let expires_at = handle.expires_at_unix();
            let qr_uri = payload.to_uri();
            let session_id = next_session_id("pair");

            let _ = self.discovery.update_pair_port(Some(bound_port));

            let info = ActivePairingInfo {
                session_id: session_id.clone(),
                mode: "qr_listen".to_string(),
                qr_uri: Some(qr_uri.clone()),
                port: bound_port,
                expires_at_unix: expires_at,
            };

            let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
            let discovery = self.discovery.clone();
            let last_outcome = self.last_pairing_outcome.clone();
            let sid = session_id.clone();

            let task = tokio::spawn(async move {
                let outcome = tokio::select! {
                    _ = &mut cancel_rx => {
                        handle.cancel();
                        None
                    }
                    res = handle.next_outcome() => {
                        handle.cancel();
                        res
                    }
                };
                let _ = discovery.update_pair_port(None);
                if let Some(res) = outcome {
                    let summary = match res {
                        Ok(dev) => PairingOutcomeInfo {
                            session_id: sid,
                            success: true,
                            device: Some(dev),
                            error: None,
                        },
                        Err(err) => PairingOutcomeInfo {
                            session_id: sid,
                            success: false,
                            device: None,
                            error: Some(err.to_string()),
                        },
                    };
                    if let Ok(mut guard) = last_outcome.lock() {
                        *guard = Some(summary);
                    }
                }
            });

            // Store cancel handle inside a tiny wrapper? Wait: `cancel_tx` cancels `handle` cleanly!
            // Let's track `cancel_tx` via `ActivePairingState`!
            *self.active_pairing.lock().await = Some(ActivePairingState {
                info,
                handle: None,
                client_task: Some(tokio::spawn(async move {
                    let _keep = cancel_tx;
                    let _ = task.await;
                })),
            });

            Ok(QrPairingStartInfo {
                session_id,
                qr_uri,
                port: bound_port,
                expires_at_unix: expires_at,
                fingerprint: self.identity.fingerprint().to_string(),
            })
        })
    }

    pub fn join_qr_pairing(&self, qr_uri: &str) -> Result<TrustedDevice> {
        let now = now_unix();
        let payload = parse_pairing_uri_checked(qr_uri, now)?;
        let settings = self
            .settings
            .read()
            .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?
            .clone();

        self.runtime.block_on(async {
            let sftp_port = self
                .host_server
                .lock()
                .await
                .as_ref()
                .map(|s| s.local_addr().port())
                .unwrap_or(settings.sftp_port);
            let pair_id = PairingIdentity::from_device_identity(
                &self.identity,
                &settings.device_name,
                settings.os,
                sftp_port,
            );
            PairingClient::pair_qr(pair_id, self.trust_store.clone(), &payload).await
        })
    }

    pub fn start_sas_pairing(&self, peer_json: Option<&str>) -> Result<SasPairingStartInfo> {
        let input: StartSasInput = match peer_json {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)?,
            _ => StartSasInput::default(),
        };

        let settings = self
            .settings
            .read()
            .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?
            .clone();

        let target_addr: Option<SocketAddr> = if let Some(addr) = input.addr {
            Some(addr)
        } else if let (Some(ip), Some(port)) = (input.ip, input.port) {
            Some(SocketAddr::new(ip, port))
        } else if let Some(ref dev_id) = input.device_id {
            let peer = self.discovery.registry().get_peer(dev_id).ok_or_else(|| {
                CrodefError::NotFound(format!("peer '{dev_id}' not found in discovery registry"))
            })?;
            let ip = peer.addrs.first().copied().ok_or_else(|| {
                CrodefError::Network(format!("peer '{dev_id}' has no discovered IP addresses"))
            })?;
            let port = input
                .port
                .or(peer.pair_port)
                .unwrap_or(DEFAULT_PAIRING_PORT);
            Some(SocketAddr::new(ip, port))
        } else {
            None
        };

        let force_listen = input.listen.unwrap_or(false)
            || matches!(input.mode.as_deref(), Some("listen" | "responder"));

        let session_id = next_session_id("sas");

        if !force_listen && target_addr.is_some() {
            let target = target_addr.expect("checked Some");
            return self.start_sas_initiator(session_id, target, &settings);
        }

        let listen_port = input.port.unwrap_or(settings.pair_port);
        let ttl = Duration::from_secs(input.ttl_secs.unwrap_or(PAIRING_TTL_SECS).max(1));
        self.start_sas_responder(session_id, listen_port, ttl, &settings)
    }

    fn start_sas_responder(
        &self,
        session_id: String,
        port: u16,
        ttl: Duration,
        settings: &NodeSettings,
    ) -> Result<SasPairingStartInfo> {
        let bind_ip: IpAddr = settings.bind_ip.parse().map_err(|e| {
            CrodefError::InvalidInput(format!("invalid bind_ip '{}': {e}", settings.bind_ip))
        })?;
        let advertise_ip = resolve_advertise_ip(settings.advertise_ip, bind_ip);

        self.runtime.block_on(async {
            self.cancel_active_pairing_locked().await;

            let sftp_port = self
                .host_server
                .lock()
                .await
                .as_ref()
                .map(|s| s.local_addr().port())
                .unwrap_or(settings.sftp_port);

            let pair_id = PairingIdentity::from_device_identity(
                &self.identity,
                &settings.device_name,
                settings.os,
                sftp_port,
            );
            let mut p_cfg = PairingWindowConfig::new(SocketAddr::new(bind_ip, port));
            p_cfg.advertise_ip = Some(advertise_ip);
            p_cfg.ttl = ttl;

            let prompt_notify = Arc::new(Notify::new());
            let handler = Arc::new(NodeSasHandler {
                session_id: session_id.clone(),
                pending_sas: self.pending_sas.clone(),
                prompt_notify,
            });

            let mut handle =
                PairingServer::open_sas(pair_id, self.trust_store.clone(), p_cfg, handler).await?;
            let bound_port = handle.local_addr().port();
            let expires_at = handle.expires_at_unix();
            let _ = self.discovery.update_pair_port(Some(bound_port));

            let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
            let discovery = self.discovery.clone();
            let last_outcome = self.last_pairing_outcome.clone();
            let sid = session_id.clone();

            let task = tokio::spawn(async move {
                let outcome = tokio::select! {
                    _ = &mut cancel_rx => {
                        handle.cancel();
                        None
                    }
                    res = handle.next_outcome() => {
                        handle.cancel();
                        res
                    }
                };
                let _ = discovery.update_pair_port(None);
                if let Some(res) = outcome {
                    let summary = match res {
                        Ok(dev) => PairingOutcomeInfo {
                            session_id: sid,
                            success: true,
                            device: Some(dev),
                            error: None,
                        },
                        Err(err) => PairingOutcomeInfo {
                            session_id: sid,
                            success: false,
                            device: None,
                            error: Some(err.to_string()),
                        },
                    };
                    if let Ok(mut guard) = last_outcome.lock() {
                        *guard = Some(summary);
                    }
                }
            });

            let info = ActivePairingInfo {
                session_id: session_id.clone(),
                mode: "sas_listen".to_string(),
                qr_uri: None,
                port: bound_port,
                expires_at_unix: expires_at,
            };

            *self.active_pairing.lock().await = Some(ActivePairingState {
                info,
                handle: None,
                client_task: Some(tokio::spawn(async move {
                    let _keep = cancel_tx;
                    let _ = task.await;
                })),
            });

            Ok(SasPairingStartInfo {
                session_id,
                mode: "listen".to_string(),
                port: Some(bound_port),
                expires_at_unix: Some(expires_at),
                status: "listening".to_string(),
                prompt: None,
            })
        })
    }

    fn start_sas_initiator(
        &self,
        session_id: String,
        target: SocketAddr,
        settings: &NodeSettings,
    ) -> Result<SasPairingStartInfo> {
        self.runtime.block_on(async {
            self.cancel_active_pairing_locked().await;

            let sftp_port = self
                .host_server
                .lock()
                .await
                .as_ref()
                .map(|s| s.local_addr().port())
                .unwrap_or(settings.sftp_port);

            let pair_id = PairingIdentity::from_device_identity(
                &self.identity,
                &settings.device_name,
                settings.os,
                sftp_port,
            );

            let prompt_notify = Arc::new(Notify::new());
            let handler = Arc::new(NodeSasHandler {
                session_id: session_id.clone(),
                pending_sas: self.pending_sas.clone(),
                prompt_notify: prompt_notify.clone(),
            });

            let trust_store = self.trust_store.clone();
            let last_outcome = self.last_pairing_outcome.clone();
            let sid = session_id.clone();
            let (early_err_tx, mut early_err_rx) = oneshot::channel::<CrodefError>();

            let task = tokio::spawn(async move {
                let res = PairingClient::pair_sas(pair_id, trust_store, target, handler).await;
                match res {
                    Ok(dev) => {
                        if let Ok(mut guard) = last_outcome.lock() {
                            *guard = Some(PairingOutcomeInfo {
                                session_id: sid,
                                success: true,
                                device: Some(dev),
                                error: None,
                            });
                        }
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let _ = early_err_tx.send(err);
                        if let Ok(mut guard) = last_outcome.lock() {
                            *guard = Some(PairingOutcomeInfo {
                                session_id: sid,
                                success: false,
                                device: None,
                                error: Some(msg),
                            });
                        }
                    }
                }
            });

            // Wait briefly (up to 3s) for the peer's X25519 exchange so callers typically get the
            // 6-digit SAS prompt immediately in the return payload.
            let mut early_err: Option<CrodefError> = None;
            tokio::select! {
                _ = prompt_notify.notified() => {}
                res = &mut early_err_rx => {
                    if let Ok(err) = res {
                        early_err = Some(err);
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            }

            if let Some(err) = early_err {
                return Err(err);
            }

            let prompt = self
                .pending_sas
                .lock()
                .ok()
                .and_then(|m| m.get(&session_id).map(|e| e.info.clone()));

            let info = ActivePairingInfo {
                session_id: session_id.clone(),
                mode: "sas_connect".to_string(),
                qr_uri: None,
                port: target.port(),
                expires_at_unix: now_unix().saturating_add(PAIRING_TTL_SECS),
            };
            *self.active_pairing.lock().await = Some(ActivePairingState {
                info,
                handle: None,
                client_task: Some(task),
            });

            Ok(SasPairingStartInfo {
                session_id,
                mode: "connect".to_string(),
                port: Some(target.port()),
                expires_at_unix: None,
                status: if prompt.is_some() {
                    "awaiting_approval".to_string()
                } else {
                    "connecting".to_string()
                },
                prompt,
            })
        })
    }

    pub fn approve_sas_pairing(&self, session_id: &str, approve: bool) -> Result<SasApproveResult> {
        let sender = {
            let mut guard = self
                .pending_sas
                .lock()
                .map_err(|_| CrodefError::Backend("pending_sas lock poisoned".into()))?;
            let entry = guard.remove(session_id).ok_or_else(|| {
                CrodefError::NotFound(format!("no pending SAS pairing session '{session_id}'"))
            })?;
            entry.decision_tx.ok_or_else(|| {
                CrodefError::InvalidInput(format!("SAS session '{session_id}' already decided"))
            })?
        };

        sender.send(approve).map_err(|_| {
            CrodefError::Disconnected(format!("SAS pairing session '{session_id}' closed"))
        })?;

        Ok(SasApproveResult {
            session_id: session_id.to_string(),
            approved: approve,
        })
    }

    async fn cancel_active_pairing_locked(&self) {
        if let Some(mut old) = self.active_pairing.lock().await.take() {
            if let Some(ref mut handle) = old.handle {
                handle.cancel();
            }
            if let Some(task) = old.client_task.take() {
                task.abort();
            }
        }
        if let Ok(mut pending) = self.pending_sas.lock() {
            for (_, mut entry) in pending.drain() {
                if let Some(tx) = entry.decision_tx.take() {
                    let _ = tx.send(false);
                }
            }
        }
        let _ = self.discovery.update_pair_port(None);
    }

    pub fn list_discovered_peers(&self) -> Vec<DiscoveredPeer> {
        self.discovery.registry().list_peers()
    }

    pub fn inject_discovered_peer(&self, peer_json: &str) -> Result<DiscoveredPeer> {
        let peer = if let Ok(full) = serde_json::from_str::<DiscoveredPeer>(peer_json) {
            full
        } else {
            let input: InjectPeerInput = serde_json::from_str(peer_json)?;
            let mut addrs = input.addrs;
            if let Some(ip) = input.ip {
                if !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
            DiscoveredPeer {
                device_id: input.device_id,
                name: input.name,
                os: input.os.unwrap_or(OsType::Unknown),
                protocol_version: input.protocol_version.unwrap_or(PROTOCOL_VERSION),
                addrs,
                sftp_port: input.sftp_port.unwrap_or(DEFAULT_SFTP_PORT),
                pair_port: input.pair_port,
                discovered_at_unix: input.discovered_at_unix.unwrap_or_else(now_unix),
            }
        };

        if peer.device_id.is_empty() {
            return Err(CrodefError::InvalidInput(
                "discovered peer device_id must not be empty".into(),
            ));
        }

        // Persist non-default SFTP port hint for this peer and refresh active pooled client addrs.
        {
            let mut guard = self
                .settings
                .write()
                .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?;
            guard
                .peer_sftp_ports
                .insert(peer.device_id.as_str().to_string(), peer.sftp_port);
            let _ = save_settings_atomic(&self.data_dir.join(SETTINGS_FILENAME), &guard);
        }

        self.discovery.inject_external_peer(peer.clone());

        let updated_addrs: Vec<SocketAddr> = peer
            .addrs
            .iter()
            .map(|ip| SocketAddr::new(*ip, peer.sftp_port))
            .collect();
        if !updated_addrs.is_empty() {
            self.runtime.block_on(async {
                if let Some(client) = self.clients.lock().await.get(&peer.device_id).cloned() {
                    client.update_addrs(updated_addrs).await;
                }
            });
        }

        Ok(peer)
    }

    pub fn remove_discovered_peer(&self, device_id: &str) -> Result<bool> {
        let id = DeviceId::new(device_id.trim());
        if id.is_empty() {
            return Err(CrodefError::InvalidInput("device_id must not be empty".into()));
        }
        let ext = self.discovery.registry().remove_external_peer(&id);
        let manual = self.discovery.registry().remove_manual_peer(&id);
        Ok(ext || manual)
    }

    pub fn list_trusted_devices(&self) -> Result<Vec<TrustedDevice>> {
        self.runtime.block_on(self.trust_store.list_devices())
    }

    pub fn revoke_device(&self, device_id: &str) -> Result<bool> {
        let id = validate_device_id(device_id)?;
        self.cancel_mirror_sync(&id);

        self.runtime.block_on(async {
            let changed = self.trust_store.revoke_device(&id).await?;
            let _ = self.share_registry.clear_device_access(&id).await?;

            if let Some(ref srv) = *self.host_server.lock().await {
                let _ = srv.disconnect_device(&id).await;
                let _ = srv.notify_all_shares_updated().await;
            }

            if let Some(client) = self.clients.lock().await.remove(&id) {
                client.close().await;
            }

            if let Some(mount) = self.mounts.lock().await.remove(&id) {
                let _ = mount.unmount().await;
            }
            #[cfg(target_os = "android")]
            self.detach_android_hub_peer(&id).await;

            // Remove any mirror configuration & manifest for the revoked device while
            // preserving local mirrored files on disk.
            let _ = self.remove_mirror_metadata_only(id.as_str());

            Ok(changed)
        })
    }

    /// Disconnects all active incoming host sessions for `device_id` without revoking trust.
    pub fn disconnect_peer(&self, device_id: &str) -> Result<usize> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let mut disconnected = 0usize;
            if let Some(ref srv) = *self.host_server.lock().await {
                disconnected = srv.disconnect_device(&id).await;
            }
            Ok(disconnected)
        })
    }

    pub fn mount_device(
        &self,
        device_id: &str,
        mount_opts_json: Option<&str>,
    ) -> Result<MountInfo> {
        let id = validate_device_id(device_id)?;
        let opts: MountOptionsInput = match mount_opts_json {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)?,
            _ => MountOptionsInput::default(),
        };

        self.runtime.block_on(async {
            #[cfg(target_os = "android")]
            {
                let existing_info = {
                    let mounts_guard = self.mounts.lock().await;
                    mounts_guard.get(&id).map(|m| match m {
                        ActiveMount::AndroidWebDavHub {
                            device_name,
                            peer_url,
                        } => (device_name.clone(), peer_url.clone()),
                    })
                };
                if let Some((device_name, peer_url)) = existing_info {
                    let hub_guard = self.webdav_hub.lock().await;
                    if let Some(ref hub) = *hub_guard {
                        if hub.is_active() {
                            if let Some(req) = opts.webdav_auth_required {
                                if req != hub.auth_required() {
                                    let pw = self.persist_webdav_auth_pref(req)?;
                                    hub.set_credentials(req, pw);
                                }
                            }
                            return Ok(webdav_hub_mount_info(
                                id.as_str(),
                                &device_name,
                                &peer_url,
                                hub.username().map(ToOwned::to_owned),
                                hub.password(),
                                true,
                            ));
                        }
                    }
                }
                if let Some(stale) = self.mounts.lock().await.remove(&id) {
                    let _ = stale.unmount().await;
                    self.detach_android_hub_peer(&id).await;
                }
            }

            #[cfg(not(target_os = "android"))]
            {
                if let Some(existing) = self.mounts.lock().await.get(&id) {
                    let info = existing.info(id.as_str());
                    if info.mounted {
                        return Ok(info);
                    }
                }
                if let Some(stale) = self.mounts.lock().await.remove(&id) {
                    let _ = stale.unmount().await;
                }
            }

            let dev = self
                .trust_store
                .get_device(&id)
                .await?
                .ok_or_else(|| CrodefError::UntrustedPeer(format!("unknown peer {id}")))?;
            if dev.revoked {
                return Err(CrodefError::UntrustedPeer(format!(
                    "peer '{}' ({}) is revoked",
                    dev.name, dev.id
                )));
            }

            let client = self.get_or_connect_client_async(&id).await?;
            let remote_client: Arc<dyn RemoteFsClient> = client;

            #[cfg(target_os = "android")]
            {
                self.attach_android_hub_mount(id, &dev.name, remote_client, opts)
                    .await
            }

            #[cfg(not(target_os = "android"))]
            {
                let active = mount_peer(remote_client, &dev.name, opts).await?;
                let info = active.info(id.as_str());
                self.mounts.lock().await.insert(id, active);
                Ok(info)
            }
        })
    }

    pub fn unmount_device(&self, device_id: &str) -> Result<bool> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let Some(mount) = self.mounts.lock().await.remove(&id) else {
                #[cfg(target_os = "android")]
                self.detach_android_hub_peer(&id).await;
                return Ok(false);
            };
            mount.unmount().await?;
            #[cfg(target_os = "android")]
            self.detach_android_hub_peer(&id).await;
            Ok(true)
        })
    }

    pub fn unmount_all(&self) -> Result<usize> {
        self.runtime.block_on(async {
            let drained: Vec<(DeviceId, ActiveMount)> = {
                let mut guard = self.mounts.lock().await;
                guard.drain().collect()
            };
            let count = drained.len();
            let mut first_err: Option<CrodefError> = None;
            for (dev_id, mount) in drained {
                if let Err(err) = mount.unmount().await {
                    tracing::warn!(
                        device_id = %dev_id,
                        error = %err,
                        "unmount failed during unmount_all"
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            #[cfg(target_os = "android")]
            if let Some(hub) = self.webdav_hub.lock().await.take() {
                if let Err(err) = hub.shutdown().await {
                    tracing::warn!(error = %err, "WebDAV hub shutdown failed during unmount_all");
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
            Ok(count)
        })
    }

    pub fn desktop_env_status(&self) -> DesktopEnvStatus {
        query_desktop_env_status()
    }

    pub fn rotate_webdav_password(&self) -> Result<WebDavHubInfo> {
        let new_pw = crodef_webdav::generate_webdav_password();
        let settings_snapshot = {
            let mut guard = self
                .settings
                .write()
                .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?;
            if guard.webdav_hub_port == 0 {
                guard.webdav_hub_port = default_webdav_hub_port();
            }
            guard.webdav_password = Some(new_pw);
            save_settings_atomic(&self.data_dir.join(SETTINGS_FILENAME), &guard)?;
            guard.clone()
        };

        #[cfg(target_os = "android")]
        {
            return self.runtime.block_on(async {
                let hub_guard = self.webdav_hub.lock().await;
                if let Some(ref hub) = *hub_guard {
                    if hub.is_active() {
                        let _ = hub.set_credentials(
                            settings_snapshot.webdav_auth_required,
                            settings_snapshot.webdav_password.clone(),
                        );
                    }
                }
                Ok(Self::build_webdav_hub_info(
                    hub_guard.as_ref(),
                    &settings_snapshot,
                ))
            });
        }

        #[cfg(not(target_os = "android"))]
        {
            Ok(Self::inactive_webdav_hub_info(&settings_snapshot))
        }
    }

    pub fn configure_mirror(&self, config_json: &str) -> Result<MirrorStatus> {
        let mut cfg: MirrorConfig = serde_json::from_str(config_json)?;
        let id = validate_device_id(&cfg.device_id)?;
        cfg.device_id = id.as_str().to_string();

        let device_name = self.runtime.block_on(async {
            if let Some(dev) = self.trust_store.get_device(&id).await? {
                if dev.revoked {
                    return Err(CrodefError::UntrustedPeer(format!(
                        "peer '{}' ({}) is revoked",
                        dev.name, dev.id
                    )));
                }
                Ok(dev.name)
            } else {
                Ok(id.as_str().to_string())
            }
        })?;

        self.mirror_registry.upsert_config_with_name(cfg, device_name)
    }

    pub fn remove_mirror(&self, device_id: &str, delete_local_files: bool) -> Result<bool> {
        let id = validate_device_id(device_id)?;
        self.cancel_mirror_sync(&id);

        let removed_cfg = self.mirror_registry.remove_config(id.as_str())?;
        let manifest_path = crodef_sync::manifest_path_for(&self.mirror_manifest_dir, id.as_str());

        if let Some(cfg) = removed_cfg {
            if delete_local_files {
                crodef_sync::clear_mirror_local_dir(&cfg.local_dir, &manifest_path)?;
            } else if manifest_path.exists() {
                let _ = std::fs::remove_file(&manifest_path);
            }
            Ok(true)
        } else {
            if manifest_path.exists() {
                let _ = std::fs::remove_file(&manifest_path);
            }
            Ok(false)
        }
    }

    pub fn sync_mirror_now(&self, device_id: &str) -> Result<MirrorStatus> {
        let id = validate_device_id(device_id)?;
        let cfg = self
            .mirror_registry
            .get_config(id.as_str())
            .ok_or_else(|| CrodefError::NotFound(format!("mirror for '{id}' is not configured")))?;

        self.runtime.block_on(async {
            let dev = self
                .trust_store
                .get_device(&id)
                .await?
                .ok_or_else(|| CrodefError::UntrustedPeer(format!("unknown peer {id}")))?;
            if dev.revoked {
                return Err(CrodefError::UntrustedPeer(format!(
                    "peer '{}' ({}) is revoked",
                    dev.name, dev.id
                )));
            }
            let _ = self.mirror_registry.set_device_name(id.as_str(), &dev.name);

            if !self.mirror_registry.try_begin_sync(id.as_str())? {
                return Err(CrodefError::AlreadyExists(format!(
                    "mirror sync already in progress for '{id}'"
                )));
            }

            struct SyncGuard<'a> {
                registry: &'a MirrorRegistry,
                cancels: &'a StdMutex<HashMap<DeviceId, oneshot::Sender<()>>>,
                id: &'a DeviceId,
                finished: bool,
            }
            impl Drop for SyncGuard<'_> {
                fn drop(&mut self) {
                    if let Ok(mut g) = self.cancels.lock() {
                        g.remove(self.id);
                    }
                    if !self.finished {
                        let _ = self.registry.set_syncing(self.id.as_str(), false);
                    }
                }
            }

            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            {
                let mut guard = self
                    .mirror_cancels
                    .lock()
                    .map_err(|_| CrodefError::Backend("mirror cancel lock poisoned".into()))?;
                guard.insert(id.clone(), cancel_tx);
            }

            let mut sync_guard = SyncGuard {
                registry: &self.mirror_registry,
                cancels: &self.mirror_cancels,
                id: &id,
                finished: false,
            };

            let sync_fut = async {
                let client = self.get_or_connect_client_async(&id).await?;
                client.invalidate_caches().await;
                let remote_client: Arc<dyn RemoteFsClient> = client;
                crodef_sync::sync_mirror(remote_client, &cfg, &self.mirror_manifest_dir).await
            };

            let outcome = tokio::select! {
                res = sync_fut => Some(res),
                _ = cancel_rx => None,
            };

            match outcome {
                Some(Ok(report)) => {
                    let status = self
                        .mirror_registry
                        .update_after_sync(id.as_str(), &report)?;
                    sync_guard.finished = true;
                    Ok(status)
                }
                Some(Err(err)) => {
                    let _ = self.mirror_registry.set_error(id.as_str(), err.to_string());
                    sync_guard.finished = true;
                    Err(err)
                }
                None => {
                    let _ = self.mirror_registry.set_syncing(id.as_str(), false);
                    sync_guard.finished = true;
                    Err(CrodefError::Disconnected(format!(
                        "mirror sync cancelled for '{id}'"
                    )))
                }
            }
        })
    }

    pub fn list_mirrors(&self) -> Result<Vec<MirrorStatus>> {
        Ok(self.mirror_registry.list_statuses())
    }

    fn cancel_mirror_sync(&self, id: &DeviceId) {
        if let Ok(mut guard) = self.mirror_cancels.lock() {
            if let Some(tx) = guard.remove(id) {
                let _ = tx.send(());
            }
        }
    }

    fn remove_mirror_metadata_only(&self, device_id: &str) -> Result<bool> {
        let removed = self.mirror_registry.remove_config(device_id)?.is_some();
        let manifest_path = crodef_sync::manifest_path_for(&self.mirror_manifest_dir, device_id);
        if manifest_path.exists() {
            let _ = std::fs::remove_file(&manifest_path);
        }
        Ok(removed)
    }

    fn inactive_webdav_hub_info(settings: &NodeSettings) -> WebDavHubInfo {
        let port = if settings.webdav_hub_port == 0 {
            default_webdav_hub_port()
        } else {
            settings.webdav_hub_port
        };
        WebDavHubInfo {
            active: false,
            url: format!("http://127.0.0.1:{port}/"),
            port,
            auth_required: settings.webdav_auth_required,
            username: if settings.webdav_auth_required {
                Some("crodef".to_string())
            } else {
                None
            },
            password: if settings.webdav_auth_required {
                settings.webdav_password.clone()
            } else {
                None
            },
            mounted_devices: Vec::new(),
        }
    }

    #[cfg(target_os = "android")]
    fn build_webdav_hub_info(
        hub: Option<&crodef_webdav::WebDavHub>,
        settings: &NodeSettings,
    ) -> WebDavHubInfo {
        if let Some(hub) = hub.filter(|h| h.is_active()) {
            return WebDavHubInfo {
                active: true,
                url: hub.url().to_string(),
                port: hub.port(),
                auth_required: hub.auth_required(),
                username: hub.username().map(ToOwned::to_owned),
                password: hub.password(),
                mounted_devices: hub.mounted_device_ids(),
            };
        }
        Self::inactive_webdav_hub_info(settings)
    }

    #[cfg(target_os = "android")]
    fn persist_webdav_auth_pref(&self, auth_required: bool) -> Result<Option<String>> {
        let mut guard = self
            .settings
            .write()
            .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?;
        let mut changed = false;
        if guard.webdav_auth_required != auth_required {
            guard.webdav_auth_required = auth_required;
            changed = true;
        }
        if guard
            .webdav_password
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
        {
            guard.webdav_password = Some(crodef_webdav::generate_webdav_password());
            changed = true;
        }
        if changed {
            save_settings_atomic(&self.data_dir.join(SETTINGS_FILENAME), &guard)?;
        }
        Ok(guard.webdav_password.clone())
    }

    #[cfg(target_os = "android")]
    async fn attach_android_hub_mount(
        &self,
        id: DeviceId,
        device_name: &str,
        remote_client: Arc<dyn RemoteFsClient>,
        opts: MountOptionsInput,
    ) -> Result<MountInfo> {
        let (hub_port, auth_required, persistent_pw) = {
            let mut s = self
                .settings
                .write()
                .map_err(|_| CrodefError::Backend("settings lock poisoned".into()))?;
            let mut changed = false;
            if s.webdav_hub_port == 0 {
                s.webdav_hub_port = default_webdav_hub_port();
                changed = true;
            }
            if let Some(req) = opts.webdav_auth_required {
                if s.webdav_auth_required != req {
                    s.webdav_auth_required = req;
                    changed = true;
                }
            }
            if let Some(ref pw) = opts.webdav_password {
                if !pw.is_empty() && s.webdav_password.as_deref() != Some(pw.as_str()) {
                    s.webdav_password = Some(pw.clone());
                    changed = true;
                }
            }
            if s.webdav_password.as_deref().map(str::is_empty).unwrap_or(true) {
                s.webdav_password = Some(crodef_webdav::generate_webdav_password());
                changed = true;
            }
            if changed {
                save_settings_atomic(&self.data_dir.join(SETTINGS_FILENAME), &s)?;
            }
            let target_port = opts
                .webdav_port
                .filter(|&p| p > 0)
                .unwrap_or(s.webdav_hub_port);
            (target_port, s.webdav_auth_required, s.webdav_password.clone())
        };

        let mut hub_guard = self.webdav_hub.lock().await;
        let need_start = match hub_guard.as_ref() {
            Some(h) => !h.is_active(),
            None => true,
        };
        if need_start {
            if let Some(old) = hub_guard.take() {
                let _ = old.shutdown().await;
            }
            let hub = crodef_webdav::start_webdav_hub(crodef_webdav::WebDavHubOptions {
                port: hub_port,
                auth_required,
                password: persistent_pw.clone(),
            })
            .await?;
            *hub_guard = Some(hub);
        } else if let Some(ref hub) = *hub_guard {
            if hub.auth_required() != auth_required || opts.webdav_password.is_some() {
                hub.set_credentials(auth_required, persistent_pw);
            }
        }

        let hub = hub_guard.as_ref().expect("webdav_hub initialized");
        let peer_mount = hub.attach_peer(id.as_str(), device_name, remote_client)?;
        let info = webdav_hub_mount_info(
            id.as_str(),
            &peer_mount.device_name,
            &peer_mount.peer_url,
            peer_mount.username.clone(),
            peer_mount.password.clone(),
            true,
        );
        self.mounts.lock().await.insert(
            id,
            ActiveMount::AndroidWebDavHub {
                device_name: peer_mount.device_name,
                peer_url: peer_mount.peer_url,
            },
        );
        Ok(info)
    }

    #[cfg(target_os = "android")]
    async fn detach_android_hub_peer(&self, id: &DeviceId) {
        let mut hub_guard = self.webdav_hub.lock().await;
        let should_shutdown = if let Some(ref hub) = *hub_guard {
            hub.detach_peer(id.as_str());
            hub.peer_count() == 0
        } else {
            false
        };
        if should_shutdown {
            if let Some(hub) = hub_guard.take() {
                let _ = hub.shutdown().await;
            }
        }
    }

    pub fn client_stat(&self, device_id: &str, vpath: &str) -> Result<VfsMetadata> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            client.stat(vpath).await
        })
    }

    pub fn client_readdir(&self, device_id: &str, vpath: &str) -> Result<Vec<VfsDirEntry>> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            client.readdir(vpath).await
        })
    }

    pub fn client_read_at(
        &self,
        device_id: &str,
        vpath: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let id = validate_device_id(device_id)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let target_len = len.min(MAX_FFI_READ_BYTES);
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            let mut out = Vec::with_capacity(target_len.min(256 * 1024));
            let mut cur_off = offset;
            while out.len() < target_len {
                let ask = (target_len - out.len()).min(u32::MAX as usize) as u32;
                let chunk = client.read_at(vpath, cur_off, ask).await?;
                if chunk.is_empty() {
                    break;
                }
                cur_off = cur_off.saturating_add(chunk.len() as u64);
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        })
    }

    pub fn client_write_at(
        &self,
        device_id: &str,
        vpath: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<usize> {
        let id = validate_device_id(device_id)?;
        if data.len() > MAX_FFI_WRITE_BYTES {
            return Err(CrodefError::InvalidInput(format!(
                "write length {} exceeds single-call FFI cap {MAX_FFI_WRITE_BYTES}",
                data.len()
            )));
        }
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            if data.is_empty() {
                let _ = client.write_at(vpath, offset, data).await?;
                return Ok(0);
            }
            let mut written = 0usize;
            while written < data.len() {
                let n = client
                    .write_at(vpath, offset.saturating_add(written as u64), &data[written..])
                    .await? as usize;
                if n == 0 {
                    return Err(CrodefError::Io(std::io::Error::other(
                        "remote write_at wrote 0 bytes",
                    )));
                }
                written += n;
            }
            Ok(written)
        })
    }

    pub fn client_create(&self, device_id: &str, vpath: &str, is_dir: bool) -> Result<()> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            if is_dir {
                client.mkdir(vpath, 0o755).await
            } else {
                client.create(vpath, 0o644, true).await
            }
        })
    }

    pub fn client_mkdir(&self, device_id: &str, vpath: &str) -> Result<()> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            client.mkdir(vpath, 0o755).await
        })
    }

    pub fn client_rename(
        &self,
        device_id: &str,
        old_vpath: &str,
        new_vpath: &str,
    ) -> Result<()> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            client.rename(old_vpath, new_vpath).await
        })
    }

    pub fn client_delete(&self, device_id: &str, vpath: &str, recursive: bool) -> Result<()> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            remove_remote_path(&client, vpath, recursive).await
        })
    }

    pub fn client_truncate(&self, device_id: &str, vpath: &str, new_size: u64) -> Result<()> {
        let id = validate_device_id(device_id)?;
        self.runtime.block_on(async {
            let client = self.get_or_connect_client_async(&id).await?;
            client.truncate(vpath, new_size).await
        })
    }

    async fn get_or_connect_client_async(&self, id: &DeviceId) -> Result<Arc<CrodefSftpClient>> {
        let dev = self
            .trust_store
            .get_device(id)
            .await?
            .ok_or_else(|| CrodefError::UntrustedPeer(format!("unknown peer {id}")))?;
        if dev.revoked {
            if let Some(old) = self.clients.lock().await.remove(id) {
                old.close().await;
            }
            return Err(CrodefError::UntrustedPeer(format!(
                "peer '{}' ({}) is revoked",
                dev.name, dev.id
            )));
        }

        let candidate_addrs = self.resolve_peer_socket_addrs(&dev)?;

        if let Some(existing) = self.clients.lock().await.get(id).cloned() {
            if existing.state() != ConnectionState::Disconnected {
                if !candidate_addrs.is_empty() {
                    existing.update_addrs(candidate_addrs).await;
                }
                return Ok(existing);
            }
        }

        if candidate_addrs.is_empty() {
            return Err(CrodefError::Network(format!(
                "no known IP addresses for peer '{}' ({})",
                dev.name, dev.id
            )));
        }

        let cfg = CrodefClientConfig::from_identity(
            dev.id.clone(),
            candidate_addrs,
            &self.identity,
            self.trust_store.clone(),
        );
        let client = Arc::new(CrodefSftpClient::connect(cfg).await?);

        let mut guard = self.clients.lock().await;
        if let Some(existing) = guard.get(id) {
            if existing.state() != ConnectionState::Disconnected {
                let res = existing.clone();
                drop(guard);
                client.close().await;
                return Ok(res);
            }
        }
        guard.insert(id.clone(), client.clone());
        Ok(client)
    }

    fn resolve_peer_socket_addrs(&self, dev: &TrustedDevice) -> Result<Vec<SocketAddr>> {
        let mut out = Vec::new();
        if let Some(discovered) = self.discovery.registry().get_peer(&dev.id) {
            for ip in discovered.addrs {
                let sa = SocketAddr::new(ip, discovered.sftp_port);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }

        let fallback_port = self
            .settings
            .read()
            .ok()
            .and_then(|s| s.peer_sftp_ports.get(dev.id.as_str()).copied())
            .unwrap_or(DEFAULT_SFTP_PORT);
        for ip in &dev.last_addrs {
            let sa = SocketAddr::new(*ip, fallback_port);
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
        Ok(out)
    }
}

struct NodeSasHandler {
    session_id: String,
    pending_sas: Arc<StdMutex<HashMap<String, PendingSasEntry>>>,
    prompt_notify: Arc<Notify>,
}

#[async_trait::async_trait]
impl SasApprovalHandler for NodeSasHandler {
    async fn confirm_sas(&self, prompt: SasPrompt) -> bool {
        let (tx, rx) = oneshot::channel::<bool>();
        let role_str = match prompt.role {
            SasRole::Initiator => "initiator",
            SasRole::Responder => "responder",
        };
        let info = PendingSasInfo {
            session_id: self.session_id.clone(),
            sas_code: prompt.sas_code,
            peer_device_id: prompt.peer_device_id,
            peer_name: prompt.peer_name,
            peer_os: prompt.peer_os,
            peer_fingerprint: prompt.peer_fingerprint,
            role: role_str.to_string(),
        };

        {
            let Ok(mut guard) = self.pending_sas.lock() else {
                return false;
            };
            guard.insert(
                self.session_id.clone(),
                PendingSasEntry {
                    info,
                    decision_tx: Some(tx),
                },
            );
        }
        self.prompt_notify.notify_waiters();

        let approved = tokio::time::timeout(Duration::from_secs(PAIRING_TTL_SECS), rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(false);

        if let Ok(mut guard) = self.pending_sas.lock() {
            guard.remove(&self.session_id);
        }
        approved
    }
}

fn remove_remote_path<'a>(
    client: &'a CrodefSftpClient,
    path: &'a str,
    recursive: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let meta = client.stat(path).await?;
        match meta.kind {
            VfsNodeKind::Directory => {
                if recursive {
                    let entries = client.readdir(path).await?;
                    for entry in entries {
                        let child = crodef_client::join_client_path(path, &entry.name);
                        remove_remote_path(client, &child, true).await?;
                    }
                }
                client.rmdir(path).await
            }
            VfsNodeKind::File | VfsNodeKind::Symlink => client.unlink(path).await,
        }
    })
}

fn validate_device_id(raw: &str) -> Result<DeviceId> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CrodefError::InvalidInput("device_id must not be empty".into()));
    }
    Ok(DeviceId::new(trimmed))
}

fn validate_device_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || name.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "device name must be non-empty and must not contain NUL bytes".into(),
        ));
    }
    Ok(())
}

fn resolve_data_dir(explicit: Option<&str>) -> Result<PathBuf> {
    let path = match explicit {
        Some(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
        _ => dirs::config_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("crodef"),
    };
    Ok(path)
}

fn load_or_generate_identity(data_dir: &Path) -> Result<DeviceIdentity> {
    let key_path = data_dir.join(DEFAULT_IDENTITY_FILENAME);
    if key_path.exists() {
        return DeviceIdentity::load_from_file(&key_path);
    }
    let json_path = data_dir.join("identity.json");
    if json_path.exists() {
        let id = DeviceIdentity::load_from_file(&json_path)?;
        id.save_to_file(&key_path)?;
        return Ok(id);
    }
    DeviceIdentity::load_or_generate(&key_path)
}

fn save_settings_atomic(path: &Path, settings: &NodeSettings) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".{SETTINGS_FILENAME}.tmp"));
    let json = serde_json::to_vec_pretty(settings)?;
    std::fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn parse_access_level(raw: &str) -> Result<AccessLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(AccessLevel::None),
        "ro" | "read" | "read-only" | "read_only" | "readonly" => Ok(AccessLevel::ReadOnly),
        "rw" | "write" | "read-write" | "read_write" | "readwrite" => Ok(AccessLevel::ReadWrite),
        other => Err(CrodefError::InvalidInput(format!(
            "invalid access level '{other}'; expected none | read_only | read_write"
        ))),
    }
}

fn detect_os() -> OsType {
    if cfg!(target_os = "linux") {
        OsType::Linux
    } else if cfg!(target_os = "windows") {
        OsType::Windows
    } else if cfg!(target_os = "macos") {
        OsType::MacOs
    } else if cfg!(target_os = "android") {
        OsType::Android
    } else {
        OsType::Unknown
    }
}

fn default_device_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("COMPUTERNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "crodef-node".to_string())
}

fn resolve_advertise_ip(explicit: Option<IpAddr>, bind_ip: IpAddr) -> IpAddr {
    if let Some(ip) = explicit {
        return ip;
    }
    if !bind_ip.is_unspecified() {
        return bind_ip;
    }
    detect_lan_ipv4().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn detect_lan_ipv4() -> Option<IpAddr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // UDP connect asks the OS routing table for the default outbound interface without sending packets.
    sock.connect((Ipv4Addr::new(192, 0, 2, 1), 80)).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        None
    } else {
        Some(ip)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
