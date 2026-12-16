use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crodef_crypto::{
    DeviceIdentity, FileTrustStore, DEFAULT_IDENTITY_FILENAME, DEFAULT_TRUST_STORE_FILENAME,
};
use crodef_types::{
    AccessLevel, CrodefError, DeviceId, OsType, Result, TrustStoreBackend, TrustedDevice,
    DEFAULT_PAIRING_PORT, DEFAULT_SFTP_PORT,
};
use crodef_vfs::{ShareRegistry, VirtualFs, DEFAULT_SHARES_FILENAME};
use serde::{Deserialize, Serialize};

pub const DEFAULT_SETTINGS_FILENAME: &str = "settings.json";

/// Persistent CLI daemon & peer endpoint configuration stored in `settings.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliSettings {
    pub device_name: String,
    pub os: OsType,
    pub bind_ip: String,
    pub sftp_port: u16,
    pub pair_port: u16,
    /// Optional remembered SFTP ports keyed by `DeviceId` string (for non-default peer ports).
    #[serde(default)]
    pub peer_sftp_ports: BTreeMap<String, u16>,
}

impl Default for CliSettings {
    fn default() -> Self {
        Self {
            device_name: default_device_name(),
            os: detect_os(),
            bind_ip: "0.0.0.0".to_string(),
            sftp_port: DEFAULT_SFTP_PORT,
            pair_port: DEFAULT_PAIRING_PORT,
            peer_sftp_ports: BTreeMap::new(),
        }
    }
}

impl CliSettings {
    pub fn sftp_bind_addr(&self) -> Result<SocketAddr> {
        let ip: IpAddr = self.bind_ip.parse().map_err(|e| {
            CrodefError::InvalidInput(format!("invalid bind_ip '{}': {e}", self.bind_ip))
        })?;
        Ok(SocketAddr::new(ip, self.sftp_port))
    }

    pub fn pair_bind_addr(&self) -> Result<SocketAddr> {
        let ip: IpAddr = self.bind_ip.parse().map_err(|e| {
            CrodefError::InvalidInput(format!("invalid bind_ip '{}': {e}", self.bind_ip))
        })?;
        Ok(SocketAddr::new(ip, self.pair_port))
    }
}

/// Loaded local Crodef node state rooted at `config_dir`.
pub struct CliState {
    pub config_dir: PathBuf,
    pub settings: CliSettings,
    pub identity: DeviceIdentity,
    pub trust_store: Arc<FileTrustStore>,
    pub share_registry: Arc<ShareRegistry>,
    pub vfs: Arc<VirtualFs>,
}

impl CliState {
    /// Initializes a config directory (creating identity, trust store, shares file, and settings).
    pub async fn init(
        config_dir: PathBuf,
        device_name: Option<String>,
        sftp_port: Option<u16>,
        pair_port: Option<u16>,
        bind_ip: Option<String>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&config_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700));
        }

        let settings_path = config_dir.join(DEFAULT_SETTINGS_FILENAME);
        let mut settings = if settings_path.exists() {
            let raw = std::fs::read(&settings_path)?;
            serde_json::from_slice::<CliSettings>(&raw)?
        } else {
            CliSettings::default()
        };

        if let Some(name) = device_name {
            settings.device_name = name;
        }
        if let Some(p) = sftp_port {
            settings.sftp_port = p;
        }
        if let Some(p) = pair_port {
            settings.pair_port = p;
        }
        if let Some(ip) = bind_ip {
            let _: IpAddr = ip.parse().map_err(|e| {
                CrodefError::InvalidInput(format!("invalid bind IP '{ip}': {e}"))
            })?;
            settings.bind_ip = ip;
        }
        save_settings(&settings_path, &settings)?;

        let identity =
            DeviceIdentity::load_or_generate(config_dir.join(DEFAULT_IDENTITY_FILENAME))?;
        let trust_store =
            Arc::new(FileTrustStore::open(config_dir.join(DEFAULT_TRUST_STORE_FILENAME))?);
        let share_registry =
            Arc::new(ShareRegistry::open(config_dir.join(DEFAULT_SHARES_FILENAME))?);
        let vfs = Arc::new(VirtualFs::with_trust_store(
            share_registry.clone(),
            trust_store.clone(),
        ));

        Ok(Self {
            config_dir,
            settings,
            identity,
            trust_store,
            share_registry,
            vfs,
        })
    }

    /// Loads an existing config directory (failing cleanly if `crodef init` hasn't been run yet).
    pub async fn load(config_dir: PathBuf) -> Result<Self> {
        let id_path = config_dir.join(DEFAULT_IDENTITY_FILENAME);
        if !id_path.exists() {
            return Err(CrodefError::NotFound(format!(
                "Crodef is not initialized at '{}'; run `crodef init` first",
                config_dir.display()
            )));
        }
        let identity = DeviceIdentity::load_from_file(&id_path)?;

        let settings_path = config_dir.join(DEFAULT_SETTINGS_FILENAME);
        let settings = if settings_path.exists() {
            let raw = std::fs::read(&settings_path)?;
            serde_json::from_slice::<CliSettings>(&raw)?
        } else {
            CliSettings::default()
        };

        let trust_store =
            Arc::new(FileTrustStore::open(config_dir.join(DEFAULT_TRUST_STORE_FILENAME))?);
        let share_registry =
            Arc::new(ShareRegistry::open(config_dir.join(DEFAULT_SHARES_FILENAME))?);
        let vfs = Arc::new(VirtualFs::with_trust_store(
            share_registry.clone(),
            trust_store.clone(),
        ));

        Ok(Self {
            config_dir,
            settings,
            identity,
            trust_store,
            share_registry,
            vfs,
        })
    }

    pub fn save_settings(&self) -> Result<()> {
        save_settings(&self.config_dir.join(DEFAULT_SETTINGS_FILENAME), &self.settings)
    }

    /// Re-reads `settings.json` from disk and replaces `self.settings` in-place.
    pub fn reload_settings(&mut self) -> Result<()> {
        let settings_path = self.config_dir.join(DEFAULT_SETTINGS_FILENAME);
        let settings = if settings_path.exists() {
            let raw = std::fs::read(&settings_path)?;
            serde_json::from_slice::<CliSettings>(&raw)?
        } else {
            CliSettings::default()
        };
        self.settings = settings;
        Ok(())
    }

    /// Resolves a peer by exact `DeviceId`, unique `DeviceId` prefix, or case-insensitive name.
    pub async fn resolve_trusted_peer(&self, query: &str) -> Result<TrustedDevice> {
        let q = query.trim();
        if q.is_empty() {
            return Err(CrodefError::InvalidInput("peer query cannot be empty".into()));
        }
        let devices = self.trust_store.list_devices().await?;
        if let Some(exact) = devices.iter().find(|d| d.id.as_str() == q) {
            return Ok(exact.clone());
        }
        let prefix_matches: Vec<&TrustedDevice> = devices
            .iter()
            .filter(|d| d.id.as_str().starts_with(q))
            .collect();
        if prefix_matches.len() == 1 {
            return Ok(prefix_matches[0].clone());
        } else if prefix_matches.len() > 1 {
            return Err(CrodefError::InvalidInput(format!(
                "ambiguous peer ID prefix '{q}'"
            )));
        }

        let name_matches: Vec<&TrustedDevice> = devices
            .iter()
            .filter(|d| d.name.eq_ignore_ascii_case(q))
            .collect();
        if name_matches.len() == 1 {
            return Ok(name_matches[0].clone());
        } else if name_matches.len() > 1 {
            return Err(CrodefError::InvalidInput(format!(
                "multiple peers share name '{q}'; specify DeviceId instead"
            )));
        }

        Err(CrodefError::UntrustedPeer(format!(
            "no trusted device matching '{q}'"
        )))
    }

    /// Resolves candidate SFTP `SocketAddr`s for a paired peer.
    pub fn peer_sftp_addrs(
        &self,
        peer: &TrustedDevice,
        addr_override: Option<SocketAddr>,
    ) -> Result<Vec<SocketAddr>> {
        if let Some(addr) = addr_override {
            return Ok(vec![addr]);
        }
        let port = self
            .settings
            .peer_sftp_ports
            .get(peer.id.as_str())
            .copied()
            .unwrap_or(DEFAULT_SFTP_PORT);
        let addrs: Vec<SocketAddr> = peer
            .last_addrs
            .iter()
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        if addrs.is_empty() {
            return Err(CrodefError::Network(format!(
                "no known IP addresses for peer '{}' ({}); pass --addr <IP:PORT>",
                peer.name, peer.id
            )));
        }
        Ok(addrs)
    }
}

pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("crodef")
}

pub fn detect_os() -> OsType {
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

pub fn default_device_name() -> String {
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

pub fn parse_access_level(raw: &str) -> Result<AccessLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(AccessLevel::None),
        "ro" | "read" | "read-only" | "read_only" | "readonly" => Ok(AccessLevel::ReadOnly),
        "rw" | "write" | "read-write" | "read_write" | "readwrite" => Ok(AccessLevel::ReadWrite),
        other => Err(CrodefError::InvalidInput(format!(
            "invalid access level '{other}'; expected none | ro | rw"
        ))),
    }
}

fn save_settings(path: &Path, settings: &CliSettings) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(settings)?;
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Parses `ID@IP:PORT` manual peer specification for `discover --manual`.
pub fn parse_manual_peer_spec(spec: &str) -> Result<(DeviceId, SocketAddr)> {
    let (id_part, addr_part) = spec.split_once('@').ok_or_else(|| {
        CrodefError::InvalidInput(format!(
            "invalid manual peer '{spec}'; expected <DEVICE_ID>@<IP:PORT>"
        ))
    })?;
    if id_part.trim().is_empty() {
        return Err(CrodefError::InvalidInput(
            "manual peer DEVICE_ID cannot be empty".into(),
        ));
    }
    let addr: SocketAddr = addr_part.parse().map_err(|e| {
        CrodefError::InvalidInput(format!("invalid manual peer address '{addr_part}': {e}"))
    })?;
    Ok((DeviceId::new(id_part.trim()), addr))
}
