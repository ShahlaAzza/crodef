use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crodef_types::{
    CrodefError, DeviceId, DiscoveredPeer, OsType, Result, MDNS_SERVICE_TYPE, PROTOCOL_VERSION,
};
use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

/// Events emitted by [`PeerRegistry`] when peers are discovered, updated, or lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    PeerUpserted(DiscoveredPeer),
    PeerRemoved(DeviceId),
}

/// Parameters describing this local device's `_crodef._tcp.local.` mDNS advertisement.
#[derive(Debug, Clone)]
pub struct LocalServiceAnnouncement {
    pub device_id: DeviceId,
    pub name: String,
    pub os: OsType,
    pub protocol_version: u16,
    pub sftp_port: u16,
    pub pair_port: Option<u16>,
    pub explicit_addrs: Vec<IpAddr>,
}

impl LocalServiceAnnouncement {
    pub fn new(
        device_id: DeviceId,
        name: impl Into<String>,
        os: OsType,
        sftp_port: u16,
    ) -> Self {
        Self {
            device_id,
            name: name.into(),
            os,
            protocol_version: PROTOCOL_VERSION,
            sftp_port,
            pair_port: None,
            explicit_addrs: Vec::new(),
        }
    }
}

/// Builds the compact RFC 6763 instance name `<SanitizedName>-<First8OfDeviceId>` (<= 63 bytes).
pub fn build_instance_name(device_name: &str, device_id: &DeviceId) -> String {
    let suffix: String = device_id.as_str().chars().take(8).collect();
    let suffix = if suffix.is_empty() {
        "00000000".to_string()
    } else {
        suffix
    };

    let clean_name: String = device_name
        .chars()
        .map(|c| {
            if c.is_control() || c == '.' || c == '\\' {
                '_'
            } else {
                c
            }
        })
        .collect();
    let clean_name = clean_name.trim();
    let clean_name = if clean_name.is_empty() {
        "CrodefDevice"
    } else {
        clean_name
    };

    let max_prefix_bytes = 63usize.saturating_sub(suffix.len() + 1);
    let truncated = truncate_utf8_bytes(clean_name, max_prefix_bytes);
    format!("{truncated}-{suffix}")
}

fn build_mdns_hostname(device_name: &str, device_id: &DeviceId) -> String {
    let suffix: String = device_id
        .as_str()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let suffix = if suffix.is_empty() {
        "00000000".to_string()
    } else {
        suffix
    };
    let clean_host: String = device_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let clean_host = clean_host.trim_matches('-');
    let clean_host = if clean_host.is_empty() {
        "crodef"
    } else {
        clean_host
    };
    let prefix = truncate_utf8_bytes(clean_host, 63usize.saturating_sub(suffix.len() + 1));
    format!("{prefix}-{suffix}.local.")
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Builds a `mdns-sd` [`ServiceInfo`] matching `docs/PROTOCOL.md` §3 TXT record schema.
pub fn build_service_info(ann: &LocalServiceAnnouncement) -> Result<ServiceInfo> {
    let instance_name = build_instance_name(&ann.name, &ann.device_id);
    let host_name = build_mdns_hostname(&ann.name, &ann.device_id);
    let display_name = truncate_utf8_bytes(&ann.name, 64).to_string();
    let ver = ann.protocol_version.to_string();
    let sftp_port = ann.sftp_port.to_string();
    let pair_port = ann.pair_port.unwrap_or(0).to_string();

    let props = [
        ("id", ann.device_id.as_str()),
        ("name", display_name.as_str()),
        ("os", ann.os.as_str()),
        ("ver", ver.as_str()),
        ("sftp_port", sftp_port.as_str()),
        ("pair_port", pair_port.as_str()),
    ];

    let ip_str = if ann.explicit_addrs.is_empty() {
        String::new()
    } else {
        ann.explicit_addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };

    let mut info = ServiceInfo::new(
        MDNS_SERVICE_TYPE,
        &instance_name,
        &host_name,
        ip_str.as_str(),
        ann.sftp_port,
        &props[..],
    )
    .map_err(|e| CrodefError::Network(format!("invalid mDNS ServiceInfo: {e}")))?;

    if ann.explicit_addrs.is_empty() {
        info = info.enable_addr_auto();
    }
    Ok(info)
}

/// Parses a resolved mDNS service into a `DiscoveredPeer` using mandatory Crodef TXT keys.
pub fn parse_resolved_service(resolved: &ResolvedService, now_unix: u64) -> Option<DiscoveredPeer> {
    let id_str = resolved.get_property_val_str("id")?.trim();
    if id_str.is_empty() {
        return None;
    }
    let device_id = DeviceId::new(id_str);
    let name = resolved
        .get_property_val_str("name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| mdns_sd::instance_name_unescaped(&resolved.fullname));
    let os = resolved
        .get_property_val_str("os")
        .and_then(|s| OsType::from_str(s).ok())
        .unwrap_or(OsType::Unknown);
    let protocol_version = resolved
        .get_property_val_str("ver")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(PROTOCOL_VERSION);
    let sftp_port = resolved
        .get_property_val_str("sftp_port")
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or_else(|| resolved.get_port());
    if sftp_port == 0 {
        return None;
    }
    let pair_port = resolved
        .get_property_val_str("pair_port")
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);

    let mut addrs: Vec<IpAddr> = resolved
        .get_addresses()
        .iter()
        .map(|scoped| scoped.to_ip_addr())
        .collect();
    sort_and_dedup_ips(&mut addrs);

    Some(DiscoveredPeer {
        device_id,
        name,
        os,
        protocol_version,
        addrs,
        sftp_port,
        pair_port,
        discovered_at_unix: now_unix,
    })
}

fn sort_and_dedup_ips(addrs: &mut Vec<IpAddr>) {
    let mut v4: BTreeSet<IpAddr> = BTreeSet::new();
    let mut v6: BTreeSet<IpAddr> = BTreeSet::new();
    for ip in addrs.drain(..) {
        match ip {
            IpAddr::V4(_) => {
                v4.insert(ip);
            }
            IpAddr::V6(_) => {
                v6.insert(ip);
            }
        }
    }
    addrs.extend(v4);
    addrs.extend(v6);
}

#[derive(Default)]
struct PeerSources {
    mdns: Option<DiscoveredPeer>,
    external: Option<DiscoveredPeer>,
    manual: Option<DiscoveredPeer>,
}

impl PeerSources {
    fn is_empty(&self) -> bool {
        self.mdns.is_none() && self.external.is_none() && self.manual.is_none()
    }

    fn merge(&self) -> Option<DiscoveredPeer> {
        let primary = self
            .mdns
            .as_ref()
            .or(self.external.as_ref())
            .or(self.manual.as_ref())?
            .clone();

        let mut addrs = Vec::new();
        for src in [&self.mdns, &self.external, &self.manual] {
            if let Some(peer) = src {
                addrs.extend(peer.addrs.iter().copied());
            }
        }
        sort_and_dedup_ips(&mut addrs);

        let pair_port = self
            .mdns
            .as_ref()
            .and_then(|p| p.pair_port)
            .or_else(|| self.external.as_ref().and_then(|p| p.pair_port))
            .or_else(|| self.manual.as_ref().and_then(|p| p.pair_port));

        let discovered_at_unix = [&self.mdns, &self.external, &self.manual]
            .into_iter()
            .flatten()
            .map(|p| p.discovered_at_unix)
            .max()
            .unwrap_or(primary.discovered_at_unix);

        Some(DiscoveredPeer {
            device_id: primary.device_id,
            name: primary.name,
            os: primary.os,
            protocol_version: primary.protocol_version,
            addrs,
            sftp_port: primary.sftp_port,
            pair_port,
            discovered_at_unix,
        })
    }
}

#[derive(Default)]
struct RegistryInner {
    peers: HashMap<DeviceId, PeerSources>,
    fullname_index: HashMap<String, DeviceId>,
}

/// Thread-safe peer discovery registry merging mDNS, manual `IP:Port`, and external (e.g. Android `NsdManager`) peers.
pub struct PeerRegistry {
    local_device_id: Option<DeviceId>,
    inner: RwLock<RegistryInner>,
    events_tx: broadcast::Sender<DiscoveryEvent>,
}

impl PeerRegistry {
    pub fn new(local_device_id: Option<DeviceId>) -> Self {
        let (events_tx, _) = broadcast::channel(128);
        Self {
            local_device_id,
            inner: RwLock::new(RegistryInner::default()),
            events_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DiscoveryEvent> {
        self.events_tx.subscribe()
    }

    /// Inserts or updates a peer discovered over mDNS.
    pub fn upsert_mdns_peer(&self, fullname: impl Into<String>, peer: DiscoveredPeer) {
        if self
            .local_device_id
            .as_ref()
            .is_some_and(|local| local == &peer.device_id)
        {
            return;
        }
        let fullname = fullname.into();
        let merged = {
            let mut guard = self.inner.write().expect("peer registry poisoned");
            guard.fullname_index.insert(fullname, peer.device_id.clone());
            let entry = guard.peers.entry(peer.device_id.clone()).or_default();
            entry.mdns = Some(peer);
            entry.merge()
        };
        if let Some(p) = merged {
            let _ = self.events_tx.send(DiscoveryEvent::PeerUpserted(p));
        }
    }

    /// Removes an mDNS-discovered peer by service `fullname`, preserving any manual/external entries.
    pub fn remove_mdns_by_fullname(&self, fullname: &str) {
        let event = {
            let mut guard = self.inner.write().expect("peer registry poisoned");
            let Some(device_id) = guard.fullname_index.remove(fullname) else {
                return;
            };
            if let Some(entry) = guard.peers.get_mut(&device_id) {
                entry.mdns = None;
                if entry.is_empty() {
                    guard.peers.remove(&device_id);
                    Some(DiscoveryEvent::PeerRemoved(device_id))
                } else {
                    entry.merge().map(DiscoveryEvent::PeerUpserted)
                }
            } else {
                None
            }
        };
        if let Some(ev) = event {
            let _ = self.events_tx.send(ev);
        }
    }

    /// Injects an externally discovered peer (e.g. from Android `NsdManager` via JNI).
    pub fn inject_external_peer(&self, peer: DiscoveredPeer) {
        if self
            .local_device_id
            .as_ref()
            .is_some_and(|local| local == &peer.device_id)
        {
            return;
        }
        let merged = {
            let mut guard = self.inner.write().expect("peer registry poisoned");
            let entry = guard.peers.entry(peer.device_id.clone()).or_default();
            entry.external = Some(peer);
            entry.merge()
        };
        if let Some(p) = merged {
            let _ = self.events_tx.send(DiscoveryEvent::PeerUpserted(p));
        }
    }

    /// Removes an external peer entry (e.g., Android `NsdManager` service lost).
    pub fn remove_external_peer(&self, device_id: &DeviceId) -> bool {
        let mut removed_completely = false;
        let event = {
            let mut guard = self.inner.write().expect("peer registry poisoned");
            let Some(entry) = guard.peers.get_mut(device_id) else {
                return false;
            };
            if entry.external.take().is_none() {
                return false;
            }
            if entry.is_empty() {
                guard.peers.remove(device_id);
                removed_completely = true;
                Some(DiscoveryEvent::PeerRemoved(device_id.clone()))
            } else {
                entry.merge().map(DiscoveryEvent::PeerUpserted)
            }
        };
        if let Some(ev) = event {
            let _ = self.events_tx.send(ev);
        }
        removed_completely
    }

    /// Adds or merges a manually configured `IP:Port` peer.
    pub fn add_manual_peer(&self, peer: DiscoveredPeer) {
        if self
            .local_device_id
            .as_ref()
            .is_some_and(|local| local == &peer.device_id)
        {
            return;
        }
        let merged = {
            let mut guard = self.inner.write().expect("peer registry poisoned");
            let entry = guard.peers.entry(peer.device_id.clone()).or_default();
            if let Some(existing) = &mut entry.manual {
                let mut combined_addrs = existing.addrs.clone();
                combined_addrs.extend(peer.addrs);
                sort_and_dedup_ips(&mut combined_addrs);
                existing.addrs = combined_addrs;
                existing.sftp_port = peer.sftp_port;
                existing.pair_port = peer.pair_port.or(existing.pair_port);
                existing.name = peer.name;
                existing.os = peer.os;
                existing.discovered_at_unix = peer.discovered_at_unix;
            } else {
                entry.manual = Some(peer);
            }
            entry.merge()
        };
        if let Some(p) = merged {
            let _ = self.events_tx.send(DiscoveryEvent::PeerUpserted(p));
        }
    }

    /// Convenience helper for adding a manual `IP:Port` endpoint for a known `DeviceId`.
    pub fn add_manual_addr(
        &self,
        device_id: DeviceId,
        name: impl Into<String>,
        os: OsType,
        addr: SocketAddr,
        pair_port: Option<u16>,
    ) {
        self.add_manual_peer(DiscoveredPeer {
            device_id,
            name: name.into(),
            os,
            protocol_version: PROTOCOL_VERSION,
            addrs: vec![addr.ip()],
            sftp_port: addr.port(),
            pair_port,
            discovered_at_unix: now_unix(),
        });
    }

    /// Removes a manually added peer entry.
    pub fn remove_manual_peer(&self, device_id: &DeviceId) -> bool {
        let mut removed = false;
        let event = {
            let mut guard = self.inner.write().expect("peer registry poisoned");
            let Some(entry) = guard.peers.get_mut(device_id) else {
                return false;
            };
            if entry.manual.take().is_none() {
                return false;
            }
            if entry.is_empty() {
                guard.peers.remove(device_id);
                removed = true;
                Some(DiscoveryEvent::PeerRemoved(device_id.clone()))
            } else {
                entry.merge().map(DiscoveryEvent::PeerUpserted)
            }
        };
        if let Some(ev) = event {
            let _ = self.events_tx.send(ev);
        }
        removed
    }

    pub fn get_peer(&self, device_id: &DeviceId) -> Option<DiscoveredPeer> {
        let guard = self.inner.read().expect("peer registry poisoned");
        guard.peers.get(device_id).and_then(PeerSources::merge)
    }

    pub fn list_peers(&self) -> Vec<DiscoveredPeer> {
        let guard = self.inner.read().expect("peer registry poisoned");
        let mut peers: Vec<DiscoveredPeer> =
            guard.peers.values().filter_map(PeerSources::merge).collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.device_id.cmp(&b.device_id)));
        peers
    }
}

/// Manages mDNS `_crodef._tcp.local.` broadcasting and browsing alongside [`PeerRegistry`].
pub struct MdnsDiscoveryService {
    daemon: Option<ServiceDaemon>,
    announcement: RwLock<LocalServiceAnnouncement>,
    registered_fullname: RwLock<Option<String>>,
    registry: Arc<PeerRegistry>,
    browse_task: RwLock<Option<tokio::task::JoinHandle<()>>>,
}

impl MdnsDiscoveryService {
    /// Starts mDNS registration + browsing (or registry-only mode when `enable_mdns == false`).
    pub fn start(announcement: LocalServiceAnnouncement, enable_mdns: bool) -> Result<Self> {
        let registry = Arc::new(PeerRegistry::new(Some(announcement.device_id.clone())));
        if !enable_mdns {
            return Ok(Self {
                daemon: None,
                announcement: RwLock::new(announcement),
                registered_fullname: RwLock::new(None),
                registry,
                browse_task: RwLock::new(None),
            });
        }

        let daemon = ServiceDaemon::new()
            .map_err(|e| CrodefError::Network(format!("failed to start mDNS daemon: {e}")))?;

        let service_info = build_service_info(&announcement)?;
        let fullname = service_info.get_fullname().to_string();
        daemon
            .register(service_info)
            .map_err(|e| CrodefError::Network(format!("failed to register mDNS service: {e}")))?;

        let rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| CrodefError::Network(format!("failed to browse mDNS service: {e}")))?;

        let reg_clone = registry.clone();
        let browse_handle = tokio::spawn(async move {
            while let Ok(event) = rx.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(resolved) => {
                        if let Some(peer) = parse_resolved_service(&resolved, now_unix()) {
                            debug!(device_id = %peer.device_id, fullname = %resolved.fullname, "mDNS peer resolved");
                            reg_clone.upsert_mdns_peer(resolved.fullname.clone(), peer);
                        }
                    }
                    ServiceEvent::ServiceRemoved(_ty, fullname) => {
                        debug!(%fullname, "mDNS peer removed");
                        reg_clone.remove_mdns_by_fullname(&fullname);
                    }
                    ServiceEvent::SearchStopped(_) => break,
                    _ => {}
                }
            }
        });

        info!(%fullname, "mDNS discovery started for {MDNS_SERVICE_TYPE}");

        Ok(Self {
            daemon: Some(daemon),
            announcement: RwLock::new(announcement),
            registered_fullname: RwLock::new(Some(fullname)),
            registry,
            browse_task: RwLock::new(Some(browse_handle)),
        })
    }

    pub fn registry(&self) -> &Arc<PeerRegistry> {
        &self.registry
    }

    /// Injects an external peer (for Android `NsdManager`).
    pub fn inject_external_peer(&self, peer: DiscoveredPeer) {
        self.registry.inject_external_peer(peer);
    }

    /// Updates the advertised `pair_port` TXT record (`0` when closed, active port when open).
    pub fn update_pair_port(&self, pair_port: Option<u16>) -> Result<()> {
        let info = {
            let mut ann = self.announcement.write().expect("announcement lock poisoned");
            ann.pair_port = pair_port;
            build_service_info(&ann)?
        };
        if let Some(ref daemon) = self.daemon {
            let fullname = info.get_fullname().to_string();
            daemon
                .register(info)
                .map_err(|e| CrodefError::Network(format!("mDNS re-register failed: {e}")))?;
            *self
                .registered_fullname
                .write()
                .expect("fullname lock poisoned") = Some(fullname);
        }
        Ok(())
    }

    /// Updates the advertised `sftp_port` TXT and SRV port.
    pub fn update_sftp_port(&self, sftp_port: u16) -> Result<()> {
        let info = {
            let mut ann = self.announcement.write().expect("announcement lock poisoned");
            ann.sftp_port = sftp_port;
            build_service_info(&ann)?
        };
        if let Some(ref daemon) = self.daemon {
            let fullname = info.get_fullname().to_string();
            daemon
                .register(info)
                .map_err(|e| CrodefError::Network(format!("mDNS re-register failed: {e}")))?;
            *self
                .registered_fullname
                .write()
                .expect("fullname lock poisoned") = Some(fullname);
        }
        Ok(())
    }

    /// Updates the advertised device display name in mDNS TXT/instance records.
    pub fn update_device_name(&self, name: impl Into<String>) -> Result<()> {
        let info = {
            let mut ann = self.announcement.write().expect("announcement lock poisoned");
            ann.name = name.into();
            build_service_info(&ann)?
        };
        if let Some(ref daemon) = self.daemon {
            let new_fullname = info.get_fullname().to_string();
            let old_fullname = self
                .registered_fullname
                .read()
                .expect("fullname lock poisoned")
                .clone();
            if let Some(ref old) = old_fullname {
                if old != &new_fullname {
                    let _ = daemon.unregister(old);
                }
            }
            daemon
                .register(info)
                .map_err(|e| CrodefError::Network(format!("mDNS re-register failed: {e}")))?;
            *self
                .registered_fullname
                .write()
                .expect("fullname lock poisoned") = Some(new_fullname);
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(ref daemon) = self.daemon {
            if let Some(fullname) = self
                .registered_fullname
                .write()
                .expect("fullname lock poisoned")
                .take()
            {
                let _ = daemon.unregister(&fullname);
            }
            let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
            if let Err(err) = daemon.shutdown() {
                warn!(error = %err, "mDNS daemon shutdown error");
            }
        }
        if let Some(handle) = self
            .browse_task
            .write()
            .expect("browse task lock poisoned")
            .take()
        {
            handle.abort();
        }
    }
}

impl Drop for MdnsDiscoveryService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
