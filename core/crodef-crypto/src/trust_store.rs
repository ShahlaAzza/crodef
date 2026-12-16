use crate::identity::derive_fingerprint;
use crodef_types::{CrodefError, DeviceId, Result, TrustStoreBackend, TrustedDevice};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

/// Default filename for the persisted peer trust store.
pub const DEFAULT_TRUST_STORE_FILENAME: &str = "trusted_devices.json";

/// JSON-persisted, thread-safe trust store implementing [`TrustStoreBackend`].
///
/// Mutations are serialized under the write lock and flushed atomically via
/// temporary file + `fsync` + rename in the same directory.
pub struct FileTrustStore {
    path: PathBuf,
    devices: RwLock<BTreeMap<DeviceId, TrustedDevice>>,
}

impl FileTrustStore {
    /// Opens an existing trust store file at `path`, or initializes an empty store if missing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let devices = match fs::read_to_string(&path) {
            Ok(contents) => {
                let parsed: BTreeMap<DeviceId, TrustedDevice> = serde_json::from_str(&contents)?;
                parsed
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("read trust store {}", path.display()),
                ));
            }
        };

        Ok(Self {
            path,
            devices: RwLock::new(devices),
        })
    }

    /// Returns the filesystem path of this trust store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the trusted device for `id` only if present AND not revoked.
    pub async fn get_active_device(&self, id: &DeviceId) -> Result<Option<TrustedDevice>> {
        let guard = self.devices.read().await;
        Ok(guard.get(id).filter(|d| !d.revoked).cloned())
    }

    /// Looks up a trusted device by its raw 32-byte Ed25519 public key using constant-time comparison.
    pub async fn find_by_pubkey(&self, pubkey: &[u8; 32]) -> Result<Option<TrustedDevice>> {
        let guard = self.devices.read().await;
        for device in guard.values() {
            if bool::from(device.ed25519_pubkey.ct_eq(pubkey)) {
                return Ok(Some(device.clone()));
            }
        }
        Ok(None)
    }

    /// Verifies that an incoming client Ed25519 public key belongs to an active (non-revoked)
    /// trusted device.
    pub async fn verify_client_pubkey(&self, pubkey: &[u8; 32]) -> Result<TrustedDevice> {
        match self.find_by_pubkey(pubkey).await? {
            Some(device) if !device.revoked => Ok(device),
            Some(device) => Err(CrodefError::UntrustedPeer(format!(
                "device {} ({}) is revoked",
                device.name, device.id
            ))),
            None => Err(CrodefError::UntrustedPeer(format!(
                "unknown peer public key {}",
                derive_fingerprint(pubkey)
            ))),
        }
    }

    /// Strictly verifies a server's Ed25519 host key against the pinned public key in the trust store.
    ///
    /// Rejects unknown peers, revoked peers, and key mismatches (`CrodefError::HostKeyMismatch`).
    pub async fn verify_server_host_key(
        &self,
        expected_id: &DeviceId,
        actual_pubkey: &[u8; 32],
    ) -> Result<TrustedDevice> {
        let device = self
            .get_device(expected_id)
            .await?
            .ok_or_else(|| CrodefError::UntrustedPeer(format!("unknown peer {expected_id}")))?;

        if device.revoked {
            return Err(CrodefError::UntrustedPeer(format!(
                "peer {} ({}) is revoked",
                device.name, device.id
            )));
        }

        if !bool::from(device.ed25519_pubkey.ct_eq(actual_pubkey)) {
            return Err(CrodefError::HostKeyMismatch {
                expected: derive_fingerprint(&device.ed25519_pubkey),
                actual: derive_fingerprint(actual_pubkey),
            });
        }

        Ok(device)
    }

    /// Permanently deletes a device record from the trust store (as opposed to soft `revoke_device`).
    pub async fn remove_device(&self, id: &DeviceId) -> Result<bool> {
        let mut guard = self.devices.write().await;
        let existed = guard.remove(id).is_some();
        if existed {
            persist_map_atomic(&self.path, &guard)?;
        }
        Ok(existed)
    }

    /// Re-reads `trusted_devices.json` from disk and updates the in-memory store in-place.
    ///
    /// If the file does not exist on disk, the in-memory map is cleared.
    /// If reading or parsing fails, the existing in-memory store is left untouched.
    pub async fn reload_from_disk(&self) -> Result<usize> {
        let devices = match fs::read_to_string(&self.path) {
            Ok(contents) => {
                let parsed: BTreeMap<DeviceId, TrustedDevice> = serde_json::from_str(&contents)?;
                parsed
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("reload trust store {}", self.path.display()),
                ));
            }
        };
        let count = devices.len();
        let mut guard = self.devices.write().await;
        *guard = devices;
        Ok(count)
    }
}

#[async_trait::async_trait]
impl TrustStoreBackend for FileTrustStore {
    async fn get_device(&self, id: &DeviceId) -> Result<Option<TrustedDevice>> {
        let guard = self.devices.read().await;
        Ok(guard.get(id).cloned())
    }

    async fn list_devices(&self) -> Result<Vec<TrustedDevice>> {
        let guard = self.devices.read().await;
        Ok(guard.values().cloned().collect())
    }

    async fn upsert_device(&self, device: TrustedDevice) -> Result<()> {
        if device.id.is_empty() {
            return Err(CrodefError::InvalidInput(
                "trusted device id must not be empty".into(),
            ));
        }
        let mut guard = self.devices.write().await;
        guard.insert(device.id.clone(), device);
        persist_map_atomic(&self.path, &guard)
    }

    async fn revoke_device(&self, id: &DeviceId) -> Result<bool> {
        let mut guard = self.devices.write().await;
        let updated = if let Some(device) = guard.get_mut(id) {
            if !device.revoked {
                device.revoked = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if updated {
            persist_map_atomic(&self.path, &guard)?;
            tracing::info!(device_id = %id, "revoked trusted device");
        }
        Ok(updated)
    }

    async fn update_last_seen(&self, id: &DeviceId, timestamp_unix: u64) -> Result<()> {
        let mut guard = self.devices.write().await;
        let device = guard
            .get_mut(id)
            .ok_or_else(|| CrodefError::NotFound(format!("trusted device {id}")))?;
        device.last_seen_unix = Some(timestamp_unix);
        persist_map_atomic(&self.path, &guard)
    }
}

fn persist_map_atomic(path: &Path, map: &BTreeMap<DeviceId, TrustedDevice>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let json = serde_json::to_vec_pretty(map)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".trusted_devices.").suffix(".tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }

    let mut temp = builder.tempfile_in(parent)?;
    temp.as_file_mut().write_all(&json)?;
    temp.as_file().sync_all()?;
    let file = temp.persist(path).map_err(|e| CrodefError::Io(e.error))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;
    use crodef_types::{AccessLevel, OsType};
    use std::net::{IpAddr, Ipv4Addr};

    fn make_device(name: &str, seed: u8) -> TrustedDevice {
        let id = DeviceIdentity::from_seed(&[seed; 32]);
        TrustedDevice {
            id: id.device_id().clone(),
            name: name.into(),
            os: OsType::Linux,
            ed25519_pubkey: id.public_key_bytes(),
            fingerprint: id.fingerprint().to_owned(),
            paired_at_unix: 1_700_000_000,
            last_seen_unix: None,
            last_addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            default_access: AccessLevel::ReadOnly,
            revoked: false,
        }
    }

    #[tokio::test]
    async fn trust_store_upsert_revoke_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEFAULT_TRUST_STORE_FILENAME);

        let store = FileTrustStore::open(&path).unwrap();
        assert!(store.list_devices().await.unwrap().is_empty());

        let dev_a = make_device("Laptop A", 1);
        let dev_b = make_device("Phone B", 2);
        store.upsert_device(dev_a.clone()).await.unwrap();
        store.upsert_device(dev_b.clone()).await.unwrap();

        assert_eq!(store.list_devices().await.unwrap().len(), 2);
        assert_eq!(
            store.get_device(&dev_a.id).await.unwrap().unwrap(),
            dev_a
        );

        // Public-key lookup & verification.
        let verified = store
            .verify_client_pubkey(&dev_a.ed25519_pubkey)
            .await
            .unwrap();
        assert_eq!(verified.id, dev_a.id);

        assert!(matches!(
            store
                .verify_server_host_key(&dev_a.id, &dev_b.ed25519_pubkey)
                .await,
            Err(CrodefError::HostKeyMismatch { .. })
        ));
        assert!(
            store
                .verify_server_host_key(&dev_a.id, &dev_a.ed25519_pubkey)
                .await
                .is_ok()
        );

        // Update last seen.
        store.update_last_seen(&dev_a.id, 1_700_000_555).await.unwrap();
        assert_eq!(
            store
                .get_device(&dev_a.id)
                .await
                .unwrap()
                .unwrap()
                .last_seen_unix,
            Some(1_700_000_555)
        );

        // Revoke dev_a -> rejected by pubkey/host verification, persisted across reload.
        assert!(store.revoke_device(&dev_a.id).await.unwrap());
        assert!(!store.revoke_device(&dev_a.id).await.unwrap()); // Already revoked
        assert!(!store
            .revoke_device(&DeviceId::new("missing"))
            .await
            .unwrap());

        assert!(store.get_active_device(&dev_a.id).await.unwrap().is_none());
        assert!(matches!(
            store.verify_client_pubkey(&dev_a.ed25519_pubkey).await,
            Err(CrodefError::UntrustedPeer(_))
        ));
        assert!(matches!(
            store
                .verify_server_host_key(&dev_a.id, &dev_a.ed25519_pubkey)
                .await,
            Err(CrodefError::UntrustedPeer(_))
        ));

        // Reopen from disk and verify state survived atomically.
        let reloaded = FileTrustStore::open(&path).unwrap();
        assert_eq!(reloaded.list_devices().await.unwrap().len(), 2);
        assert!(reloaded.get_device(&dev_a.id).await.unwrap().unwrap().revoked);
        assert!(!reloaded.get_device(&dev_b.id).await.unwrap().unwrap().revoked);
        assert!(reloaded
            .verify_client_pubkey(&dev_b.ed25519_pubkey)
            .await
            .is_ok());

        // Corrupt JSON fails cleanly rather than wiping store.
        let bad_path = dir.path().join("corrupt.json");
        fs::write(&bad_path, b"{not valid json").unwrap();
        assert!(matches!(
            FileTrustStore::open(&bad_path),
            Err(CrodefError::Serialization(_))
        ));
    }

    #[tokio::test]
    async fn trust_store_reload_from_disk_updates_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEFAULT_TRUST_STORE_FILENAME);

        let store = FileTrustStore::open(&path).unwrap();
        let dev_a = make_device("Alpha", 10);
        let dev_b = make_device("Beta", 11);
        store.upsert_device(dev_a.clone()).await.unwrap();

        // Simulate external CLI process mutating trusted_devices.json on disk.
        let external = FileTrustStore::open(&path).unwrap();
        external.upsert_device(dev_b.clone()).await.unwrap();
        external.revoke_device(&dev_a.id).await.unwrap();

        // Before reload, in-memory store still sees old state.
        assert_eq!(store.list_devices().await.unwrap().len(), 1);
        assert!(store.get_active_device(&dev_a.id).await.unwrap().is_some());

        // Reload in-place picks up dev_b and revocation of dev_a.
        assert_eq!(store.reload_from_disk().await.unwrap(), 2);
        assert!(store.get_active_device(&dev_a.id).await.unwrap().is_none());
        assert!(store.get_active_device(&dev_b.id).await.unwrap().is_some());

        // Corrupt file on disk leaves existing in-memory store intact.
        fs::write(&path, b"{corrupt").unwrap();
        assert!(matches!(
            store.reload_from_disk().await,
            Err(CrodefError::Serialization(_))
        ));
        assert_eq!(store.list_devices().await.unwrap().len(), 2);
    }
}
