use crodef_types::{
    AccessLevel, CrodefError, DeviceId, Result, ShareBackend, ShareId, SharedFolder, TrustedDevice,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::sync::RwLock;
use uuid::Uuid;

/// Default filename for the persisted host share registry.
pub const DEFAULT_SHARES_FILENAME: &str = "shares.json";

/// Generates a new unique [`ShareId`] (`sh_<uuid>`).
pub fn generate_share_id() -> ShareId {
    ShareId::new(format!("sh_{}", Uuid::new_v4().simple()))
}

/// Computes the effective access level of a `SharedFolder` for a given `DeviceId`.
///
/// Precedence:
/// 1. Disabled share (`!share.enabled`) -> `AccessLevel::None`
/// 2. Explicit `share.per_device_access` override for `device_id`
/// 3. Fallback `share.default_access`
pub fn effective_access(share: &SharedFolder, device_id: &DeviceId) -> AccessLevel {
    share.effective_access(device_id)
}

/// Computes the effective access level of a `SharedFolder` for a full `TrustedDevice`
/// (enforcing `device.revoked` and intersecting `share.default_access` with `device.default_access`
/// when no explicit per-share override exists).
pub fn effective_access_for_device(share: &SharedFolder, device: &TrustedDevice) -> AccessLevel {
    share.effective_access_for_device(device)
}

/// Thread-safe registry of shared local folders with atomic JSON persistence (`shares.json`).
pub struct ShareRegistry {
    path: Option<PathBuf>,
    shares: RwLock<BTreeMap<ShareId, SharedFolder>>,
}

impl ShareRegistry {
    /// Opens an existing `shares.json` file at `path`, or initializes an empty registry if missing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let list: Vec<SharedFolder> = match fs::read_to_string(&path) {
            Ok(contents) => serde_json::from_str(&contents)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("read shares registry {}", path.display()),
                ));
            }
        };

        let mut map = BTreeMap::new();
        for share in list {
            validate_share(&share)?;
            if map.contains_key(&share.id) {
                return Err(CrodefError::InvalidInput(format!(
                    "duplicate share id '{}' in {}",
                    share.id,
                    path.display()
                )));
            }
            map.insert(share.id.clone(), share);
        }

        Ok(Self {
            path: Some(path),
            shares: RwLock::new(map),
        })
    }

    /// Creates an in-memory `ShareRegistry` with no disk persistence (useful in tests).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            shares: RwLock::new(BTreeMap::new()),
        }
    }

    /// Returns the filesystem path of `shares.json`, if file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Adds a new share to the registry and persists atomically.
    pub async fn add_share(&self, share: SharedFolder) -> Result<()> {
        validate_share(&share)?;
        let mut guard = self.shares.write().await;

        if guard.contains_key(&share.id) {
            return Err(CrodefError::AlreadyExists(format!(
                "share id '{}' already exists",
                share.id
            )));
        }
        if guard
            .values()
            .any(|existing| existing.name.eq_ignore_ascii_case(&share.name))
        {
            return Err(CrodefError::AlreadyExists(format!(
                "share name '{}' already exists",
                share.name
            )));
        }

        guard.insert(share.id.clone(), share.clone());
        self.persist_locked(&guard)?;
        tracing::info!(share_id = %share.id, share_name = %share.name, "added share");
        Ok(())
    }

    /// Removes a share by `ShareId`. Returns `true` if it existed and was removed.
    pub async fn remove_share(&self, id: &ShareId) -> Result<bool> {
        let mut guard = self.shares.write().await;
        let existed = guard.remove(id).is_some();
        if existed {
            self.persist_locked(&guard)?;
            tracing::info!(share_id = %id, "removed share");
        }
        Ok(existed)
    }

    /// Replaces an existing share's configuration (`id` must already exist) and persists atomically.
    pub async fn update_share(&self, share: SharedFolder) -> Result<()> {
        validate_share(&share)?;
        let mut guard = self.shares.write().await;

        if !guard.contains_key(&share.id) {
            return Err(CrodefError::NotFound(format!(
                "share id '{}' not found",
                share.id
            )));
        }
        if guard
            .values()
            .any(|existing| existing.id != share.id && existing.name.eq_ignore_ascii_case(&share.name))
        {
            return Err(CrodefError::AlreadyExists(format!(
                "share name '{}' already exists",
                share.name
            )));
        }

        guard.insert(share.id.clone(), share.clone());
        self.persist_locked(&guard)?;
        tracing::info!(share_id = %share.id, share_name = %share.name, "updated share");
        Ok(())
    }

    /// Enables or disables a share by `ShareId`.
    pub async fn set_enabled(&self, id: &ShareId, enabled: bool) -> Result<()> {
        let mut guard = self.shares.write().await;
        let share = guard
            .get_mut(id)
            .ok_or_else(|| CrodefError::NotFound(format!("share '{id}' not found")))?;
        share.enabled = enabled;
        self.persist_locked(&guard)
    }

    /// Sets or updates an explicit per-device `AccessLevel` override on a share.
    pub async fn set_device_access(
        &self,
        share_id: &ShareId,
        device_id: DeviceId,
        access: AccessLevel,
    ) -> Result<()> {
        if device_id.is_empty() {
            return Err(CrodefError::InvalidInput(
                "device_id must not be empty".into(),
            ));
        }
        let mut guard = self.shares.write().await;
        let share = guard
            .get_mut(share_id)
            .ok_or_else(|| CrodefError::NotFound(format!("share '{share_id}' not found")))?;
        share.per_device_access.insert(device_id, access);
        self.persist_locked(&guard)
    }

    /// Updates the fallback `default_access` policy of a share.
    pub async fn set_default_access(&self, share_id: &ShareId, access: AccessLevel) -> Result<()> {
        let mut guard = self.shares.write().await;
        let share = guard
            .get_mut(share_id)
            .ok_or_else(|| CrodefError::NotFound(format!("share '{share_id}' not found")))?;
        share.default_access = access;
        self.persist_locked(&guard)
    }

    /// Removes all explicit per-device ACL entries for `device_id` across all shares
    /// (typically called on device revocation). Returns the number of share ACLs updated.
    pub async fn clear_device_access(&self, device_id: &DeviceId) -> Result<usize> {
        let mut guard = self.shares.write().await;
        let mut modified = 0usize;
        for share in guard.values_mut() {
            if share.per_device_access.remove(device_id).is_some() {
                modified += 1;
            }
        }
        if modified > 0 {
            self.persist_locked(&guard)?;
        }
        Ok(modified)
    }

    /// Retrieves a share by `ShareId`.
    pub async fn get_share(&self, id: &ShareId) -> Result<Option<SharedFolder>> {
        let guard = self.shares.read().await;
        Ok(guard.get(id).cloned())
    }

    /// Retrieves a share by its virtual alias name.
    pub async fn get_share_by_name(&self, name: &str) -> Result<Option<SharedFolder>> {
        let guard = self.shares.read().await;
        Ok(guard.values().find(|s| s.name == name).cloned())
    }

    /// Lists all configured shares (enabled and disabled), sorted by share name.
    pub async fn list_shares(&self) -> Result<Vec<SharedFolder>> {
        let guard = self.shares.read().await;
        let mut list: Vec<SharedFolder> = guard.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// Resolves the effective access level for `(share_id, device_id)`.
    pub async fn effective_access_for(
        &self,
        share_id: &ShareId,
        device_id: &DeviceId,
    ) -> Result<AccessLevel> {
        let guard = self.shares.read().await;
        let share = guard
            .get(share_id)
            .ok_or_else(|| CrodefError::NotFound(format!("share '{share_id}' not found")))?;
        Ok(effective_access(share, device_id))
    }

    /// Re-reads `shares.json` from disk and replaces the in-memory share map in-place.
    ///
    /// For in-memory registries (`path == None`), this is a no-op returning the current share count.
    /// If reading, parsing, or validation fails, the existing in-memory map is left untouched.
    pub async fn reload_from_disk(&self) -> Result<usize> {
        let Some(ref path) = self.path else {
            return Ok(self.shares.read().await.len());
        };
        let list: Vec<SharedFolder> = match fs::read_to_string(path) {
            Ok(contents) => serde_json::from_str(&contents)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("reload shares registry {}", path.display()),
                ));
            }
        };

        let mut map = BTreeMap::new();
        for share in list {
            validate_share(&share)?;
            if map.contains_key(&share.id) {
                return Err(CrodefError::InvalidInput(format!(
                    "duplicate share id '{}' in {}",
                    share.id,
                    path.display()
                )));
            }
            map.insert(share.id.clone(), share);
        }

        let count = map.len();
        let mut guard = self.shares.write().await;
        *guard = map;
        Ok(count)
    }

    fn persist_locked(&self, map: &BTreeMap<ShareId, SharedFolder>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut list: Vec<&SharedFolder> = map.values().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        let json = serde_json::to_vec_pretty(&list)?;

        let mut builder = tempfile::Builder::new();
        builder.prefix(".shares.").suffix(".tmp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o600));
        }
        let mut temp = builder.tempfile_in(parent)?;
        temp.as_file_mut().write_all(&json)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| CrodefError::Io(e.error))?;
        Ok(())
    }
}

fn validate_share(share: &SharedFolder) -> Result<()> {
    if share.id.is_empty() {
        return Err(CrodefError::InvalidInput("share id must not be empty".into()));
    }
    if share.name.is_empty()
        || share.name == "."
        || share.name == ".."
        || share.name.contains('/')
        || share.name.contains('\\')
        || share.name.chars().any(|c| (c as u32) <= 0x1F)
    {
        return Err(CrodefError::InvalidInput(format!(
            "invalid share virtual name '{}'",
            share.name
        )));
    }
    match &share.backend {
        ShareBackend::PosixPath(path) => {
            if path.as_os_str().is_empty() {
                return Err(CrodefError::InvalidInput(
                    "PosixPath share root must not be empty".into(),
                ));
            }
        }
        ShareBackend::AndroidSaf { tree_uri } => {
            if tree_uri.trim().is_empty() {
                return Err(CrodefError::InvalidInput(
                    "AndroidSaf tree_uri must not be empty".into(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn share_registry_crud_acl_and_atomic_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let shares_path = dir.path().join(DEFAULT_SHARES_FILENAME);
        let reg = ShareRegistry::open(&shares_path).unwrap();

        let alice = DeviceId::new("alice");
        let bob = DeviceId::new("bob");
        let charlie = DeviceId::new("charlie");

        let mut acl = BTreeMap::new();
        acl.insert(alice.clone(), AccessLevel::ReadWrite);
        acl.insert(bob.clone(), AccessLevel::None);

        let share = SharedFolder {
            id: ShareId::new("sh_docs"),
            name: "Documents".into(),
            backend: ShareBackend::PosixPath(dir.path().to_path_buf()),
            default_access: AccessLevel::ReadOnly,
            per_device_access: acl,
            enabled: true,
        };

        reg.add_share(share.clone()).await.unwrap();
        // Duplicate id or name rejected.
        assert!(matches!(
            reg.add_share(share.clone()).await,
            Err(CrodefError::AlreadyExists(_))
        ));
        let mut dup_name = share.clone();
        dup_name.id = ShareId::new("sh_other");
        dup_name.name = "documents".into();
        assert!(matches!(
            reg.add_share(dup_name).await,
            Err(CrodefError::AlreadyExists(_))
        ));

        assert_eq!(effective_access(&share, &alice), AccessLevel::ReadWrite);
        assert_eq!(effective_access(&share, &bob), AccessLevel::None);
        assert_eq!(effective_access(&share, &charlie), AccessLevel::ReadOnly);

        // Disable share -> effective access becomes None for all.
        reg.set_enabled(&share.id, false).await.unwrap();
        assert_eq!(
            reg.effective_access_for(&share.id, &alice).await.unwrap(),
            AccessLevel::None
        );

        // Re-enable and mutate ACL.
        reg.set_enabled(&share.id, true).await.unwrap();
        reg.set_device_access(&share.id, bob.clone(), AccessLevel::ReadOnly)
            .await
            .unwrap();
        assert_eq!(
            reg.effective_access_for(&share.id, &bob).await.unwrap(),
            AccessLevel::ReadOnly
        );

        // Clear bob's explicit ACL -> falls back to default_access (ReadOnly -> let's set default to None first).
        reg.set_default_access(&share.id, AccessLevel::None)
            .await
            .unwrap();
        assert_eq!(
            reg.effective_access_for(&share.id, &bob).await.unwrap(),
            AccessLevel::ReadOnly
        );
        assert_eq!(reg.clear_device_access(&bob).await.unwrap(), 1);
        assert_eq!(
            reg.effective_access_for(&share.id, &bob).await.unwrap(),
            AccessLevel::None
        );

        // Reopen from disk and check persistence.
        let reloaded = ShareRegistry::open(&shares_path).unwrap();
        let got = reloaded.get_share_by_name("Documents").await.unwrap().unwrap();
        assert_eq!(effective_access(&got, &alice), AccessLevel::ReadWrite);
        assert_eq!(effective_access(&got, &bob), AccessLevel::None);

        // Remove share.
        assert!(reloaded.remove_share(&share.id).await.unwrap());
        assert!(!reloaded.remove_share(&share.id).await.unwrap());
        assert!(reloaded.list_shares().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn share_registry_reload_from_disk_updates_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let shares_path = dir.path().join(DEFAULT_SHARES_FILENAME);
        let reg = ShareRegistry::open(&shares_path).unwrap();

        let share_a = SharedFolder {
            id: ShareId::new("sh_a"),
            name: "Alpha".into(),
            backend: ShareBackend::PosixPath(dir.path().to_path_buf()),
            default_access: AccessLevel::ReadOnly,
            per_device_access: BTreeMap::new(),
            enabled: true,
        };
        let share_b = SharedFolder {
            id: ShareId::new("sh_b"),
            name: "Beta".into(),
            backend: ShareBackend::PosixPath(dir.path().to_path_buf()),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        };
        reg.add_share(share_a.clone()).await.unwrap();

        // Simulate external process adding share_b on disk.
        let external = ShareRegistry::open(&shares_path).unwrap();
        external.add_share(share_b.clone()).await.unwrap();

        assert_eq!(reg.list_shares().await.unwrap().len(), 1);
        assert_eq!(reg.reload_from_disk().await.unwrap(), 2);
        assert!(reg.get_share_by_name("Beta").await.unwrap().is_some());

        // Corrupt JSON leaves existing in-memory shares untouched.
        fs::write(&shares_path, b"not-json").unwrap();
        assert!(matches!(
            reg.reload_from_disk().await,
            Err(CrodefError::Serialization(_))
        ));
        assert_eq!(reg.list_shares().await.unwrap().len(), 2);
    }
}
