use crate::path_util::{VirtualPath, normalize_virtual_path};
use crate::posix::LocalPosixBackend;
use crate::registry::{ShareRegistry, effective_access, effective_access_for_device};
use crodef_types::{
    AccessLevel, CrodefError, DeviceId, HostStorageBackend, RemoteShareInfo, Result,
    ShareBackend, ShareId, SharedFolder, TrustStoreBackend, TrustedDevice, VfsDirEntry,
    VfsMetadata, VfsRouter, VfsStatFs,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Virtual filesystem router implementing [`VfsRouter`].
///
/// Synthesizes a read-only virtual `/` directory listing only shares accessible to the
/// authenticated peer (`AccessLevel != None`), enforces per-device `None | ReadOnly | ReadWrite`
/// ACLs, and delegates share I/O to [`LocalPosixBackend`] (or registered custom backends such as
/// Android SAF).
pub struct VirtualFs {
    registry: Arc<ShareRegistry>,
    trust_store: Option<Arc<dyn TrustStoreBackend>>,
    posix_cache: RwLock<HashMap<(ShareId, PathBuf), Arc<LocalPosixBackend>>>,
    custom_backends: RwLock<HashMap<ShareId, Arc<dyn HostStorageBackend>>>,
}

impl VirtualFs {
    /// Creates a `VirtualFs` backed by `registry`.
    pub fn new(registry: Arc<ShareRegistry>) -> Self {
        Self {
            registry,
            trust_store: None,
            posix_cache: RwLock::new(HashMap::new()),
            custom_backends: RwLock::new(HashMap::new()),
        }
    }

    /// Creates a `VirtualFs` that additionally validates peer trust/revocation and
    /// `TrustedDevice.default_access` against `trust_store`.
    pub fn with_trust_store(
        registry: Arc<ShareRegistry>,
        trust_store: Arc<dyn TrustStoreBackend>,
    ) -> Self {
        Self {
            registry,
            trust_store: Some(trust_store),
            posix_cache: RwLock::new(HashMap::new()),
            custom_backends: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the underlying `ShareRegistry`.
    pub fn registry(&self) -> &Arc<ShareRegistry> {
        &self.registry
    }

    /// Registers a custom [`HostStorageBackend`] for a share (e.g., Android SAF bridge).
    pub async fn register_custom_backend(
        &self,
        share_id: ShareId,
        backend: Arc<dyn HostStorageBackend>,
    ) {
        let mut guard = self.custom_backends.write().await;
        guard.insert(share_id, backend);
    }

    /// Queries filesystem capacity metrics for a virtual path inside a readable share.
    pub async fn statfs(&self, peer: &DeviceId, virtual_path: &str) -> Result<VfsStatFs> {
        let parsed = normalize_virtual_path(virtual_path)?;
        match parsed {
            VirtualPath::Root => Ok(VfsStatFs {
                total_bytes: 0,
                free_bytes: 0,
                available_bytes: 0,
                block_size: 4096,
                max_name_len: 255,
            }),
            VirtualPath::Share { share_name, .. } => {
                let (share, _) = self.resolve_visible_share(peer, &share_name).await?;
                match &share.backend {
                    ShareBackend::PosixPath(path) => {
                        let posix = self.get_or_create_posix(&share.id, path).await?;
                        posix.statfs().await
                    }
                    ShareBackend::AndroidSaf { .. } => Ok(VfsStatFs {
                        total_bytes: 0,
                        free_bytes: 0,
                        available_bytes: 0,
                        block_size: 4096,
                        max_name_len: 255,
                    }),
                }
            }
        }
    }

    async fn trusted_device_if_checked(&self, peer: &DeviceId) -> Result<Option<TrustedDevice>> {
        let Some(ts) = &self.trust_store else {
            return Ok(None);
        };
        let dev = ts
            .get_device(peer)
            .await?
            .ok_or_else(|| CrodefError::UntrustedPeer(format!("unknown peer {peer}")))?;
        if dev.revoked {
            return Err(CrodefError::UntrustedPeer(format!(
                "peer {} ({}) is revoked",
                dev.name, dev.id
            )));
        }
        Ok(Some(dev))
    }

    async fn resolve_effective_access(
        &self,
        share: &SharedFolder,
        peer: &DeviceId,
        trusted: Option<&TrustedDevice>,
    ) -> AccessLevel {
        match trusted {
            Some(dev) => effective_access_for_device(share, dev),
            None => effective_access(share, peer),
        }
    }

    async fn resolve_visible_share(
        &self,
        peer: &DeviceId,
        share_name: &str,
    ) -> Result<(SharedFolder, AccessLevel)> {
        let trusted = self.trusted_device_if_checked(peer).await?;
        let Some(share) = self.registry.get_share_by_name(share_name).await? else {
            return Err(CrodefError::NotFound(format!("path '/{share_name}' not found")));
        };
        let access = self
            .resolve_effective_access(&share, peer, trusted.as_ref())
            .await;
        if access == AccessLevel::None {
            // Do not disclose existence of AccessLevel::None or disabled shares.
            return Err(CrodefError::NotFound(format!("path '/{share_name}' not found")));
        }
        Ok((share, access))
    }

    async fn resolve_writable_target(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
    ) -> Result<(Arc<dyn HostStorageBackend>, PathBuf)> {
        let parsed = normalize_virtual_path(virtual_path)?;
        match parsed {
            VirtualPath::Root => Err(CrodefError::PermissionDenied(
                "virtual root '/' is read-only".into(),
            )),
            VirtualPath::Share {
                share_name,
                rel_path,
            } => {
                if rel_path.as_os_str().is_empty() {
                    return Err(CrodefError::PermissionDenied(
                        "virtual root '/' and share mount points cannot be mutated".into(),
                    ));
                }
                let (share, access) = self.resolve_visible_share(peer, &share_name).await?;
                if !access.can_write() {
                    return Err(CrodefError::PermissionDenied(format!(
                        "share '{share_name}' is read-only for peer {peer}"
                    )));
                }
                let backend = self.backend_for_share(&share).await?;
                Ok((backend, rel_path))
            }
        }
    }

    async fn backend_for_share(&self, share: &SharedFolder) -> Result<Arc<dyn HostStorageBackend>> {
        if let Some(custom) = self.custom_backends.read().await.get(&share.id).cloned() {
            return Ok(custom);
        }
        match &share.backend {
            ShareBackend::PosixPath(path) => {
                let posix = self.get_or_create_posix(&share.id, path).await?;
                Ok(posix)
            }
            ShareBackend::AndroidSaf { .. } => Err(CrodefError::Unsupported(format!(
                "no Android SAF host backend registered for share '{}'",
                share.name
            ))),
        }
    }

    async fn get_or_create_posix(
        &self,
        share_id: &ShareId,
        path: &PathBuf,
    ) -> Result<Arc<LocalPosixBackend>> {
        let key = (share_id.clone(), path.clone());
        if let Some(cached) = self.posix_cache.read().await.get(&key).cloned() {
            return Ok(cached);
        }
        let backend = Arc::new(LocalPosixBackend::new(path)?);
        let mut guard = self.posix_cache.write().await;
        let entry = guard.entry(key).or_insert(backend);
        Ok(entry.clone())
    }
}

#[async_trait::async_trait]
impl VfsRouter for VirtualFs {
    async fn list_shares(&self, peer: &DeviceId) -> Result<Vec<RemoteShareInfo>> {
        let trusted = self.trusted_device_if_checked(peer).await?;
        let shares = self.registry.list_shares().await?;
        let mut out = Vec::new();
        for share in shares {
            let access = self
                .resolve_effective_access(&share, peer, trusted.as_ref())
                .await;
            if access == AccessLevel::None {
                continue;
            }
            let (total_bytes, available_bytes) = match &share.backend {
                ShareBackend::PosixPath(path) => {
                    if let Ok(posix) = self.get_or_create_posix(&share.id, path).await {
                        match posix.statfs().await {
                            Ok(sf) => (Some(sf.total_bytes), Some(sf.available_bytes)),
                            Err(_) => (None, None),
                        }
                    } else {
                        (None, None)
                    }
                }
                ShareBackend::AndroidSaf { .. } => (None, None),
            };
            out.push(RemoteShareInfo {
                id: share.id,
                name: share.name,
                access,
                total_bytes,
                available_bytes,
            });
        }
        Ok(out)
    }

    async fn access_for(&self, peer: &DeviceId, virtual_path: &str) -> Result<AccessLevel> {
        let trusted = match &self.trust_store {
            Some(ts) => match ts.get_device(peer).await? {
                Some(dev) if !dev.revoked => Some(dev),
                _ => return Ok(AccessLevel::None),
            },
            None => None,
        };
        let parsed = normalize_virtual_path(virtual_path)?;
        match parsed {
            VirtualPath::Root => Ok(AccessLevel::ReadOnly),
            VirtualPath::Share { share_name, .. } => {
                let Some(share) = self.registry.get_share_by_name(&share_name).await? else {
                    return Ok(AccessLevel::None);
                };
                Ok(self
                    .resolve_effective_access(&share, peer, trusted.as_ref())
                    .await)
            }
        }
    }

    async fn stat(&self, peer: &DeviceId, virtual_path: &str) -> Result<VfsMetadata> {
        let parsed = normalize_virtual_path(virtual_path)?;
        match parsed {
            VirtualPath::Root => {
                let _ = self.trusted_device_if_checked(peer).await?;
                Ok(virtual_root_metadata())
            }
            VirtualPath::Share {
                share_name,
                rel_path,
            } => {
                let (share, access) = self.resolve_visible_share(peer, &share_name).await?;
                let backend = self.backend_for_share(&share).await?;
                let mut meta = backend.stat(&rel_path).await?;
                apply_readonly_mask(&mut meta, access);
                Ok(meta)
            }
        }
    }

    async fn readdir(&self, peer: &DeviceId, virtual_path: &str) -> Result<Vec<VfsDirEntry>> {
        let parsed = normalize_virtual_path(virtual_path)?;
        match parsed {
            VirtualPath::Root => {
                let trusted = self.trusted_device_if_checked(peer).await?;
                let shares = self.registry.list_shares().await?;
                let mut entries = Vec::new();
                for share in shares {
                    let access = self
                        .resolve_effective_access(&share, peer, trusted.as_ref())
                        .await;
                    if access == AccessLevel::None {
                        continue;
                    }
                    let mut meta = match self.backend_for_share(&share).await {
                        Ok(backend) => backend
                            .stat(std::path::Path::new(""))
                            .await
                            .unwrap_or_else(|_| VfsMetadata::directory(0)),
                        Err(_) => VfsMetadata::directory(0),
                    };
                    apply_readonly_mask(&mut meta, access);
                    entries.push(VfsDirEntry {
                        name: share.name,
                        metadata: meta,
                    });
                }
                Ok(entries)
            }
            VirtualPath::Share {
                share_name,
                rel_path,
            } => {
                let (share, access) = self.resolve_visible_share(peer, &share_name).await?;
                let backend = self.backend_for_share(&share).await?;
                let mut entries = backend.readdir(&rel_path).await?;
                for entry in &mut entries {
                    apply_readonly_mask(&mut entry.metadata, access);
                }
                Ok(entries)
            }
        }
    }

    async fn read_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>> {
        let parsed = normalize_virtual_path(virtual_path)?;
        match parsed {
            VirtualPath::Root => Err(CrodefError::IsADirectory(
                "cannot read virtual root '/'".into(),
            )),
            VirtualPath::Share {
                share_name,
                rel_path,
            } => {
                let (share, _) = self.resolve_visible_share(peer, &share_name).await?;
                if rel_path.as_os_str().is_empty() {
                    return Err(CrodefError::IsADirectory(format!(
                        "cannot read share directory '/{share_name}'"
                    )));
                }
                let backend = self.backend_for_share(&share).await?;
                backend.read_at(&rel_path, offset, len).await
            }
        }
    }

    async fn write_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u32> {
        let (backend, rel_path) = self.resolve_writable_target(peer, virtual_path).await?;
        backend.write_at(&rel_path, offset, data).await
    }

    async fn create_file(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        permissions: u32,
        truncate: bool,
    ) -> Result<()> {
        let (backend, rel_path) = self.resolve_writable_target(peer, virtual_path).await?;
        backend.create_file(&rel_path, permissions, truncate).await
    }

    async fn mkdir(&self, peer: &DeviceId, virtual_path: &str, permissions: u32) -> Result<()> {
        let (backend, rel_path) = self.resolve_writable_target(peer, virtual_path).await?;
        backend.mkdir(&rel_path, permissions).await
    }

    async fn remove_file(&self, peer: &DeviceId, virtual_path: &str) -> Result<()> {
        let (backend, rel_path) = self.resolve_writable_target(peer, virtual_path).await?;
        backend.remove_file(&rel_path).await
    }

    async fn remove_dir(&self, peer: &DeviceId, virtual_path: &str) -> Result<()> {
        let (backend, rel_path) = self.resolve_writable_target(peer, virtual_path).await?;
        backend.remove_dir(&rel_path).await
    }

    async fn rename(
        &self,
        peer: &DeviceId,
        from_virtual_path: &str,
        to_virtual_path: &str,
    ) -> Result<()> {
        let from_parsed = normalize_virtual_path(from_virtual_path)?;
        let to_parsed = normalize_virtual_path(to_virtual_path)?;

        let (from_share_name, from_rel) = match from_parsed {
            VirtualPath::Share {
                share_name,
                rel_path,
            } if !rel_path.as_os_str().is_empty() => (share_name, rel_path),
            _ => {
                return Err(CrodefError::PermissionDenied(
                    "virtual root '/' and share mount points cannot be renamed".into(),
                ));
            }
        };

        let (to_share_name, to_rel) = match to_parsed {
            VirtualPath::Share {
                share_name,
                rel_path,
            } if !rel_path.as_os_str().is_empty() => (share_name, rel_path),
            _ => {
                return Err(CrodefError::PermissionDenied(
                    "cannot rename into virtual root '/' or share mount point".into(),
                ));
            }
        };

        let (from_share, from_access) =
            self.resolve_visible_share(peer, &from_share_name).await?;
        if !from_access.can_write() {
            return Err(CrodefError::PermissionDenied(format!(
                "source share '{from_share_name}' is read-only"
            )));
        }

        let (_to_share, to_access) = self.resolve_visible_share(peer, &to_share_name).await?;
        if !to_access.can_write() {
            return Err(CrodefError::PermissionDenied(format!(
                "destination share '{to_share_name}' is read-only"
            )));
        }

        if from_share_name != to_share_name {
            return Err(CrodefError::Unsupported(
                "cross-share rename is not supported".into(),
            ));
        }

        let backend = self.backend_for_share(&from_share).await?;
        backend.rename(&from_rel, &to_rel).await
    }

    async fn truncate(&self, peer: &DeviceId, virtual_path: &str, new_size: u64) -> Result<()> {
        let (backend, rel_path) = self.resolve_writable_target(peer, virtual_path).await?;
        backend.truncate(&rel_path, new_size).await
    }
}

fn virtual_root_metadata() -> VfsMetadata {
    VfsMetadata {
        kind: crodef_types::VfsNodeKind::Directory,
        size: 0,
        permissions: 0o555,
        modified_unix: 0,
        accessed_unix: None,
        created_unix: None,
        readonly: true,
    }
}

fn apply_readonly_mask(meta: &mut VfsMetadata, access: AccessLevel) {
    if !access.can_write() {
        meta.readonly = true;
        meta.permissions &= !0o222;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;

    async fn setup_vfs_fixture() -> (tempfile::TempDir, VirtualFs, DeviceId, DeviceId) {
        let dir = tempfile::tempdir().unwrap();
        let ro_root = dir.path().join("ro_photos");
        let rw_root = dir.path().join("rw_docs");
        let hidden_root = dir.path().join("hidden_secret");
        let outside_dir = dir.path().join("outside");
        fs::create_dir_all(&ro_root).unwrap();
        fs::create_dir_all(&rw_root).unwrap();
        fs::create_dir_all(&hidden_root).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        fs::write(ro_root.join("pic.jpg"), b"JPEGDATA").unwrap();
        fs::write(hidden_root.join("keys.txt"), b"PRIVATE").unwrap();
        fs::write(outside_dir.join("etc_passwd"), b"root:x:0:0").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside_dir.join("etc_passwd"),
                rw_root.join("escape_link"),
            )
            .unwrap();
        }

        let peer = DeviceId::new("peer-alpha");
        let admin = DeviceId::new("peer-admin");

        let registry = Arc::new(ShareRegistry::open(dir.path().join("shares.json")).unwrap());

        let mut ro_acl = BTreeMap::new();
        ro_acl.insert(peer.clone(), AccessLevel::ReadOnly);
        registry
            .add_share(SharedFolder {
                id: ShareId::new("sh_ro"),
                name: "Photos".into(),
                backend: ShareBackend::PosixPath(ro_root),
                default_access: AccessLevel::None,
                per_device_access: ro_acl,
                enabled: true,
            })
            .await
            .unwrap();

        let mut rw_acl = BTreeMap::new();
        rw_acl.insert(peer.clone(), AccessLevel::ReadWrite);
        registry
            .add_share(SharedFolder {
                id: ShareId::new("sh_rw"),
                name: "Docs".into(),
                backend: ShareBackend::PosixPath(rw_root),
                default_access: AccessLevel::None,
                per_device_access: rw_acl,
                enabled: true,
            })
            .await
            .unwrap();

        let mut hidden_acl = BTreeMap::new();
        hidden_acl.insert(admin.clone(), AccessLevel::ReadWrite);
        registry
            .add_share(SharedFolder {
                id: ShareId::new("sh_hidden"),
                name: "Vault".into(),
                backend: ShareBackend::PosixPath(hidden_root),
                default_access: AccessLevel::None,
                per_device_access: hidden_acl,
                enabled: true,
            })
            .await
            .unwrap();

        let vfs = VirtualFs::new(registry);
        (dir, vfs, peer, admin)
    }

    #[tokio::test]
    async fn vfs_hides_none_shares_and_enforces_root_and_readonly_acls() {
        let (_dir, vfs, peer, _admin) = setup_vfs_fixture().await;

        // Virtual root / readdir lists ONLY Docs and Photos, NOT Vault (AccessLevel::None).
        let root_entries = vfs.readdir(&peer, "/").await.unwrap();
        let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Docs", "Photos"]);

        let list = vfs.list_shares(&peer).await.unwrap();
        assert_eq!(list.len(), 2);

        // Hidden share Vault is invisible in stat, readdir, read_at, and access_for.
        assert_eq!(vfs.access_for(&peer, "/Vault").await.unwrap(), AccessLevel::None);
        assert!(matches!(
            vfs.stat(&peer, "/Vault").await,
            Err(CrodefError::NotFound(_))
        ));
        assert!(matches!(
            vfs.stat(&peer, "/Vault/keys.txt").await,
            Err(CrodefError::NotFound(_))
        ));
        assert!(matches!(
            vfs.readdir(&peer, "/Vault").await,
            Err(CrodefError::NotFound(_))
        ));
        assert!(matches!(
            vfs.read_at(&peer, "/Vault/keys.txt", 0, 10).await,
            Err(CrodefError::NotFound(_))
        ));

        // Virtual root / rejects all mutations with PermissionDenied.
        let root_meta = vfs.stat(&peer, "/").await.unwrap();
        assert!(root_meta.readonly);
        assert!(matches!(
            vfs.create_file(&peer, "/top.txt", 0o644, true).await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.mkdir(&peer, "/NewShare", 0o755).await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.write_at(&peer, "/", 0, b"x").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.remove_dir(&peer, "/Docs").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.remove_file(&peer, "/Photos").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.rename(&peer, "/Docs", "/Docs2").await,
            Err(CrodefError::PermissionDenied(_))
        ));

        // ReadOnly share allows stat, readdir, read_at, and marks metadata readonly.
        let pic_meta = vfs.stat(&peer, "/Photos/pic.jpg").await.unwrap();
        assert!(pic_meta.readonly);
        assert_eq!(
            vfs.read_at(&peer, "/Photos/pic.jpg", 0, 100).await.unwrap(),
            b"JPEGDATA"
        );

        // ReadOnly share rejects ALL mutations with PermissionDenied.
        assert!(matches!(
            vfs.write_at(&peer, "/Photos/pic.jpg", 0, b"X").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.create_file(&peer, "/Photos/new.jpg", 0o644, true).await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.mkdir(&peer, "/Photos/sub", 0o755).await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.remove_file(&peer, "/Photos/pic.jpg").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.remove_dir(&peer, "/Photos/sub").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.rename(&peer, "/Photos/pic.jpg", "/Photos/pic2.jpg").await,
            Err(CrodefError::PermissionDenied(_))
        ));
        assert!(matches!(
            vfs.truncate(&peer, "/Photos/pic.jpg", 0).await,
            Err(CrodefError::PermissionDenied(_))
        ));
    }

    #[tokio::test]
    async fn vfs_readwrite_full_crud_and_escape_blocking() {
        let (_dir, vfs, peer, _admin) = setup_vfs_fixture().await;

        // ReadWrite CRUD + random-offset read_at/write_at + truncate.
        vfs.mkdir(&peer, "/Docs/notes", 0o755).await.unwrap();
        vfs.create_file(&peer, "/Docs/notes/todo.txt", 0o644, true)
            .await
            .unwrap();
        assert_eq!(
            vfs.write_at(&peer, "/Docs/notes/todo.txt", 0, b"alpha")
                .await
                .unwrap(),
            5
        );
        assert_eq!(
            vfs.write_at(&peer, "/Docs/notes/todo.txt", 5, b"-omega")
                .await
                .unwrap(),
            6
        );
        assert_eq!(
            vfs.read_at(&peer, "/Docs/notes/todo.txt", 6, 5)
                .await
                .unwrap(),
            b"omega"
        );
        vfs.truncate(&peer, "/Docs/notes/todo.txt", 5)
            .await
            .unwrap();
        assert_eq!(
            vfs.read_at(&peer, "/Docs/notes/todo.txt", 0, 20)
                .await
                .unwrap(),
            b"alpha"
        );
        vfs.rename(&peer, "/Docs/notes/todo.txt", "/Docs/notes/done.txt")
            .await
            .unwrap();
        vfs.remove_file(&peer, "/Docs/notes/done.txt")
            .await
            .unwrap();
        vfs.remove_dir(&peer, "/Docs/notes").await.unwrap();

        // Traversal blocked.
        assert!(matches!(
            vfs.stat(&peer, "/Docs/../../etc/passwd").await,
            Err(CrodefError::PathTraversal(_))
        ));
        assert!(matches!(
            vfs.read_at(&peer, "../../etc/passwd", 0, 10).await,
            Err(CrodefError::PathTraversal(_))
        ));

        // Symlink escape blocked.
        #[cfg(unix)]
        assert!(matches!(
            vfs.read_at(&peer, "/Docs/escape_link", 0, 10).await,
            Err(CrodefError::SymlinkEscape(_))
        ));
    }

    #[tokio::test]
    async fn vfs_with_trust_store_rejects_revoked_and_unknown_peers() {
        let dir = tempfile::tempdir().unwrap();
        let rw_root = dir.path().join("docs");
        fs::create_dir_all(&rw_root).unwrap();
        fs::write(rw_root.join("a.txt"), b"hello").unwrap();

        let peer = DeviceId::new("trusted-peer");
        let unknown = DeviceId::new("unknown-peer");

        struct MockTrust(RwLock<BTreeMap<DeviceId, TrustedDevice>>);
        #[async_trait::async_trait]
        impl TrustStoreBackend for MockTrust {
            async fn get_device(&self, id: &DeviceId) -> Result<Option<TrustedDevice>> {
                Ok(self.0.read().await.get(id).cloned())
            }
            async fn list_devices(&self) -> Result<Vec<TrustedDevice>> {
                Ok(self.0.read().await.values().cloned().collect())
            }
            async fn upsert_device(&self, device: TrustedDevice) -> Result<()> {
                self.0.write().await.insert(device.id.clone(), device);
                Ok(())
            }
            async fn revoke_device(&self, id: &DeviceId) -> Result<bool> {
                let mut g = self.0.write().await;
                if let Some(d) = g.get_mut(id) {
                    d.revoked = true;
                    return Ok(true);
                }
                Ok(false)
            }
            async fn update_last_seen(&self, _id: &DeviceId, _ts: u64) -> Result<()> {
                Ok(())
            }
        }

        let mut map = BTreeMap::new();
        map.insert(
            peer.clone(),
            TrustedDevice {
                id: peer.clone(),
                name: "Peer".into(),
                os: crodef_types::OsType::Linux,
                ed25519_pubkey: [1u8; 32],
                fingerprint: "1111-1111-1111-1111".into(),
                paired_at_unix: 1,
                last_seen_unix: None,
                last_addrs: Vec::new(),
                default_access: AccessLevel::ReadOnly,
                revoked: false,
            },
        );
        let trust = Arc::new(MockTrust(RwLock::new(map)));

        let reg = Arc::new(ShareRegistry::in_memory());
        reg.add_share(SharedFolder {
            id: ShareId::new("sh_docs"),
            name: "Docs".into(),
            backend: ShareBackend::PosixPath(rw_root),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();

        let vfs = VirtualFs::with_trust_store(reg, trust.clone());

        // Unknown peer rejected.
        assert!(matches!(
            vfs.list_shares(&unknown).await,
            Err(CrodefError::UntrustedPeer(_))
        ));

        // Trusted peer with default_access = ReadOnly gets min(ReadWrite, ReadOnly) = ReadOnly.
        assert_eq!(
            vfs.access_for(&peer, "/Docs").await.unwrap(),
            AccessLevel::ReadOnly
        );
        assert!(matches!(
            vfs.write_at(&peer, "/Docs/a.txt", 0, b"nope").await,
            Err(CrodefError::PermissionDenied(_))
        ));

        // Revoked peer rejected immediately.
        trust.revoke_device(&peer).await.unwrap();
        assert!(matches!(
            vfs.stat(&peer, "/Docs/a.txt").await,
            Err(CrodefError::UntrustedPeer(_))
        ));
    }
}
