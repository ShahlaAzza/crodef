use crate::error::Result;
use crate::types::{
    AccessLevel, DeviceId, RemoteShareInfo, TrustedDevice, VfsDirEntry, VfsMetadata, VfsStatFs,
};
use async_trait::async_trait;
use std::path::Path;

/// Persistence contract for paired peer identities and public key pinning.
#[async_trait]
pub trait TrustStoreBackend: Send + Sync {
    /// Returns the trusted device record for `id`, if present.
    async fn get_device(&self, id: &DeviceId) -> Result<Option<TrustedDevice>>;

    /// Lists all paired devices in the store.
    async fn list_devices(&self) -> Result<Vec<TrustedDevice>>;

    /// Inserts or updates a trusted device record.
    async fn upsert_device(&self, device: TrustedDevice) -> Result<()>;

    /// Revokes trust for `id`. Returns `true` if a device existed and was updated/revoked.
    async fn revoke_device(&self, id: &DeviceId) -> Result<bool>;

    /// Updates the `last_seen_unix` timestamp for an already paired device.
    async fn update_last_seen(&self, id: &DeviceId, timestamp_unix: u64) -> Result<()>;
}

/// Low-level local host storage backend (POSIX path or Android SAF bridge).
#[async_trait]
pub trait HostStorageBackend: Send + Sync {
    async fn stat(&self, rel_path: &Path) -> Result<VfsMetadata>;
    async fn readdir(&self, rel_path: &Path) -> Result<Vec<VfsDirEntry>>;
    async fn read_at(&self, rel_path: &Path, offset: u64, len: u32) -> Result<Vec<u8>>;
    async fn write_at(&self, rel_path: &Path, offset: u64, data: &[u8]) -> Result<u32>;
    async fn create_file(&self, rel_path: &Path, permissions: u32, truncate: bool) -> Result<()>;
    async fn mkdir(&self, rel_path: &Path, permissions: u32) -> Result<()>;
    async fn remove_file(&self, rel_path: &Path) -> Result<()>;
    async fn remove_dir(&self, rel_path: &Path) -> Result<()>;
    async fn rename(&self, from_rel_path: &Path, to_rel_path: &Path) -> Result<()>;
    async fn truncate(&self, rel_path: &Path, new_size: u64) -> Result<()>;
}

/// Server-side VFS router that enforces per-device ACLs and path sandboxing over virtual paths
/// (`/`, `/<ShareName>`, `/<ShareName>/...`).
#[async_trait]
pub trait VfsRouter: Send + Sync {
    /// Lists shares visible to `peer` with their effective access levels.
    async fn list_shares(&self, peer: &DeviceId) -> Result<Vec<RemoteShareInfo>>;

    /// Returns the effective `AccessLevel` of `peer` for `virtual_path`.
    async fn access_for(&self, peer: &DeviceId, virtual_path: &str) -> Result<AccessLevel>;

    async fn stat(&self, peer: &DeviceId, virtual_path: &str) -> Result<VfsMetadata>;
    async fn readdir(&self, peer: &DeviceId, virtual_path: &str) -> Result<Vec<VfsDirEntry>>;
    async fn read_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>>;
    async fn write_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u32>;
    async fn create_file(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        permissions: u32,
        truncate: bool,
    ) -> Result<()>;
    async fn mkdir(&self, peer: &DeviceId, virtual_path: &str, permissions: u32) -> Result<()>;
    async fn remove_file(&self, peer: &DeviceId, virtual_path: &str) -> Result<()>;
    async fn remove_dir(&self, peer: &DeviceId, virtual_path: &str) -> Result<()>;
    async fn rename(
        &self,
        peer: &DeviceId,
        from_virtual_path: &str,
        to_virtual_path: &str,
    ) -> Result<()>;
    async fn truncate(&self, peer: &DeviceId, virtual_path: &str, new_size: u64) -> Result<()>;
}

/// Client-side remote filesystem contract consumed by FUSE3, WinFsp, Android DocumentsProvider, and CLI.
#[async_trait]
pub trait RemoteFsClient: Send + Sync {
    async fn stat(&self, path: &str) -> Result<VfsMetadata>;
    async fn readdir(&self, path: &str) -> Result<Vec<VfsDirEntry>>;
    async fn read_at(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>>;
    async fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32>;
    async fn create(&self, path: &str, permissions: u32, truncate: bool) -> Result<()>;
    async fn mkdir(&self, path: &str, permissions: u32) -> Result<()>;
    async fn unlink(&self, path: &str) -> Result<()>;
    async fn rmdir(&self, path: &str) -> Result<()>;
    async fn rename(&self, from: &str, to: &str) -> Result<()>;
    async fn truncate(&self, path: &str, new_size: u64) -> Result<()>;
    async fn statfs(&self, path: &str) -> Result<VfsStatFs>;
}
