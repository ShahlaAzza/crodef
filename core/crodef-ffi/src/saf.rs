use async_trait::async_trait;
use crodef_types::{HostStorageBackend, Result, VfsDirEntry, VfsMetadata};
use std::path::Path;
use std::sync::Arc;

/// Platform-agnostic async dispatcher invoked by [`SafBackendAdapter`] for Android SAF
/// `ShareBackend::AndroidSaf { tree_uri }` shares.
///
/// On Android (`#[cfg(target_os = "android")]`), this is backed by reverse-JNI callbacks into
/// `dev.crodef.app.SafStorageBridge`; on desktop or in unit tests, a mock/custom dispatcher
/// can be plugged in cleanly.
#[async_trait]
pub trait SafBridgeDispatcher: Send + Sync {
    async fn stat(&self, tree_uri: &str, rel_path: &Path) -> Result<VfsMetadata>;
    async fn readdir(&self, tree_uri: &str, rel_path: &Path) -> Result<Vec<VfsDirEntry>>;
    async fn read_at(
        &self,
        tree_uri: &str,
        rel_path: &Path,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>>;
    async fn write_at(
        &self,
        tree_uri: &str,
        rel_path: &Path,
        offset: u64,
        data: &[u8],
    ) -> Result<u32>;
    async fn create_file(
        &self,
        tree_uri: &str,
        rel_path: &Path,
        permissions: u32,
        truncate: bool,
    ) -> Result<()>;
    async fn mkdir(&self, tree_uri: &str, rel_path: &Path, permissions: u32) -> Result<()>;
    async fn remove_file(&self, tree_uri: &str, rel_path: &Path) -> Result<()>;
    async fn remove_dir(&self, tree_uri: &str, rel_path: &Path) -> Result<()>;
    async fn rename(
        &self,
        tree_uri: &str,
        from_rel_path: &Path,
        to_rel_path: &Path,
    ) -> Result<()>;
    async fn truncate(&self, tree_uri: &str, rel_path: &Path, new_size: u64) -> Result<()>;
}

/// [`HostStorageBackend`] adapter bound to a single SAF `tree_uri` and backed by a
/// [`SafBridgeDispatcher`] (e.g. `AndroidSafBackend` over JNI).
pub struct SafBackendAdapter {
    tree_uri: String,
    dispatcher: Arc<dyn SafBridgeDispatcher>,
}

impl SafBackendAdapter {
    pub fn new(tree_uri: impl Into<String>, dispatcher: Arc<dyn SafBridgeDispatcher>) -> Self {
        Self {
            tree_uri: tree_uri.into(),
            dispatcher,
        }
    }

    pub fn tree_uri(&self) -> &str {
        &self.tree_uri
    }
}

#[async_trait]
impl HostStorageBackend for SafBackendAdapter {
    async fn stat(&self, rel_path: &Path) -> Result<VfsMetadata> {
        self.dispatcher.stat(&self.tree_uri, rel_path).await
    }

    async fn readdir(&self, rel_path: &Path) -> Result<Vec<VfsDirEntry>> {
        self.dispatcher.readdir(&self.tree_uri, rel_path).await
    }

    async fn read_at(&self, rel_path: &Path, offset: u64, len: u32) -> Result<Vec<u8>> {
        self.dispatcher
            .read_at(&self.tree_uri, rel_path, offset, len)
            .await
    }

    async fn write_at(&self, rel_path: &Path, offset: u64, data: &[u8]) -> Result<u32> {
        self.dispatcher
            .write_at(&self.tree_uri, rel_path, offset, data)
            .await
    }

    async fn create_file(&self, rel_path: &Path, permissions: u32, truncate: bool) -> Result<()> {
        self.dispatcher
            .create_file(&self.tree_uri, rel_path, permissions, truncate)
            .await
    }

    async fn mkdir(&self, rel_path: &Path, permissions: u32) -> Result<()> {
        self.dispatcher
            .mkdir(&self.tree_uri, rel_path, permissions)
            .await
    }

    async fn remove_file(&self, rel_path: &Path) -> Result<()> {
        self.dispatcher.remove_file(&self.tree_uri, rel_path).await
    }

    async fn remove_dir(&self, rel_path: &Path) -> Result<()> {
        self.dispatcher.remove_dir(&self.tree_uri, rel_path).await
    }

    async fn rename(&self, from_rel_path: &Path, to_rel_path: &Path) -> Result<()> {
        self.dispatcher
            .rename(&self.tree_uri, from_rel_path, to_rel_path)
            .await
    }

    async fn truncate(&self, rel_path: &Path, new_size: u64) -> Result<()> {
        self.dispatcher
            .truncate(&self.tree_uri, rel_path, new_size)
            .await
    }
}
