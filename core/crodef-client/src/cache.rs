use std::collections::HashMap;
use std::time::{Duration, Instant};

use crodef_types::{CrodefError, Result, VfsDirEntry, VfsMetadata};
use tokio::sync::RwLock;

/// Normalizes a remote VFS virtual path for cache keying and SFTP calls.
pub fn normalize_remote_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(CrodefError::InvalidInput("NUL byte in path".into()));
    }
    if raw.contains('\\') {
        return Err(CrodefError::PathTraversal(
            "backslash separator not permitted in virtual path".into(),
        ));
    }
    if raw.is_empty() || raw == "." || raw == "./" {
        return Ok("/".to_string());
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(CrodefError::PathTraversal(format!(
                    "parent traversal ('..') blocked in virtual path: {raw}"
                )));
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

pub fn parent_virtual_path(norm: &str) -> Option<String> {
    if norm == "/" {
        return None;
    }
    match norm.rfind('/') {
        Some(0) | None => Some("/".to_string()),
        Some(idx) => Some(norm[..idx].to_string()),
    }
}

pub fn join_virtual_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

#[derive(Clone)]
struct CacheEntry<T> {
    value: T,
    expires_at: Instant,
}

#[derive(Default)]
struct CacheInner {
    stats: HashMap<String, CacheEntry<VfsMetadata>>,
    negatives: HashMap<String, Instant>,
    dirs: HashMap<String, CacheEntry<Vec<VfsDirEntry>>>,
}

/// Short-TTL cache for remote `stat`, `ENOENT`, and `readdir` responses with immediate
/// local-mutation and `SharesUpdated` invalidation.
pub struct MetadataCache {
    ttl: Duration,
    negative_ttl: Duration,
    inner: RwLock<CacheInner>,
}

impl MetadataCache {
    pub fn new(ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            ttl,
            negative_ttl,
            inner: RwLock::new(CacheInner::default()),
        }
    }

    pub async fn get_stat(&self, path: &str) -> Option<std::result::Result<VfsMetadata, ()>> {
        if self.ttl.is_zero() {
            return None;
        }
        let now = Instant::now();
        let guard = self.inner.read().await;
        if let Some(entry) = guard.stats.get(path) {
            if now < entry.expires_at {
                return Some(Ok(entry.value.clone()));
            }
        }
        if !self.negative_ttl.is_zero() {
            if let Some(&exp) = guard.negatives.get(path) {
                if now < exp {
                    return Some(Err(()));
                }
            }
        }
        None
    }

    pub async fn put_stat(&self, path: &str, meta: VfsMetadata) {
        if self.ttl.is_zero() {
            return;
        }
        let mut guard = self.inner.write().await;
        guard.negatives.remove(path);
        guard.stats.insert(
            path.to_string(),
            CacheEntry {
                value: meta,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }

    pub async fn put_not_found(&self, path: &str) {
        if self.negative_ttl.is_zero() {
            return;
        }
        let mut guard = self.inner.write().await;
        guard.stats.remove(path);
        guard
            .negatives
            .insert(path.to_string(), Instant::now() + self.negative_ttl);
    }

    pub async fn get_readdir(&self, path: &str) -> Option<Vec<VfsDirEntry>> {
        if self.ttl.is_zero() {
            return None;
        }
        let now = Instant::now();
        let guard = self.inner.read().await;
        guard.dirs.get(path).and_then(|entry| {
            if now < entry.expires_at {
                Some(entry.value.clone())
            } else {
                None
            }
        })
    }

    pub async fn put_readdir(&self, path: &str, entries: &[VfsDirEntry]) {
        if self.ttl.is_zero() {
            return;
        }
        let exp = Instant::now() + self.ttl;
        let mut guard = self.inner.write().await;
        guard.negatives.remove(path);
        guard.dirs.insert(
            path.to_string(),
            CacheEntry {
                value: entries.to_vec(),
                expires_at: exp,
            },
        );
        for entry in entries {
            let child_path = join_virtual_path(path, &entry.name);
            guard.negatives.remove(&child_path);
            guard.stats.insert(
                child_path,
                CacheEntry {
                    value: entry.metadata.clone(),
                    expires_at: exp,
                },
            );
        }
    }

    /// Synchronously invalidates `path` and its parent directory on local mutations.
    pub async fn invalidate_path(&self, path: &str) {
        let mut guard = self.inner.write().await;
        guard.stats.remove(path);
        guard.negatives.remove(path);
        guard.dirs.remove(path);
        if let Some(parent) = parent_virtual_path(path) {
            guard.stats.remove(&parent);
            guard.dirs.remove(&parent);
            guard.negatives.remove(&parent);
        }
    }

    /// Synchronously invalidates `path`, its parent, and all descendant cached paths.
    pub async fn invalidate_subtree(&self, path: &str) {
        let prefix = if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        };
        let mut guard = self.inner.write().await;
        guard
            .stats
            .retain(|k, _| k != path && !k.starts_with(&prefix));
        guard
            .negatives
            .retain(|k, _| k != path && !k.starts_with(&prefix));
        guard
            .dirs
            .retain(|k, _| k != path && !k.starts_with(&prefix));
        if let Some(parent) = parent_virtual_path(path) {
            guard.stats.remove(&parent);
            guard.dirs.remove(&parent);
            guard.negatives.remove(&parent);
        }
    }

    /// Clears the entire metadata and directory cache (e.g. on `SharesUpdated` or reconnect).
    pub async fn invalidate_all(&self) {
        let mut guard = self.inner.write().await;
        guard.stats.clear();
        guard.negatives.clear();
        guard.dirs.clear();
    }
}
