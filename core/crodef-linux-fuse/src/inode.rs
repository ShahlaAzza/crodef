use std::collections::HashMap;
use std::ffi::OsStr;

use crodef_client::join_virtual_path;
use crodef_types::VfsNodeKind;
use fuse3::Errno;

/// FUSE root inode number (`/`).
pub const ROOT_INODE: u64 = 1;

#[derive(Debug, Clone)]
pub struct InodeEntry {
    pub path: String,
    pub parent_ino: u64,
    pub kind: VfsNodeKind,
    pub nlookup: u64,
    pub unlinked: bool,
}

/// Validates a single FUSE path component passed by the kernel (`lookup`, `create`, `mkdir`, etc.).
///
/// Rejects non-UTF-8 names, NUL bytes, path separators (`/` and `\`), and empty names.
pub fn validate_component_name(name: &OsStr) -> std::result::Result<&str, Errno> {
    let s = name.to_str().ok_or_else(|| Errno::from(libc::EINVAL))?;
    if s.is_empty() || s.contains('\0') || s.contains('/') {
        return Err(Errno::from(libc::EINVAL));
    }
    if s.contains('\\') {
        return Err(Errno::from(libc::EACCES));
    }
    Ok(s)
}

/// Bidirectional mapping between FUSE `u64` inode numbers and normalized virtual paths (`/`, `/Share/...`).
#[derive(Debug)]
pub struct InodeTable {
    next_ino: u64,
    entries: HashMap<u64, InodeEntry>,
    path_to_ino: HashMap<String, u64>,
}

impl Default for InodeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeTable {
    pub fn new() -> Self {
        let mut entries = HashMap::new();
        let mut path_to_ino = HashMap::new();
        entries.insert(
            ROOT_INODE,
            InodeEntry {
                path: "/".to_string(),
                parent_ino: ROOT_INODE,
                kind: VfsNodeKind::Directory,
                nlookup: 1,
                unlinked: false,
            },
        );
        path_to_ino.insert("/".to_string(), ROOT_INODE);
        Self {
            next_ino: ROOT_INODE + 1,
            entries,
            path_to_ino,
        }
    }

    /// Returns a cloned entry for `inode`, if present.
    pub fn get(&self, inode: u64) -> Option<InodeEntry> {
        self.entries.get(&inode).cloned()
    }

    /// Returns the active (non-unlinked) virtual path for `inode`, or `ENOENT` if missing/unlinked.
    pub fn active_path(&self, inode: u64) -> std::result::Result<String, Errno> {
        let entry = self
            .entries
            .get(&inode)
            .ok_or_else(|| Errno::from(libc::ENOENT))?;
        if entry.unlinked {
            return Err(Errno::from(libc::ENOENT));
        }
        Ok(entry.path.clone())
    }

    /// Returns the virtual path for `inode` even if unlinked (e.g. for `release`), or `ENOENT`.
    pub fn path_for_release(&self, inode: u64) -> Option<String> {
        self.entries.get(&inode).map(|e| e.path.clone())
    }

    /// Returns the parent inode for `inode` (`ROOT_INODE` for `/`).
    pub fn parent_inode(&self, inode: u64) -> u64 {
        self.entries
            .get(&inode)
            .map(|e| e.parent_ino)
            .unwrap_or(ROOT_INODE)
    }

    /// Resolves `(parent_ino, child_name)` into the child's normalized virtual path.
    pub fn child_path(&self, parent_ino: u64, child_name: &str) -> std::result::Result<String, Errno> {
        let parent_path = self.active_path(parent_ino)?;
        Ok(join_virtual_path(&parent_path, child_name))
    }

    fn alloc_inode(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        ino
    }

    /// Inserts or reuses an inode for `path` (e.g. from `lookup`, `create`, `mkdir`, `readdirplus`),
    /// optionally incrementing `nlookup`.
    ///
    /// If an existing mapped inode has a different `VfsNodeKind`, the old mapping is detached so a
    /// fresh inode number is issued without stale type confusion.
    pub fn register_path(
        &mut self,
        parent_ino: u64,
        path: String,
        kind: VfsNodeKind,
        increment_lookup: bool,
    ) -> u64 {
        if path == "/" {
            return ROOT_INODE;
        }

        if let Some(&existing_ino) = self.path_to_ino.get(&path) {
            let same_kind = self
                .entries
                .get(&existing_ino)
                .is_some_and(|e| !e.unlinked && e.kind == kind);
            if same_kind {
                if let Some(entry) = self.entries.get_mut(&existing_ino) {
                    entry.parent_ino = parent_ino;
                    if increment_lookup {
                        entry.nlookup = entry.nlookup.saturating_add(1);
                    }
                }
                return existing_ino;
            }
            self.detach_path(&path);
        }

        let ino = self.alloc_inode();
        self.path_to_ino.insert(path.clone(), ino);
        self.entries.insert(
            ino,
            InodeEntry {
                path,
                parent_ino,
                kind,
                nlookup: u64::from(increment_lookup),
                unlinked: false,
            },
        );
        ino
    }

    /// Marks `path` (and optionally its subtree if a directory) as unlinked/deleted, removing its
    /// path mapping immediately while preserving the `entries` record until `forget` drops
    /// `nlookup` to 0 (and no open handles remain).
    pub fn detach_path(&mut self, path: &str) {
        if path == "/" {
            return;
        }
        if let Some(ino) = self.path_to_ino.remove(path) {
            if let Some(entry) = self.entries.get_mut(&ino) {
                entry.unlinked = true;
                if entry.nlookup == 0 {
                    self.entries.remove(&ino);
                }
            }
        }
    }

    /// Detaches `path` and any cached descendants underneath `path/`.
    pub fn detach_subtree(&mut self, path: &str) {
        if path == "/" {
            return;
        }
        let prefix = format!("{path}/");
        let keys: Vec<String> = self
            .path_to_ino
            .keys()
            .filter(|k| k.as_str() == path || k.starts_with(&prefix))
            .cloned()
            .collect();
        for key in keys {
            self.detach_path(&key);
        }
    }

    /// Moves `old_path` and all cached descendants under `old_path/` to `new_path` while preserving
    /// inode numbers, and detaches any overwritten target at `new_path`.
    pub fn rename_subtree(&mut self, old_path: &str, new_path: &str, new_parent_ino: u64) {
        if old_path == "/" || new_path == "/" || old_path == new_path {
            return;
        }

        // Any previous node at `new_path` (including an overwritten empty dir) is replaced.
        self.detach_subtree(new_path);

        let old_prefix = format!("{old_path}/");
        let affected: Vec<(String, u64)> = self
            .path_to_ino
            .iter()
            .filter(|(k, _)| k.as_str() == old_path || k.starts_with(&old_prefix))
            .map(|(k, &ino)| (k.clone(), ino))
            .collect();

        for (src_path, _) in &affected {
            self.path_to_ino.remove(src_path);
        }

        for (src_path, ino) in affected {
            let dst_path = if src_path == old_path {
                new_path.to_string()
            } else {
                format!("{new_path}{}", &src_path[old_path.len()..])
            };
            if let Some(entry) = self.entries.get_mut(&ino) {
                entry.path = dst_path.clone();
                if src_path == old_path {
                    entry.parent_ino = new_parent_ino;
                }
            }
            self.path_to_ino.insert(dst_path, ino);
        }
    }

    /// Decrements `nlookup` for `inode`; removes the inode (and its path mapping if `!has_open_handles`)
    /// once `nlookup` reaches 0.
    pub fn forget(&mut self, inode: u64, nlookup: u64, has_open_handles: bool) {
        if inode == ROOT_INODE {
            return;
        }
        let Some(entry) = self.entries.get_mut(&inode) else {
            return;
        };
        entry.nlookup = entry.nlookup.saturating_sub(nlookup);
        if entry.nlookup == 0 && !has_open_handles {
            let removed = self.entries.remove(&inode);
            if let Some(ent) = removed {
                if !ent.unlinked && self.path_to_ino.get(&ent.path) == Some(&inode) {
                    self.path_to_ino.remove(&ent.path);
                }
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_inode_is_one_and_immortal() {
        let mut table = InodeTable::new();
        assert_eq!(table.active_path(ROOT_INODE).unwrap(), "/");
        assert_eq!(table.parent_inode(ROOT_INODE), ROOT_INODE);
        table.forget(ROOT_INODE, 100, false);
        assert_eq!(table.active_path(ROOT_INODE).unwrap(), "/");
        table.detach_path("/");
        assert_eq!(table.active_path(ROOT_INODE).unwrap(), "/");
    }

    #[test]
    fn rename_subtree_preserves_inodes_and_updates_descendants() {
        let mut table = InodeTable::new();
        let rw = table.register_path(ROOT_INODE, "/rw".into(), VfsNodeKind::Directory, true);
        let dir = table.register_path(rw, "/rw/dir1".into(), VfsNodeKind::Directory, true);
        let sub = table.register_path(dir, "/rw/dir1/sub".into(), VfsNodeKind::Directory, true);
        let file = table.register_path(sub, "/rw/dir1/sub/a.txt".into(), VfsNodeKind::File, true);
        let target_old = table.register_path(rw, "/rw/dir2".into(), VfsNodeKind::Directory, true);

        table.rename_subtree("/rw/dir1", "/rw/dir2", rw);

        assert_eq!(table.active_path(dir).unwrap(), "/rw/dir2");
        assert_eq!(table.active_path(sub).unwrap(), "/rw/dir2/sub");
        assert_eq!(table.active_path(file).unwrap(), "/rw/dir2/sub/a.txt");
        assert_eq!(table.active_path(target_old), Err(Errno::from(libc::ENOENT)));

        // Lookup by path resolves to the preserved inode numbers.
        let dir_again =
            table.register_path(rw, "/rw/dir2".into(), VfsNodeKind::Directory, false);
        let file_again =
            table.register_path(sub, "/rw/dir2/sub/a.txt".into(), VfsNodeKind::File, false);
        assert_eq!(dir_again, dir);
        assert_eq!(file_again, file);

        // Overwritten old target stays until forgotten, then disappears.
        table.forget(target_old, 1, false);
        assert!(table.get(target_old).is_none());
    }

    #[test]
    fn detach_and_forget_lifecycle() {
        let mut table = InodeTable::new();
        let rw = table.register_path(ROOT_INODE, "/rw".into(), VfsNodeKind::Directory, true);
        let f = table.register_path(rw, "/rw/file.txt".into(), VfsNodeKind::File, true);
        // Bump lookup once more.
        let f2 = table.register_path(rw, "/rw/file.txt".into(), VfsNodeKind::File, true);
        assert_eq!(f, f2);

        table.detach_path("/rw/file.txt");
        assert_eq!(table.active_path(f), Err(Errno::from(libc::ENOENT)));
        // Still tracked while nlookup == 2.
        assert!(table.get(f).is_some());

        table.forget(f, 1, false);
        assert!(table.get(f).is_some());

        table.forget(f, 1, false);
        assert!(table.get(f).is_none());
        assert_eq!(table.len(), 2); // root + /rw
    }

    #[test]
    fn validates_component_names() {
        assert_eq!(validate_component_name(OsStr::new("hello.txt")), Ok("hello.txt"));
        assert!(validate_component_name(OsStr::new("")).is_err());
        assert!(validate_component_name(OsStr::new("a/b")).is_err());
        assert!(validate_component_name(OsStr::new("a\\b")).is_err());
        assert!(validate_component_name(OsStr::new("a\0b")).is_err());
    }
}
