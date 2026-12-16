use crate::path_util::validate_relative_path;
use crodef_types::{
    CrodefError, HostStorageBackend, Result, VfsDirEntry, VfsMetadata, VfsNodeKind, VfsStatFs,
};
use std::fs::{self, OpenOptions};
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Maximum bytes read in a single chunk when caller requests a large range, protecting memory
/// against oversized `len` requests on small files.
const MAX_SINGLE_READ_ALLOC: usize = 16 * 1024 * 1024;

/// Local POSIX/OS directory backend implementing [`HostStorageBackend`] with strict canonical
/// containment, `O_NOFOLLOW` protection on Unix, and symlink-escape blocking.
#[derive(Debug, Clone)]
pub struct LocalPosixBackend {
    root_canon: PathBuf,
}

impl LocalPosixBackend {
    /// Creates a new backend confined strictly within `root` (canonicalized at construction).
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root_ref = root.as_ref();
        let root_canon = fs::canonicalize(root_ref).map_err(|e| {
            CrodefError::from_io_classified(e, format!("canonicalize share root {}", root_ref.display()))
        })?;
        let meta = fs::metadata(&root_canon).map_err(|e| {
            CrodefError::from_io_classified(e, format!("stat share root {}", root_canon.display()))
        })?;
        if !meta.is_dir() {
            return Err(CrodefError::NotADirectory(format!(
                "share root is not a directory: {}",
                root_canon.display()
            )));
        }
        Ok(Self { root_canon })
    }

    /// Returns the canonicalized filesystem root path of this share.
    pub fn root_canon(&self) -> &Path {
        &self.root_canon
    }

    /// Queries filesystem capacity metrics (`statvfs` on Unix) for this share root.
    pub async fn statfs(&self) -> Result<VfsStatFs> {
        let root = self.root_canon.clone();
        run_blocking(move || query_statfs(&root)).await
    }

    /// Resolves an existing `rel_path`, walking each component to reject symlink escapes and
    /// verifying final canonical containment inside `self.root_canon`.
    fn resolve_existing(&self, rel_path: &Path) -> Result<PathBuf> {
        let segments = validate_relative_path(rel_path)?;
        if segments.is_empty() {
            return Ok(self.root_canon.clone());
        }

        let mut cur = self.root_canon.clone();
        for seg in &segments {
            cur.push(seg);
            let sym_meta = fs::symlink_metadata(&cur).map_err(|e| {
                CrodefError::from_io_classified(e, format!("stat {}", cur.display()))
            })?;

            if sym_meta.file_type().is_symlink() {
                cur = self.resolve_symlink_contained(&cur)?;
            }
        }

        let final_canon = fs::canonicalize(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound && self.is_dangling_escape(&cur) {
                return CrodefError::SymlinkEscape(format!(
                    "symlink points outside share root: {}",
                    cur.display()
                ));
            }
            CrodefError::from_io_classified(e, format!("canonicalize {}", cur.display()))
        })?;

        if !final_canon.starts_with(&self.root_canon) {
            return Err(CrodefError::SymlinkEscape(format!(
                "resolved path {} escapes share root {}",
                final_canon.display(),
                self.root_canon.display()
            )));
        }

        Ok(final_canon)
    }

    /// Resolves the parent directory of `rel_path` (verifying containment and symlink safety)
    /// and validates the terminal component. Rejects empty `rel_path` (root itself).
    fn resolve_parent_and_leaf(&self, rel_path: &Path) -> Result<(PathBuf, String)> {
        let segments = validate_relative_path(rel_path)?;
        let Some((leaf, parent_segs)) = segments.split_last() else {
            return Err(CrodefError::PermissionDenied(
                "cannot modify or delete share root directory".into(),
            ));
        };

        let mut parent = self.root_canon.clone();
        for seg in parent_segs {
            parent.push(seg);
            let sym_meta = fs::symlink_metadata(&parent).map_err(|e| {
                CrodefError::from_io_classified(e, format!("stat parent {}", parent.display()))
            })?;
            if sym_meta.file_type().is_symlink() {
                parent = self.resolve_symlink_contained(&parent)?;
            } else if !sym_meta.is_dir() {
                return Err(CrodefError::NotADirectory(format!(
                    "parent is not a directory: {}",
                    parent.display()
                )));
            }
        }

        let parent_canon = fs::canonicalize(&parent).map_err(|e| {
            CrodefError::from_io_classified(e, format!("canonicalize parent {}", parent.display()))
        })?;
        if !parent_canon.starts_with(&self.root_canon) {
            return Err(CrodefError::SymlinkEscape(format!(
                "parent path {} escapes share root",
                parent_canon.display()
            )));
        }
        if !fs::metadata(&parent_canon)?.is_dir() {
            return Err(CrodefError::NotADirectory(format!(
                "parent is not a directory: {}",
                parent_canon.display()
            )));
        }

        // Check if the leaf itself already exists as an escaping symlink.
        let candidate = parent_canon.join(leaf);
        if let Ok(sym_meta) = fs::symlink_metadata(&candidate) {
            if sym_meta.file_type().is_symlink() {
                let _ = self.resolve_symlink_contained(&candidate)?;
            }
        }

        Ok((parent_canon, leaf.clone()))
    }

    /// Resolves a symlink and verifies its canonical target stays inside `self.root_canon`.
    fn resolve_symlink_contained(&self, symlink_path: &Path) -> Result<PathBuf> {
        match fs::canonicalize(symlink_path) {
            Ok(canon) => {
                if !canon.starts_with(&self.root_canon) {
                    return Err(CrodefError::SymlinkEscape(format!(
                        "symlink {} targets {} outside share root {}",
                        symlink_path.display(),
                        canon.display(),
                        self.root_canon.display()
                    )));
                }
                Ok(canon)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if self.is_dangling_escape(symlink_path) {
                    Err(CrodefError::SymlinkEscape(format!(
                        "dangling symlink {} points outside share root",
                        symlink_path.display()
                    )))
                } else {
                    Err(CrodefError::NotFound(format!(
                        "dangling symlink target not found: {}",
                        symlink_path.display()
                    )))
                }
            }
            Err(err) => Err(CrodefError::from_io_classified(
                err,
                format!("resolve symlink {}", symlink_path.display()),
            )),
        }
    }

    /// Best-effort lexical check on a dangling symlink target to determine if it points outside `root_canon`.
    fn is_dangling_escape(&self, symlink_path: &Path) -> bool {
        let Ok(target) = fs::read_link(symlink_path) else {
            return true;
        };
        let combined = if target.is_absolute() {
            target
        } else {
            symlink_path
                .parent()
                .unwrap_or(&self.root_canon)
                .join(target)
        };
        match lexical_normalize(&combined) {
            Some(norm) => !norm.starts_with(&self.root_canon),
            None => true,
        }
    }
}

#[async_trait::async_trait]
impl HostStorageBackend for LocalPosixBackend {
    async fn stat(&self, rel_path: &Path) -> Result<VfsMetadata> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let target = backend.resolve_existing(&rel)?;
            let meta = fs::metadata(&target).map_err(|e| {
                CrodefError::from_io_classified(e, format!("stat {}", target.display()))
            })?;
            Ok(fs_metadata_to_vfs(&meta))
        })
        .await
    }

    async fn readdir(&self, rel_path: &Path) -> Result<Vec<VfsDirEntry>> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let dir_canon = backend.resolve_existing(&rel)?;
            let dir_meta = fs::metadata(&dir_canon)?;
            if !dir_meta.is_dir() {
                return Err(CrodefError::NotADirectory(format!(
                    "not a directory: {}",
                    dir_canon.display()
                )));
            }

            let mut entries = Vec::new();
            let rd = fs::read_dir(&dir_canon).map_err(|e| {
                CrodefError::from_io_classified(e, format!("readdir {}", dir_canon.display()))
            })?;
            for item in rd {
                let entry = item?;
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else {
                    continue;
                };
                let entry_path = entry.path();
                let Ok(sym_meta) = fs::symlink_metadata(&entry_path) else {
                    continue;
                };

                let vfs_meta = if sym_meta.file_type().is_symlink() {
                    // Omit symlinks pointing outside the share root so external paths are never leaked.
                    match backend.resolve_symlink_contained(&entry_path) {
                        Ok(target) => match fs::metadata(&target) {
                            Ok(target_meta) => fs_metadata_to_vfs(&target_meta),
                            Err(_) => continue,
                        },
                        Err(_) => continue,
                    }
                } else {
                    fs_metadata_to_vfs(&sym_meta)
                };

                entries.push(VfsDirEntry {
                    name: name_str.to_owned(),
                    metadata: vfs_meta,
                });
            }

            entries.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(entries)
        })
        .await
    }

    async fn read_at(&self, rel_path: &Path, offset: u64, len: u32) -> Result<Vec<u8>> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let target = backend.resolve_existing(&rel)?;
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg_attr(unix, allow(unused_mut))]
            let mut file = open_nofollow(&target, &mut opts)?;

            let meta = file.metadata()?;
            if meta.is_dir() {
                return Err(CrodefError::IsADirectory(format!(
                    "cannot read directory: {}",
                    target.display()
                )));
            }
            if len == 0 || offset >= meta.len() {
                return Ok(Vec::new());
            }

            let remaining = (meta.len() - offset).min(len as u64);
            let cap = (remaining as usize).min(MAX_SINGLE_READ_ALLOC);
            let mut buf = Vec::with_capacity(cap);

            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                let mut total = 0usize;
                let target_len = remaining as usize;
                let mut chunk = [0u8; 64 * 1024];
                while total < target_len {
                    let to_read = (target_len - total).min(chunk.len());
                    let n = file.read_at(&mut chunk[..to_read], offset + total as u64)?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    total += n;
                }
            }

            #[cfg(not(unix))]
            {
                file.seek(SeekFrom::Start(offset))?;
                let mut limited = file.take(remaining);
                limited.read_to_end(&mut buf)?;
            }

            Ok(buf)
        })
        .await
    }

    async fn write_at(&self, rel_path: &Path, offset: u64, data: &[u8]) -> Result<u32> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        let data = data.to_vec();
        run_blocking(move || {
            let target = backend.resolve_existing(&rel)?;
            let meta = fs::metadata(&target)?;
            if meta.is_dir() {
                return Err(CrodefError::IsADirectory(format!(
                    "cannot write to directory: {}",
                    target.display()
                )));
            }

            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg_attr(unix, allow(unused_mut))]
            let mut file = open_nofollow(&target, &mut opts)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                file.write_all_at(&data, offset)?;
            }

            #[cfg(not(unix))]
            {
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&data)?;
            }

            u32::try_from(data.len())
                .map_err(|_| CrodefError::InvalidInput("write length overflows u32".into()))
        })
        .await
    }

    async fn create_file(&self, rel_path: &Path, permissions: u32, truncate: bool) -> Result<()> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let (parent_canon, leaf) = backend.resolve_parent_and_leaf(&rel)?;
            let target = parent_canon.join(&leaf);

            if let Ok(sym_meta) = fs::symlink_metadata(&target) {
                if sym_meta.file_type().is_symlink() {
                    return Err(CrodefError::SymlinkEscape(format!(
                        "refusing to create/open through symlink: {}",
                        target.display()
                    )));
                }
                if sym_meta.is_dir() {
                    return Err(CrodefError::IsADirectory(format!(
                        "target is a directory: {}",
                        target.display()
                    )));
                }
            }

            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(truncate);

            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mode = if permissions != 0 {
                    permissions & 0o777
                } else {
                    0o644
                };
                opts.mode(mode);
            }
            #[cfg(not(unix))]
            let _ = permissions;

            let _file = open_nofollow(&target, &mut opts)?;
            Ok(())
        })
        .await
    }

    async fn mkdir(&self, rel_path: &Path, permissions: u32) -> Result<()> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let (parent_canon, leaf) = backend.resolve_parent_and_leaf(&rel)?;
            let target = parent_canon.join(&leaf);

            if let Ok(sym_meta) = fs::symlink_metadata(&target) {
                if sym_meta.file_type().is_symlink() {
                    return Err(CrodefError::SymlinkEscape(format!(
                        "symlink already exists at target: {}",
                        target.display()
                    )));
                }
                return Err(CrodefError::AlreadyExists(format!(
                    "path already exists: {}",
                    target.display()
                )));
            }

            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mode = if permissions != 0 {
                    permissions & 0o777
                } else {
                    0o755
                };
                builder.mode(mode);
            }
            #[cfg(not(unix))]
            let _ = permissions;

            builder.create(&target).map_err(|e| {
                CrodefError::from_io_classified(e, format!("mkdir {}", target.display()))
            })
        })
        .await
    }

    async fn remove_file(&self, rel_path: &Path) -> Result<()> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let (parent_canon, leaf) = backend.resolve_parent_and_leaf(&rel)?;
            let target = parent_canon.join(&leaf);

            let sym_meta = fs::symlink_metadata(&target).map_err(|e| {
                CrodefError::from_io_classified(e, format!("remove_file {}", target.display()))
            })?;
            if sym_meta.is_dir() {
                return Err(CrodefError::IsADirectory(format!(
                    "cannot remove directory with remove_file: {}",
                    target.display()
                )));
            }
            if sym_meta.file_type().is_symlink() {
                // Only permit unlinking symlinks that stay inside share root; block external ones.
                let _ = backend.resolve_symlink_contained(&target)?;
            }

            fs::remove_file(&target).map_err(|e| {
                CrodefError::from_io_classified(e, format!("remove_file {}", target.display()))
            })
        })
        .await
    }

    async fn remove_dir(&self, rel_path: &Path) -> Result<()> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let (parent_canon, leaf) = backend.resolve_parent_and_leaf(&rel)?;
            let target = parent_canon.join(&leaf);

            let sym_meta = fs::symlink_metadata(&target).map_err(|e| {
                CrodefError::from_io_classified(e, format!("remove_dir {}", target.display()))
            })?;
            if sym_meta.file_type().is_symlink() {
                let _ = backend.resolve_symlink_contained(&target)?;
                return Err(CrodefError::NotADirectory(format!(
                    "cannot rmdir symlink: {}",
                    target.display()
                )));
            }
            if !sym_meta.is_dir() {
                return Err(CrodefError::NotADirectory(format!(
                    "not a directory: {}",
                    target.display()
                )));
            }

            fs::remove_dir(&target).map_err(|e| {
                CrodefError::from_io_classified(e, format!("remove_dir {}", target.display()))
            })
        })
        .await
    }

    async fn rename(&self, from_rel_path: &Path, to_rel_path: &Path) -> Result<()> {
        let backend = self.clone();
        let from_rel = from_rel_path.to_path_buf();
        let to_rel = to_rel_path.to_path_buf();
        run_blocking(move || {
            let (from_parent, from_leaf) = backend.resolve_parent_and_leaf(&from_rel)?;
            let from_path = from_parent.join(&from_leaf);
            let from_meta = fs::symlink_metadata(&from_path).map_err(|e| {
                CrodefError::from_io_classified(e, format!("rename source {}", from_path.display()))
            })?;
            if from_meta.file_type().is_symlink() {
                let _ = backend.resolve_symlink_contained(&from_path)?;
            }

            let (to_parent, to_leaf) = backend.resolve_parent_and_leaf(&to_rel)?;
            let to_path = to_parent.join(&to_leaf);
            if let Ok(to_meta) = fs::symlink_metadata(&to_path) {
                if to_meta.file_type().is_symlink() {
                    let _ = backend.resolve_symlink_contained(&to_path)?;
                }
            }

            fs::rename(&from_path, &to_path).map_err(|e| {
                CrodefError::from_io_classified(
                    e,
                    format!("rename {} -> {}", from_path.display(), to_path.display()),
                )
            })
        })
        .await
    }

    async fn truncate(&self, rel_path: &Path, new_size: u64) -> Result<()> {
        let backend = self.clone();
        let rel = rel_path.to_path_buf();
        run_blocking(move || {
            let target = backend.resolve_existing(&rel)?;
            let meta = fs::metadata(&target)?;
            if meta.is_dir() {
                return Err(CrodefError::IsADirectory(format!(
                    "cannot truncate directory: {}",
                    target.display()
                )));
            }
            let mut opts = OpenOptions::new();
            opts.write(true);
            let file = open_nofollow(&target, &mut opts)?;
            file.set_len(new_size).map_err(|e| {
                CrodefError::from_io_classified(e, format!("truncate {}", target.display()))
            })
        })
        .await
    }
}

fn open_nofollow(path: &Path, opts: &mut OpenOptions) -> Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return CrodefError::SymlinkEscape(format!(
                "symlink blocked by O_NOFOLLOW: {}",
                path.display()
            ));
        }
        CrodefError::from_io_classified(e, format!("open {}", path.display()))
    })
}

fn fs_metadata_to_vfs(meta: &fs::Metadata) -> VfsMetadata {
    let kind = if meta.is_dir() {
        VfsNodeKind::Directory
    } else if meta.file_type().is_symlink() {
        VfsNodeKind::Symlink
    } else {
        VfsNodeKind::File
    };

    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    };
    #[cfg(not(unix))]
    let permissions = if meta.is_dir() {
        if meta.permissions().readonly() {
            0o555
        } else {
            0o755
        }
    } else if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    };

    let modified_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let accessed_unix = meta
        .accessed()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let created_unix = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    VfsMetadata {
        kind,
        size: if kind == VfsNodeKind::Directory { 0 } else { meta.len() },
        permissions,
        modified_unix,
        accessed_unix,
        created_unix,
        readonly: meta.permissions().readonly(),
    }
}

fn lexical_normalize(path: &Path) -> Option<PathBuf> {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match stack.last() {
                Some(Component::Normal(_)) => {
                    stack.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {
                    // Attempting to traverse above `/`
                    return None;
                }
                None | Some(Component::ParentDir) => return None,
                Some(Component::CurDir) => unreachable!(),
            },
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                stack.push(comp);
            }
        }
    }
    let mut out = PathBuf::new();
    for comp in stack {
        out.push(comp.as_os_str());
    }
    Some(out)
}

#[cfg(unix)]
fn query_statfs(path: &Path) -> Result<VfsStatFs> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| CrodefError::InvalidInput("path contains NUL byte".into()))?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return Err(CrodefError::from_io_classified(
            std::io::Error::last_os_error(),
            format!("statvfs {}", path.display()),
        ));
    }

    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    Ok(VfsStatFs {
        total_bytes: (vfs.f_blocks as u64).saturating_mul(block_size),
        free_bytes: (vfs.f_bfree as u64).saturating_mul(block_size),
        available_bytes: (vfs.f_bavail as u64).saturating_mul(block_size),
        block_size: block_size as u32,
        max_name_len: (vfs.f_namemax as u32).max(255),
    })
}

#[cfg(not(unix))]
fn query_statfs(_path: &Path) -> Result<VfsStatFs> {
    Ok(VfsStatFs {
        total_bytes: 0,
        free_bytes: 0,
        available_bytes: 0,
        block_size: 4096,
        max_name_len: 255,
    })
}

async fn run_blocking<F, T>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| CrodefError::Backend(format!("blocking VFS task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn posix_crud_random_io_and_truncate() {
        let dir = tempfile::tempdir().unwrap();
        let backend = LocalPosixBackend::new(dir.path()).unwrap();

        backend.mkdir(Path::new("sub"), 0o755).await.unwrap();
        backend
            .create_file(Path::new("sub/data.bin"), 0o644, true)
            .await
            .unwrap();

        // Write at offset 0 and offset 10 (sparse/extended write).
        assert_eq!(
            backend
                .write_at(Path::new("sub/data.bin"), 0, b"hello")
                .await
                .unwrap(),
            5
        );
        assert_eq!(
            backend
                .write_at(Path::new("sub/data.bin"), 10, b"WORLD")
                .await
                .unwrap(),
            5
        );

        let st = backend.stat(Path::new("sub/data.bin")).await.unwrap();
        assert_eq!(st.kind, VfsNodeKind::File);
        assert_eq!(st.size, 15);

        let all = backend
            .read_at(Path::new("sub/data.bin"), 0, 100)
            .await
            .unwrap();
        assert_eq!(&all[..5], b"hello");
        assert_eq!(&all[5..10], &[0, 0, 0, 0, 0]);
        assert_eq!(&all[10..15], b"WORLD");

        // Random-offset read.
        let mid = backend
            .read_at(Path::new("sub/data.bin"), 10, 3)
            .await
            .unwrap();
        assert_eq!(mid, b"WOR");

        // Read past EOF returns empty.
        assert!(backend
            .read_at(Path::new("sub/data.bin"), 999, 10)
            .await
            .unwrap()
            .is_empty());

        // Truncate down.
        backend
            .truncate(Path::new("sub/data.bin"), 5)
            .await
            .unwrap();
        assert_eq!(
            backend.stat(Path::new("sub/data.bin")).await.unwrap().size,
            5
        );
        assert_eq!(
            backend
                .read_at(Path::new("sub/data.bin"), 0, 10)
                .await
                .unwrap(),
            b"hello"
        );

        // Rename & readdir.
        backend
            .rename(Path::new("sub/data.bin"), Path::new("sub/renamed.bin"))
            .await
            .unwrap();
        let entries = backend.readdir(Path::new("sub")).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "renamed.bin");

        // Cleanup.
        backend
            .remove_file(Path::new("sub/renamed.bin"))
            .await
            .unwrap();
        backend.remove_dir(Path::new("sub")).await.unwrap();
        assert!(backend.readdir(Path::new("")).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn posix_blocks_traversal_nul_and_symlink_escapes() {
        let outer = tempfile::tempdir().unwrap();
        let share_dir = outer.path().join("share");
        let outside_dir = outer.path().join("outside");
        fs::create_dir_all(&share_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let secret_file = outside_dir.join("secret.txt");
        fs::write(&secret_file, b"TOP_SECRET").unwrap();

        let backend = LocalPosixBackend::new(&share_dir).unwrap();

        // Reject .. traversal, NUL bytes, absolute paths, and backslashes.
        for bad in [
            Path::new("../outside/secret.txt"),
            Path::new("../../etc/passwd"),
            Path::new("/etc/passwd"),
            Path::new("a\0b"),
            Path::new("a\\b"),
        ] {
            assert!(
                backend.stat(bad).await.is_err(),
                "expected rejection for {}",
                bad.display()
            );
            assert!(
                backend.read_at(bad, 0, 10).await.is_err(),
                "expected read rejection for {}",
                bad.display()
            );
        }

        // Symlink escapes (Unix).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret_file, share_dir.join("escape_file")).unwrap();
            std::os::unix::fs::symlink(&outside_dir, share_dir.join("escape_dir")).unwrap();
            std::os::unix::fs::symlink(
                outside_dir.join("nonexistent_pwn"),
                share_dir.join("escape_dangling"),
            )
            .unwrap();

            assert!(matches!(
                backend.stat(Path::new("escape_file")).await,
                Err(CrodefError::SymlinkEscape(_))
            ));
            assert!(matches!(
                backend.read_at(Path::new("escape_file"), 0, 16).await,
                Err(CrodefError::SymlinkEscape(_))
            ));
            assert!(matches!(
                backend.write_at(Path::new("escape_file"), 0, b"X").await,
                Err(CrodefError::SymlinkEscape(_))
            ));
            assert!(matches!(
                backend.readdir(Path::new("escape_dir")).await,
                Err(CrodefError::SymlinkEscape(_))
            ));
            assert!(matches!(
                backend
                    .create_file(Path::new("escape_dir/new.txt"), 0o644, true)
                    .await,
                Err(CrodefError::SymlinkEscape(_))
            ));
            assert!(matches!(
                backend
                    .create_file(Path::new("escape_dangling"), 0o644, true)
                    .await,
                Err(CrodefError::SymlinkEscape(_))
            ));
            assert!(matches!(
                backend.stat(Path::new("escape_dangling")).await,
                Err(CrodefError::SymlinkEscape(_))
            ));

            // Escaping symlinks are also omitted from root readdir.
            let entries = backend.readdir(Path::new("")).await.unwrap();
            assert!(entries.is_empty());

            // In-tree symlink staying strictly inside share root works safely.
            backend
                .create_file(Path::new("real.txt"), 0o644, true)
                .await
                .unwrap();
            backend
                .write_at(Path::new("real.txt"), 0, b"safe")
                .await
                .unwrap();
            std::os::unix::fs::symlink(share_dir.join("real.txt"), share_dir.join("safe_link"))
                .unwrap();
            assert_eq!(
                backend
                    .read_at(Path::new("safe_link"), 0, 10)
                    .await
                    .unwrap(),
                b"safe"
            );
        }
    }
}
