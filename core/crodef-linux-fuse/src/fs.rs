use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use crodef_client::join_virtual_path;
use crodef_types::{CrodefError, RemoteFsClient, VfsDirEntry, VfsMetadata, VfsNodeKind};
use futures_util::stream::{self, Stream};
use fuse3::raw::reply::{
    DirectoryEntry, DirectoryEntryPlus, FileAttr, ReplyAttr, ReplyCreated, ReplyData,
    ReplyDirectory, ReplyDirectoryPlus, ReplyEntry, ReplyInit, ReplyOpen, ReplyStatFs, ReplyWrite,
};
use fuse3::raw::{Filesystem, Request};
use fuse3::{Errno, FileType, Inode, Result as FuseResult, SetAttr, Timestamp};
use tokio::sync::RwLock;

use crate::error::{crodef_error_to_errno, rename_error_to_errno};
use crate::inode::{validate_component_name, InodeTable, ROOT_INODE};

const DEFAULT_ATTR_TTL_SECS: u64 = 1;
const DEFAULT_MAX_WRITE_BYTES: u32 = 256 * 1024;
const BLOCK_SIZE: u32 = 4096;

#[derive(Debug, Clone)]
struct OpenFileHandle {
    inode: u64,
    append: bool,
}

#[derive(Debug, Clone)]
struct OpenDirHandle {
    entries: Vec<VfsDirEntry>,
}

#[derive(Debug)]
struct FsState {
    inodes: InodeTable,
    next_fh: u64,
    open_files: HashMap<u64, OpenFileHandle>,
    open_dirs: HashMap<u64, OpenDirHandle>,
}

impl FsState {
    fn new() -> Self {
        Self {
            inodes: InodeTable::new(),
            next_fh: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn alloc_fh(&mut self) -> u64 {
        let fh = self.next_fh;
        self.next_fh = self.next_fh.saturating_add(1);
        fh
    }

    fn has_open_handles(&self, inode: u64) -> bool {
        self.open_files.values().any(|h| h.inode == inode)
    }
}

/// Stream wrapper for `readdirplus` that releases `nlookup` references for any entries that did
/// not fit in the kernel's reply buffer when `fuse3` drops the stream early.
struct CountedReaddirPlusStream {
    entries: VecDeque<(DirectoryEntryPlus, Option<u64>)>,
    last_yielded: Option<u64>,
    state: Arc<RwLock<FsState>>,
}

impl Stream for CountedReaddirPlusStream {
    type Item = FuseResult<DirectoryEntryPlus>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Polling the next entry means the previous entry was accepted into the reply buffer.
        self.last_yielded = None;
        let next = self.entries.pop_front();
        Poll::Ready(next.map(|(entry, counted)| {
            self.last_yielded = counted;
            Ok(entry)
        }))
    }
}

impl Drop for CountedReaddirPlusStream {
    fn drop(&mut self) {
        let unpacked: Vec<u64> = self
            .last_yielded
            .take()
            .into_iter()
            .chain(self.entries.drain(..).filter_map(|(_, ino)| ino))
            .collect();
        if unpacked.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.state.try_write() {
            for ino in unpacked {
                let has_open = guard.has_open_handles(ino);
                guard.inodes.forget(ino, 1, has_open);
            }
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let state = self.state.clone();
            handle.spawn(async move {
                let mut guard = state.write().await;
                for ino in unpacked {
                    let has_open = guard.has_open_handles(ino);
                    guard.inodes.forget(ino, 1, has_open);
                }
            });
        }
    }
}

/// Pure-Rust FUSE3 [`Filesystem`] adapter backed by a [`RemoteFsClient`].
pub struct CrodefFuseFs {
    client: Arc<dyn RemoteFsClient>,
    state: Arc<RwLock<FsState>>,
    mounted_flag: Arc<AtomicBool>,
    uid: u32,
    gid: u32,
    ttl: Duration,
    max_write: NonZeroU32,
}

impl CrodefFuseFs {
    pub fn new(client: Arc<dyn RemoteFsClient>, mounted_flag: Arc<AtomicBool>) -> Self {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        Self {
            client,
            state: Arc::new(RwLock::new(FsState::new())),
            mounted_flag,
            uid,
            gid,
            ttl: Duration::from_secs(DEFAULT_ATTR_TTL_SECS),
            max_write: NonZeroU32::new(DEFAULT_MAX_WRITE_BYTES).expect("non-zero max_write"),
        }
    }

    fn vfs_kind_to_fuse_type(kind: VfsNodeKind) -> FileType {
        match kind {
            VfsNodeKind::Directory => FileType::Directory,
            VfsNodeKind::File => FileType::RegularFile,
            VfsNodeKind::Symlink => FileType::Symlink,
        }
    }

    fn to_file_attr(&self, ino: u64, meta: &VfsMetadata) -> FileAttr {
        let kind = Self::vfs_kind_to_fuse_type(meta.kind);
        let mut perm = (meta.permissions & 0o777) as u16;
        if meta.readonly {
            perm &= !0o222;
        } else if perm == 0 {
            perm = if meta.kind == VfsNodeKind::Directory {
                0o755
            } else {
                0o644
            };
        }

        let mtime_sec = meta.modified_unix.min(i64::MAX as u64) as i64;
        let atime_sec = meta
            .accessed_unix
            .unwrap_or(meta.modified_unix)
            .min(i64::MAX as u64) as i64;
        let mtime = Timestamp::new(mtime_sec, 0);
        let atime = Timestamp::new(atime_sec, 0);

        FileAttr {
            ino,
            size: meta.size,
            blocks: meta.size.div_ceil(512),
            atime,
            mtime,
            ctime: mtime,
            kind,
            perm,
            nlink: if meta.kind == VfsNodeKind::Directory {
                2
            } else {
                1
            },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: BLOCK_SIZE,
        }
    }

    async fn fetch_dir_entries(&self, path: &str) -> FuseResult<Vec<VfsDirEntry>> {
        let mut entries = self
            .client
            .readdir(path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        entries.retain(|e| e.name != "." && e.name != "..");
        Ok(entries)
    }

    async fn do_rename(
        &self,
        parent: Inode,
        name: &OsStr,
        new_parent: Inode,
        new_name: &OsStr,
        flags: u32,
    ) -> FuseResult<()> {
        if parent == ROOT_INODE || new_parent == ROOT_INODE {
            return Err(Errno::from(libc::EACCES));
        }

        let old_name_str = validate_component_name(name)?;
        let new_name_str = validate_component_name(new_name)?;
        if matches!(old_name_str, "." | "..") || matches!(new_name_str, "." | "..") {
            return Err(Errno::from(libc::EINVAL));
        }

        if flags != 0 && flags != libc::RENAME_NOREPLACE {
            return Err(Errno::from(libc::EINVAL));
        }

        let (old_path, new_path) = {
            let guard = self.state.read().await;
            let old_p = guard.inodes.child_path(parent, old_name_str)?;
            let new_p = guard.inodes.child_path(new_parent, new_name_str)?;
            (old_p, new_p)
        };

        if flags == libc::RENAME_NOREPLACE {
            match self.client.stat(&new_path).await {
                Ok(_) => return Err(Errno::from(libc::EEXIST)),
                Err(CrodefError::NotFound(_)) => {}
                Err(err) => return Err(crodef_error_to_errno(&err)),
            }
        }

        self.client
            .rename(&old_path, &new_path)
            .await
            .map_err(|e| rename_error_to_errno(&e))?;

        let mut guard = self.state.write().await;
        guard.inodes.rename_subtree(&old_path, &new_path, new_parent);
        Ok(())
    }
}

impl Filesystem for CrodefFuseFs {
    async fn init(&self, _req: Request) -> FuseResult<ReplyInit> {
        Ok(ReplyInit::new(self.max_write))
    }

    async fn destroy(&self, _req: Request) {
        self.mounted_flag.store(false, Ordering::SeqCst);
        let mut guard = self.state.write().await;
        guard.open_files.clear();
        guard.open_dirs.clear();
    }

    async fn lookup(&self, _req: Request, parent: Inode, name: &OsStr) -> FuseResult<ReplyEntry> {
        let name_str = validate_component_name(name)?;

        if name_str == "." {
            let path = self.state.read().await.inodes.active_path(parent)?;
            let meta = self
                .client
                .stat(&path)
                .await
                .map_err(|e| crodef_error_to_errno(&e))?;
            let mut guard = self.state.write().await;
            if parent != ROOT_INODE {
                let parent_parent = guard.inodes.parent_inode(parent);
                let _ = guard
                    .inodes
                    .register_path(parent_parent, path, meta.kind, true);
            }
            return Ok(ReplyEntry {
                ttl: self.ttl,
                attr: self.to_file_attr(parent, &meta),
                generation: 0,
            });
        }

        if name_str == ".." {
            let (gp_ino, gp_path) = {
                let guard = self.state.read().await;
                let gp = guard.inodes.parent_inode(parent);
                let path = guard.inodes.active_path(gp)?;
                (gp, path)
            };
            let meta = self
                .client
                .stat(&gp_path)
                .await
                .map_err(|e| crodef_error_to_errno(&e))?;
            return Ok(ReplyEntry {
                ttl: self.ttl,
                attr: self.to_file_attr(gp_ino, &meta),
                generation: 0,
            });
        }

        let child_path = self.state.read().await.inodes.child_path(parent, name_str)?;
        match self.client.stat(&child_path).await {
            Ok(meta) => {
                let ino = {
                    let mut guard = self.state.write().await;
                    guard
                        .inodes
                        .register_path(parent, child_path, meta.kind, true)
                };
                Ok(ReplyEntry {
                    ttl: self.ttl,
                    attr: self.to_file_attr(ino, &meta),
                    generation: 0,
                })
            }
            Err(CrodefError::NotFound(_)) => {
                let mut guard = self.state.write().await;
                guard.inodes.detach_path(&child_path);
                Err(Errno::from(libc::ENOENT))
            }
            Err(err) => Err(crodef_error_to_errno(&err)),
        }
    }

    async fn forget(&self, _req: Request, inode: Inode, nlookup: u64) {
        let mut guard = self.state.write().await;
        let has_open = guard.has_open_handles(inode);
        guard.inodes.forget(inode, nlookup, has_open);
    }

    async fn batch_forget(&self, _req: Request, inodes: &[(Inode, u64)]) {
        let mut guard = self.state.write().await;
        for &(inode, nlookup) in inodes {
            let has_open = guard.has_open_handles(inode);
            guard.inodes.forget(inode, nlookup, has_open);
        }
    }

    async fn getattr(
        &self,
        _req: Request,
        inode: Inode,
        _fh: Option<u64>,
        _flags: u32,
    ) -> FuseResult<ReplyAttr> {
        let path = self.state.read().await.inodes.active_path(inode)?;
        let meta = self
            .client
            .stat(&path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        Ok(ReplyAttr {
            ttl: self.ttl,
            attr: self.to_file_attr(inode, &meta),
        })
    }

    async fn setattr(
        &self,
        _req: Request,
        inode: Inode,
        _fh: Option<u64>,
        set_attr: SetAttr,
    ) -> FuseResult<ReplyAttr> {
        let path = self.state.read().await.inodes.active_path(inode)?;
        if path == "/" {
            return Err(Errno::from(libc::EACCES));
        }

        let meta = self
            .client
            .stat(&path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        if meta.readonly {
            return Err(Errno::from(libc::EACCES));
        }

        if let Some(new_size) = set_attr.size {
            if meta.kind == VfsNodeKind::Directory {
                return Err(Errno::from(libc::EISDIR));
            }
            self.client
                .truncate(&path, new_size)
                .await
                .map_err(|e| crodef_error_to_errno(&e))?;
        }

        let updated = self
            .client
            .stat(&path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        let mut attr = self.to_file_attr(inode, &updated);
        if let Some(mtime) = set_attr.mtime {
            attr.mtime = mtime;
        }
        if let Some(atime) = set_attr.atime {
            attr.atime = atime;
        }
        Ok(ReplyAttr {
            ttl: self.ttl,
            attr,
        })
    }

    async fn readlink(&self, _req: Request, inode: Inode) -> FuseResult<ReplyData> {
        let guard = self.state.read().await;
        let entry = guard
            .inodes
            .get(inode)
            .ok_or_else(|| Errno::from(libc::ENOENT))?;
        if entry.unlinked {
            return Err(Errno::from(libc::ENOENT));
        }
        if entry.kind == VfsNodeKind::Symlink {
            Err(Errno::from(libc::EACCES))
        } else {
            Err(Errno::from(libc::EINVAL))
        }
    }

    async fn access(&self, _req: Request, inode: Inode, mask: u32) -> FuseResult<()> {
        let path = self.state.read().await.inodes.active_path(inode)?;
        let wants_write = (mask as i32 & libc::W_OK) != 0;
        if wants_write && path == "/" {
            return Err(Errno::from(libc::EACCES));
        }
        let meta = self
            .client
            .stat(&path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        if wants_write && meta.readonly {
            return Err(Errno::from(libc::EACCES));
        }
        Ok(())
    }

    async fn mkdir(
        &self,
        _req: Request,
        parent: Inode,
        name: &OsStr,
        mode: u32,
        umask: u32,
    ) -> FuseResult<ReplyEntry> {
        if parent == ROOT_INODE {
            return Err(Errno::from(libc::EACCES));
        }
        let name_str = validate_component_name(name)?;
        if matches!(name_str, "." | "..") {
            return Err(Errno::from(libc::EEXIST));
        }

        let child_path = self.state.read().await.inodes.child_path(parent, name_str)?;
        let perms = (mode & !umask) & 0o777;
        self.client
            .mkdir(&child_path, perms)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        let meta = self
            .client
            .stat(&child_path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        let ino = {
            let mut guard = self.state.write().await;
            guard
                .inodes
                .register_path(parent, child_path, meta.kind, true)
        };
        Ok(ReplyEntry {
            ttl: self.ttl,
            attr: self.to_file_attr(ino, &meta),
            generation: 0,
        })
    }

    async fn unlink(&self, _req: Request, parent: Inode, name: &OsStr) -> FuseResult<()> {
        if parent == ROOT_INODE {
            return Err(Errno::from(libc::EACCES));
        }
        let name_str = validate_component_name(name)?;
        if matches!(name_str, "." | "..") {
            return Err(Errno::from(libc::EISDIR));
        }

        let child_path = self.state.read().await.inodes.child_path(parent, name_str)?;
        self.client
            .unlink(&child_path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        let mut guard = self.state.write().await;
        guard.inodes.detach_path(&child_path);
        Ok(())
    }

    async fn rmdir(&self, _req: Request, parent: Inode, name: &OsStr) -> FuseResult<()> {
        if parent == ROOT_INODE {
            return Err(Errno::from(libc::EACCES));
        }
        let name_str = validate_component_name(name)?;
        if matches!(name_str, "." | "..") {
            return Err(Errno::from(libc::EINVAL));
        }

        let child_path = self.state.read().await.inodes.child_path(parent, name_str)?;
        self.client
            .rmdir(&child_path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        let mut guard = self.state.write().await;
        guard.inodes.detach_subtree(&child_path);
        Ok(())
    }

    async fn rename(
        &self,
        _req: Request,
        parent: Inode,
        name: &OsStr,
        new_parent: Inode,
        new_name: &OsStr,
    ) -> FuseResult<()> {
        self.do_rename(parent, name, new_parent, new_name, 0).await
    }

    async fn rename2(
        &self,
        _req: Request,
        parent: Inode,
        name: &OsStr,
        new_parent: Inode,
        new_name: &OsStr,
        flags: u32,
    ) -> FuseResult<()> {
        self.do_rename(parent, name, new_parent, new_name, flags)
            .await
    }

    async fn open(&self, _req: Request, inode: Inode, flags: u32) -> FuseResult<ReplyOpen> {
        let path = self.state.read().await.inodes.active_path(inode)?;
        let meta = self
            .client
            .stat(&path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        match meta.kind {
            VfsNodeKind::Directory => return Err(Errno::from(libc::EISDIR)),
            VfsNodeKind::Symlink => return Err(Errno::from(libc::EACCES)),
            VfsNodeKind::File => {}
        }

        let raw_flags = flags as i32;
        let accmode = raw_flags & libc::O_ACCMODE;
        let wants_trunc = (raw_flags & libc::O_TRUNC) != 0;
        let wants_write = accmode == libc::O_WRONLY || accmode == libc::O_RDWR || wants_trunc;

        if wants_write && meta.readonly {
            return Err(Errno::from(libc::EACCES));
        }

        if wants_trunc {
            self.client
                .truncate(&path, 0)
                .await
                .map_err(|e| crodef_error_to_errno(&e))?;
        }

        let fh = {
            let mut guard = self.state.write().await;
            let fh = guard.alloc_fh();
            guard.open_files.insert(
                fh,
                OpenFileHandle {
                    inode,
                    append: (raw_flags & libc::O_APPEND) != 0,
                },
            );
            fh
        };

        Ok(ReplyOpen { fh, flags: 0 })
    }

    async fn create(
        &self,
        _req: Request,
        parent: Inode,
        name: &OsStr,
        mode: u32,
        flags: u32,
    ) -> FuseResult<ReplyCreated> {
        if parent == ROOT_INODE {
            return Err(Errno::from(libc::EACCES));
        }
        let name_str = validate_component_name(name)?;
        if matches!(name_str, "." | "..") {
            return Err(Errno::from(libc::EEXIST));
        }

        let child_path = self.state.read().await.inodes.child_path(parent, name_str)?;
        let raw_flags = flags as i32;

        if (raw_flags & libc::O_EXCL) != 0 {
            match self.client.stat(&child_path).await {
                Ok(_) => return Err(Errno::from(libc::EEXIST)),
                Err(CrodefError::NotFound(_)) => {}
                Err(err) => return Err(crodef_error_to_errno(&err)),
            }
        }

        let truncate = (raw_flags & libc::O_TRUNC) != 0;
        let perms = mode & 0o777;
        self.client
            .create(&child_path, perms, truncate)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        let meta = self
            .client
            .stat(&child_path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        let (ino, fh) = {
            let mut guard = self.state.write().await;
            let ino = guard
                .inodes
                .register_path(parent, child_path, meta.kind, true);
            let fh = guard.alloc_fh();
            guard.open_files.insert(
                fh,
                OpenFileHandle {
                    inode: ino,
                    append: (raw_flags & libc::O_APPEND) != 0,
                },
            );
            (ino, fh)
        };

        Ok(ReplyCreated {
            ttl: self.ttl,
            attr: self.to_file_attr(ino, &meta),
            generation: 0,
            fh,
            flags: 0,
        })
    }

    async fn read(
        &self,
        _req: Request,
        inode: Inode,
        fh: u64,
        offset: u64,
        size: u32,
    ) -> FuseResult<ReplyData> {
        let path = {
            let guard = self.state.read().await;
            let target_ino = guard
                .open_files
                .get(&fh)
                .map(|h| h.inode)
                .unwrap_or(inode);
            guard.inodes.active_path(target_ino)?
        };
        let data = self
            .client
            .read_at(&path, offset, size)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        Ok(ReplyData {
            data: Bytes::from(data),
        })
    }

    async fn write(
        &self,
        _req: Request,
        inode: Inode,
        fh: u64,
        offset: u64,
        data: &[u8],
        _write_flags: u32,
        _flags: u32,
    ) -> FuseResult<ReplyWrite> {
        let (path, is_append) = {
            let guard = self.state.read().await;
            let (target_ino, append) = guard
                .open_files
                .get(&fh)
                .map(|h| (h.inode, h.append))
                .unwrap_or((inode, false));
            (guard.inodes.active_path(target_ino)?, append)
        };
        if path == "/" {
            return Err(Errno::from(libc::EACCES));
        }
        let write_offset = if is_append && offset == 0 {
            // Kernel usually resolves O_APPEND via i_size, but guard against stale 0 offset.
            self.client
                .stat(&path)
                .await
                .map(|m| m.size)
                .unwrap_or(offset)
        } else {
            offset
        };

        let written = self
            .client
            .write_at(&path, write_offset, data)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;
        Ok(ReplyWrite { written })
    }

    async fn flush(
        &self,
        _req: Request,
        inode: Inode,
        fh: u64,
        _lock_owner: u64,
    ) -> FuseResult<()> {
        let guard = self.state.read().await;
        if fh != 0 && !guard.open_files.contains_key(&fh) && guard.inodes.get(inode).is_none() {
            return Err(Errno::from(libc::EBADF));
        }
        Ok(())
    }

    async fn release(
        &self,
        _req: Request,
        inode: Inode,
        fh: u64,
        _flags: u32,
        _lock_owner: u64,
        _flush: bool,
    ) -> FuseResult<()> {
        let mut guard = self.state.write().await;
        let removed_ino = guard.open_files.remove(&fh).map(|h| h.inode).unwrap_or(inode);
        if let Some(entry) = guard.inodes.get(removed_ino) {
            if entry.nlookup == 0 && !guard.has_open_handles(removed_ino) {
                let _ = guard.inodes.path_for_release(removed_ino);
                guard.inodes.forget(removed_ino, 0, false);
            }
        }
        Ok(())
    }

    async fn fsync(
        &self,
        _req: Request,
        _inode: Inode,
        _fh: u64,
        _datasync: bool,
    ) -> FuseResult<()> {
        Ok(())
    }

    async fn opendir(&self, _req: Request, inode: Inode, _flags: u32) -> FuseResult<ReplyOpen> {
        let path = self.state.read().await.inodes.active_path(inode)?;
        let entries = self.fetch_dir_entries(&path).await?;
        let fh = {
            let mut guard = self.state.write().await;
            let fh = guard.alloc_fh();
            guard.open_dirs.insert(fh, OpenDirHandle { entries });
            fh
        };
        Ok(ReplyOpen { fh, flags: 0 })
    }

    async fn readdir<'a>(
        &'a self,
        _req: Request,
        parent: Inode,
        fh: u64,
        offset: i64,
    ) -> FuseResult<ReplyDirectory<impl Stream<Item = FuseResult<DirectoryEntry>> + Send + 'a>>
    {
        if offset < 0 {
            return Err(Errno::from(libc::EINVAL));
        }
        let parent_path = self.state.read().await.inodes.active_path(parent)?;

        let cached = if offset > 0 && fh != 0 {
            self.state
                .read()
                .await
                .open_dirs
                .get(&fh)
                .map(|d| d.entries.clone())
        } else {
            None
        };

        let entries = match cached {
            Some(list) => list,
            None => {
                let list = self.fetch_dir_entries(&parent_path).await?;
                if fh != 0 {
                    let mut guard = self.state.write().await;
                    if let Some(handle) = guard.open_dirs.get_mut(&fh) {
                        handle.entries = list.clone();
                    }
                }
                list
            }
        };

        let mut out = Vec::with_capacity(entries.len() + 2);
        {
            let mut guard = self.state.write().await;
            let grandparent = guard.inodes.parent_inode(parent);
            out.push(DirectoryEntry {
                inode: parent,
                kind: FileType::Directory,
                name: OsString::from("."),
                offset: 1,
            });
            out.push(DirectoryEntry {
                inode: grandparent,
                kind: FileType::Directory,
                name: OsString::from(".."),
                offset: 2,
            });

            for (idx, child) in entries.into_iter().enumerate() {
                let child_path = join_virtual_path(&parent_path, &child.name);
                let ino = guard.inodes.register_path(
                    parent,
                    child_path,
                    child.metadata.kind,
                    false,
                );
                out.push(DirectoryEntry {
                    inode: ino,
                    kind: Self::vfs_kind_to_fuse_type(child.metadata.kind),
                    name: OsString::from(child.name),
                    offset: (idx + 3) as i64,
                });
            }
        }

        let sliced = out.into_iter().skip(offset as usize).map(Ok);
        Ok(ReplyDirectory {
            entries: stream::iter(sliced),
        })
    }

    async fn readdirplus<'a>(
        &'a self,
        _req: Request,
        parent: Inode,
        fh: u64,
        offset: u64,
        _lock_owner: u64,
    ) -> FuseResult<
        ReplyDirectoryPlus<impl Stream<Item = FuseResult<DirectoryEntryPlus>> + Send + 'a>,
    > {
        let (parent_path, gp_ino, gp_path) = {
            let guard = self.state.read().await;
            let p_path = guard.inodes.active_path(parent)?;
            let gp = guard.inodes.parent_inode(parent);
            let gp_path = guard
                .inodes
                .active_path(gp)
                .unwrap_or_else(|_| "/".to_string());
            (p_path, gp, gp_path)
        };

        let cached = if offset > 0 && fh != 0 {
            self.state
                .read()
                .await
                .open_dirs
                .get(&fh)
                .map(|d| d.entries.clone())
        } else {
            None
        };

        let entries = match cached {
            Some(list) => list,
            None => {
                let list = self.fetch_dir_entries(&parent_path).await?;
                if fh != 0 {
                    let mut guard = self.state.write().await;
                    if let Some(handle) = guard.open_dirs.get_mut(&fh) {
                        handle.entries = list.clone();
                    }
                }
                list
            }
        };

        let parent_meta = self
            .client
            .stat(&parent_path)
            .await
            .unwrap_or_else(|_| VfsMetadata::directory(0));
        let gp_meta = if gp_ino == parent {
            parent_meta.clone()
        } else {
            self.client
                .stat(&gp_path)
                .await
                .unwrap_or_else(|_| VfsMetadata::directory(0))
        };

        let mut packed = VecDeque::with_capacity(entries.len() + 2);
        {
            let mut guard = self.state.write().await;
            let start = offset as usize;

            if start == 0 {
                packed.push_back((
                    DirectoryEntryPlus {
                        inode: parent,
                        generation: 0,
                        kind: FileType::Directory,
                        name: OsString::from("."),
                        offset: 1,
                        attr: self.to_file_attr(parent, &parent_meta),
                        entry_ttl: self.ttl,
                        attr_ttl: self.ttl,
                    },
                    None,
                ));
            }
            if start <= 1 {
                packed.push_back((
                    DirectoryEntryPlus {
                        inode: gp_ino,
                        generation: 0,
                        kind: FileType::Directory,
                        name: OsString::from(".."),
                        offset: 2,
                        attr: self.to_file_attr(gp_ino, &gp_meta),
                        entry_ttl: self.ttl,
                        attr_ttl: self.ttl,
                    },
                    None,
                ));
            }

            let child_skip = start.saturating_sub(2);
            for (idx, child) in entries.into_iter().enumerate().skip(child_skip) {
                let child_path = join_virtual_path(&parent_path, &child.name);
                let ino = guard.inodes.register_path(
                    parent,
                    child_path,
                    child.metadata.kind,
                    true,
                );
                let attr = self.to_file_attr(ino, &child.metadata);
                packed.push_back((
                    DirectoryEntryPlus {
                        inode: ino,
                        generation: 0,
                        kind: Self::vfs_kind_to_fuse_type(child.metadata.kind),
                        name: OsString::from(child.name),
                        offset: (idx + 3) as i64,
                        attr,
                        entry_ttl: self.ttl,
                        attr_ttl: self.ttl,
                    },
                    Some(ino),
                ));
            }
        }

        Ok(ReplyDirectoryPlus {
            entries: CountedReaddirPlusStream {
                entries: packed,
                last_yielded: None,
                state: self.state.clone(),
            },
        })
    }

    async fn releasedir(
        &self,
        _req: Request,
        _inode: Inode,
        fh: u64,
        _flags: u32,
    ) -> FuseResult<()> {
        self.state.write().await.open_dirs.remove(&fh);
        Ok(())
    }

    async fn statfs(&self, _req: Request, inode: Inode) -> FuseResult<ReplyStatFs> {
        let path = self
            .state
            .read()
            .await
            .inodes
            .active_path(inode)
            .unwrap_or_else(|_| "/".to_string());
        let sf = self
            .client
            .statfs(&path)
            .await
            .map_err(|e| crodef_error_to_errno(&e))?;

        let bsize = sf.block_size.max(512);
        let blocks = sf.total_bytes / u64::from(bsize);
        let bfree = sf.free_bytes / u64::from(bsize);
        let bavail = sf.available_bytes / u64::from(bsize);
        Ok(ReplyStatFs {
            blocks,
            bfree,
            bavail,
            files: 0,
            ffree: 0,
            bsize,
            namelen: sf.max_name_len.max(255),
            frsize: bsize,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use crodef_types::{Result as CrodefResult, VfsStatFs};
    use futures_util::StreamExt;
    use std::collections::BTreeMap;
    use tokio::sync::Mutex;

    struct MockNode {
        kind: VfsNodeKind,
        readonly: bool,
        data: Vec<u8>,
    }

    struct MockRemoteFs {
        nodes: Mutex<BTreeMap<String, MockNode>>,
    }

    impl MockRemoteFs {
        fn new() -> Self {
            let mut map = BTreeMap::new();
            map.insert(
                "/".to_string(),
                MockNode {
                    kind: VfsNodeKind::Directory,
                    readonly: true,
                    data: Vec::new(),
                },
            );
            map.insert(
                "/rw".to_string(),
                MockNode {
                    kind: VfsNodeKind::Directory,
                    readonly: false,
                    data: Vec::new(),
                },
            );
            map.insert(
                "/rw2".to_string(),
                MockNode {
                    kind: VfsNodeKind::Directory,
                    readonly: false,
                    data: Vec::new(),
                },
            );
            map.insert(
                "/ro".to_string(),
                MockNode {
                    kind: VfsNodeKind::Directory,
                    readonly: true,
                    data: Vec::new(),
                },
            );
            map.insert(
                "/ro/readme.txt".to_string(),
                MockNode {
                    kind: VfsNodeKind::File,
                    readonly: true,
                    data: b"read-only".to_vec(),
                },
            );
            Self {
                nodes: Mutex::new(map),
            }
        }

        fn node_meta(node: &MockNode) -> VfsMetadata {
            match node.kind {
                VfsNodeKind::Directory => VfsMetadata {
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    permissions: if node.readonly { 0o555 } else { 0o755 },
                    modified_unix: 1000,
                    accessed_unix: None,
                    created_unix: None,
                    readonly: node.readonly,
                },
                VfsNodeKind::File => VfsMetadata {
                    kind: VfsNodeKind::File,
                    size: node.data.len() as u64,
                    permissions: if node.readonly { 0o444 } else { 0o644 },
                    modified_unix: 1000,
                    accessed_unix: None,
                    created_unix: None,
                    readonly: node.readonly,
                },
                VfsNodeKind::Symlink => VfsMetadata {
                    kind: VfsNodeKind::Symlink,
                    size: 0,
                    permissions: 0o777,
                    modified_unix: 1000,
                    accessed_unix: None,
                    created_unix: None,
                    readonly: node.readonly,
                },
            }
        }
    }

    #[async_trait]
    impl RemoteFsClient for MockRemoteFs {
        async fn stat(&self, path: &str) -> CrodefResult<VfsMetadata> {
            let guard = self.nodes.lock().await;
            let node = guard
                .get(path)
                .ok_or_else(|| CrodefError::NotFound(path.to_string()))?;
            Ok(Self::node_meta(node))
        }

        async fn readdir(&self, path: &str) -> CrodefResult<Vec<VfsDirEntry>> {
            let guard = self.nodes.lock().await;
            let parent = guard
                .get(path)
                .ok_or_else(|| CrodefError::NotFound(path.to_string()))?;
            if parent.kind != VfsNodeKind::Directory {
                return Err(CrodefError::NotADirectory(path.to_string()));
            }
            let prefix = if path == "/" {
                "/".to_string()
            } else {
                format!("{path}/")
            };
            let mut out = Vec::new();
            for (k, node) in guard.iter() {
                if k == path || !k.starts_with(&prefix) {
                    continue;
                }
                let rest = &k[prefix.len()..];
                if rest.contains('/') || rest.is_empty() {
                    continue;
                }
                out.push(VfsDirEntry {
                    name: rest.to_string(),
                    metadata: Self::node_meta(node),
                });
            }
            Ok(out)
        }

        async fn read_at(&self, path: &str, offset: u64, len: u32) -> CrodefResult<Vec<u8>> {
            let guard = self.nodes.lock().await;
            let node = guard
                .get(path)
                .ok_or_else(|| CrodefError::NotFound(path.to_string()))?;
            let off = offset as usize;
            if off >= node.data.len() {
                return Ok(Vec::new());
            }
            let end = off.saturating_add(len as usize).min(node.data.len());
            Ok(node.data[off..end].to_vec())
        }

        async fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> CrodefResult<u32> {
            let mut guard = self.nodes.lock().await;
            let node = guard
                .get_mut(path)
                .ok_or_else(|| CrodefError::NotFound(path.to_string()))?;
            if node.readonly {
                return Err(CrodefError::PermissionDenied("read-only".into()));
            }
            let off = offset as usize;
            if off + data.len() > node.data.len() {
                node.data.resize(off + data.len(), 0);
            }
            node.data[off..off + data.len()].copy_from_slice(data);
            Ok(data.len() as u32)
        }

        async fn create(&self, path: &str, _permissions: u32, truncate: bool) -> CrodefResult<()> {
            if path.starts_with("/ro/") || path == "/" {
                return Err(CrodefError::PermissionDenied("read-only".into()));
            }
            let mut guard = self.nodes.lock().await;
            if let Some(existing) = guard.get_mut(path) {
                if truncate {
                    existing.data.clear();
                }
                return Ok(());
            }
            guard.insert(
                path.to_string(),
                MockNode {
                    kind: VfsNodeKind::File,
                    readonly: false,
                    data: Vec::new(),
                },
            );
            Ok(())
        }

        async fn mkdir(&self, path: &str, _permissions: u32) -> CrodefResult<()> {
            if path.starts_with("/ro/") || path == "/" {
                return Err(CrodefError::PermissionDenied("read-only".into()));
            }
            let mut guard = self.nodes.lock().await;
            if guard.contains_key(path) {
                return Err(CrodefError::AlreadyExists(path.to_string()));
            }
            guard.insert(
                path.to_string(),
                MockNode {
                    kind: VfsNodeKind::Directory,
                    readonly: false,
                    data: Vec::new(),
                },
            );
            Ok(())
        }

        async fn unlink(&self, path: &str) -> CrodefResult<()> {
            if path.starts_with("/ro/") || path == "/" {
                return Err(CrodefError::PermissionDenied("read-only".into()));
            }
            let mut guard = self.nodes.lock().await;
            guard
                .remove(path)
                .ok_or_else(|| CrodefError::NotFound(path.to_string()))?;
            Ok(())
        }

        async fn rmdir(&self, path: &str) -> CrodefResult<()> {
            self.unlink(path).await
        }

        async fn rename(&self, from: &str, to: &str) -> CrodefResult<()> {
            if from.starts_with("/ro/") || to.starts_with("/ro/") {
                return Err(CrodefError::PermissionDenied("read-only".into()));
            }
            let from_share = from.trim_start_matches('/').split('/').next().unwrap_or("");
            let to_share = to.trim_start_matches('/').split('/').next().unwrap_or("");
            if from_share != to_share {
                return Err(CrodefError::Unsupported("cross-share rename".into()));
            }
            let mut guard = self.nodes.lock().await;
            let node = guard
                .remove(from)
                .ok_or_else(|| CrodefError::NotFound(from.to_string()))?;
            guard.insert(to.to_string(), node);
            Ok(())
        }

        async fn truncate(&self, path: &str, new_size: u64) -> CrodefResult<()> {
            let mut guard = self.nodes.lock().await;
            let node = guard
                .get_mut(path)
                .ok_or_else(|| CrodefError::NotFound(path.to_string()))?;
            if node.readonly {
                return Err(CrodefError::PermissionDenied("read-only".into()));
            }
            node.data.resize(new_size as usize, 0);
            Ok(())
        }

        async fn statfs(&self, _path: &str) -> CrodefResult<VfsStatFs> {
            Ok(VfsStatFs {
                total_bytes: 1024 * 1024,
                free_bytes: 512 * 1024,
                available_bytes: 256 * 1024,
                block_size: 4096,
                max_name_len: 255,
            })
        }
    }

    #[tokio::test]
    async fn fuse_fs_handles_crud_readonly_access_and_readdirplus_counts() {
        let client = Arc::new(MockRemoteFs::new());
        let flag = Arc::new(AtomicBool::new(true));
        let fs = CrodefFuseFs::new(client, flag);
        let req = Request {
            unique: 1,
            uid: 1000,
            gid: 1000,
            pid: 1,
        };

        // Lookup shares from root.
        let rw = fs.lookup(req, ROOT_INODE, OsStr::new("rw")).await.unwrap();
        let ro = fs.lookup(req, ROOT_INODE, OsStr::new("ro")).await.unwrap();
        assert_eq!(rw.attr.perm, 0o755);
        assert_eq!(ro.attr.perm, 0o555);

        // Mutations on root fail with EACCES.
        assert_eq!(
            fs.mkdir(req, ROOT_INODE, OsStr::new("bad"), 0o755, 0)
                .await
                .unwrap_err(),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            fs.access(req, ROOT_INODE, libc::W_OK as u32)
                .await
                .unwrap_err(),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            fs.access(req, ro.attr.ino, libc::W_OK as u32)
                .await
                .unwrap_err(),
            Errno::from(libc::EACCES)
        );
        fs.access(req, rw.attr.ino, libc::W_OK as u32)
            .await
            .unwrap();

        // Create, write, truncate via setattr, read back, rename, unlink.
        let created = fs
            .create(
                req,
                rw.attr.ino,
                OsStr::new("a.txt"),
                0o644,
                (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u32,
            )
            .await
            .unwrap();
        let written = fs
            .write(req, created.attr.ino, created.fh, 0, b"hello world", 0, 0)
            .await
            .unwrap();
        assert_eq!(written.written, 11);

        let truncated = fs
            .setattr(
                req,
                created.attr.ino,
                Some(created.fh),
                SetAttr {
                    size: Some(5),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(truncated.attr.size, 5);
        let read_back = fs
            .read(req, created.attr.ino, created.fh, 0, 100)
            .await
            .unwrap();
        assert_eq!(read_back.data.as_ref(), b"hello");
        fs.release(req, created.attr.ino, created.fh, 0, 0, true)
            .await
            .unwrap();

        // Cross-share rename into ReadOnly fails with EACCES, and between RW shares maps to EXDEV.
        let rw2 = fs.lookup(req, ROOT_INODE, OsStr::new("rw2")).await.unwrap();
        assert_eq!(
            fs.rename(req, rw.attr.ino, OsStr::new("a.txt"), ro.attr.ino, OsStr::new("b.txt"))
                .await
                .unwrap_err(),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            fs.rename(req, rw.attr.ino, OsStr::new("a.txt"), rw2.attr.ino, OsStr::new("b.txt"))
                .await
                .unwrap_err(),
            Errno::from(libc::EXDEV)
        );

        // ReadOnly file setattr/open(O_WRONLY) rejected with EACCES.
        let ro_file = fs
            .lookup(req, ro.attr.ino, OsStr::new("readme.txt"))
            .await
            .unwrap();
        assert_eq!(
            fs.open(req, ro_file.attr.ino, libc::O_WRONLY as u32)
                .await
                .unwrap_err(),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            fs.setattr(
                req,
                ro_file.attr.ino,
                None,
                SetAttr {
                    size: Some(0),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err(),
            Errno::from(libc::EACCES)
        );

        // readdirplus early drop returns unpacked nlookup counts.
        let dir_open = fs.opendir(req, ro.attr.ino, 0).await.unwrap();
        {
            let reply = fs
                .readdirplus(req, ro.attr.ino, dir_open.fh, 0, 0)
                .await
                .unwrap();
            let mut stream = Box::pin(reply.entries);
            // Consume `.` and `..`, drop before `readme.txt` is consumed.
            assert_eq!(stream.next().await.unwrap().unwrap().name, ".");
            assert_eq!(stream.next().await.unwrap().unwrap().name, "..");
        }
        // `ro_file` had nlookup=1 from lookup; unpacked readdirplus item must have rolled back to 1.
        let nlookup_after_drop = fs
            .state
            .read()
            .await
            .inodes
            .get(ro_file.attr.ino)
            .unwrap()
            .nlookup;
        assert_eq!(nlookup_after_drop, 1);
        fs.releasedir(req, ro.attr.ino, dir_open.fh, 0).await.unwrap();

        // statfs succeeds.
        let sf = fs.statfs(req, ROOT_INODE).await.unwrap();
        assert_eq!(sf.bsize, 4096);
        assert_eq!(sf.blocks, 256);
    }
}
