use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crodef_types::{
    CrodefError, DeviceId, Result, VfsDirEntry, VfsMetadata, VfsNodeKind, VfsRouter,
};
use russh_sftp::extensions::{self, Statvfs, StatvfsExtension};
use russh_sftp::protocol::{
    Attrs, Data, ExtendedReply, File, FileAttributes, FileMode, Handle, Name, OpenFlags, Packet,
    SftpHandle, SftpString, Status, StatusCode, Version,
};
use russh_sftp::server::{Handler as SftpHandler, StatusReply};

const MAX_READ_LEN: u32 = 1024 * 1024;
const READDIR_BATCH_SIZE: usize = 64;

/// Normalizes an SFTP POSIX virtual path via `crodef-vfs`, blocking NUL bytes, backslashes, and `..` traversal.
pub fn normalize_virtual_path(raw: &str) -> Result<String> {
    if raw == "." || raw == "./" {
        return Ok("/".to_string());
    }
    match crodef_vfs::normalize_virtual_path(raw)? {
        crodef_vfs::VirtualPath::Root => Ok("/".to_string()),
        crodef_vfs::VirtualPath::Share {
            share_name,
            rel_path,
        } => {
            let mut out = format!("/{share_name}");
            let rel_lossy = rel_path.to_string_lossy();
            for seg in rel_lossy.split('/').filter(|s| !s.is_empty()) {
                out.push('/');
                out.push_str(seg);
            }
            Ok(out)
        }
    }
}

/// Converts a `VfsMetadata` record into SFTPv3 `FileAttributes`.
pub fn vfs_metadata_to_sftp_attrs(meta: &VfsMetadata) -> FileAttributes {
    let mode_bits = match meta.kind {
        VfsNodeKind::Directory => FileMode::DIR.bits(),
        VfsNodeKind::File => FileMode::REG.bits(),
        VfsNodeKind::Symlink => FileMode::LNK.bits(),
    };
    let perm_bits = if meta.readonly {
        (meta.permissions & 0o777) & !0o222
    } else {
        meta.permissions & 0o777
    };

    FileAttributes {
        size: Some(meta.size),
        uid: Some(0),
        user: None,
        gid: Some(0),
        group: None,
        permissions: Some(mode_bits | perm_bits),
        atime: Some(
            meta.accessed_unix
                .unwrap_or(meta.modified_unix)
                .min(u32::MAX as u64) as u32,
        ),
        mtime: Some(meta.modified_unix.min(u32::MAX as u64) as u32),
    }
}

fn map_crodef_error(err: CrodefError) -> StatusReply {
    match err {
        CrodefError::NotFound(msg) => StatusCode::NoSuchFile.with_message(msg),
        CrodefError::PermissionDenied(msg) => StatusCode::PermissionDenied.with_message(msg),
        CrodefError::PathTraversal(msg) => {
            StatusCode::PermissionDenied.with_message(format!("path traversal blocked: {msg}"))
        }
        CrodefError::SymlinkEscape(msg) => {
            StatusCode::PermissionDenied.with_message(format!("symlink escape blocked: {msg}"))
        }
        CrodefError::UntrustedPeer(msg) => StatusCode::PermissionDenied.with_message(msg),
        CrodefError::Unsupported(msg) => StatusCode::OpUnsupported.with_message(msg),
        CrodefError::AlreadyExists(msg) => {
            StatusCode::Failure.with_message(format!("already exists: {msg}"))
        }
        CrodefError::IsADirectory(msg) => {
            StatusCode::Failure.with_message(format!("is a directory: {msg}"))
        }
        CrodefError::NotADirectory(msg) => {
            StatusCode::Failure.with_message(format!("not a directory: {msg}"))
        }
        CrodefError::DirectoryNotEmpty(msg) => {
            StatusCode::Failure.with_message(format!("directory not empty: {msg}"))
        }
        CrodefError::InvalidInput(msg) => StatusCode::BadMessage.with_message(msg),
        CrodefError::Timeout(msg) => StatusCode::Failure.with_message(format!("timeout: {msg}")),
        CrodefError::Io(io_err) => match io_err.kind() {
            ErrorKind::NotFound => StatusCode::NoSuchFile.with_message(io_err.to_string()),
            ErrorKind::PermissionDenied => {
                StatusCode::PermissionDenied.with_message(io_err.to_string())
            }
            ErrorKind::AlreadyExists => {
                StatusCode::Failure.with_message(format!("already exists: {io_err}"))
            }
            ErrorKind::InvalidInput => StatusCode::BadMessage.with_message(io_err.to_string()),
            ErrorKind::Unsupported => StatusCode::OpUnsupported.with_message(io_err.to_string()),
            _ => StatusCode::Failure.with_message(io_err.to_string()),
        },
        other => StatusCode::Failure.with_message(other.to_string()),
    }
}

enum OpenHandle {
    File {
        path: String,
        readable: bool,
        writable: bool,
        append: bool,
    },
    Dir {
        path: String,
        entries: Vec<VfsDirEntry>,
        cursor: usize,
    },
}

/// Shared atomic byte counters for an active SFTP/SSH session.
#[derive(Debug, Default)]
pub struct SessionByteCounters {
    pub bytes_read: AtomicU64,
    pub bytes_written: AtomicU64,
}

/// Per-connection SFTPv3 server handler strictly bound to one authenticated `DeviceId`.
pub struct CrodefSftpHandler {
    peer_id: DeviceId,
    vfs: Arc<dyn VfsRouter>,
    counters: Arc<SessionByteCounters>,
    next_handle: u64,
    handles: HashMap<SftpHandle, OpenHandle>,
    initialized: bool,
}

impl CrodefSftpHandler {
    pub fn new(peer_id: DeviceId, vfs: Arc<dyn VfsRouter>) -> Self {
        Self::with_counters(peer_id, vfs, Arc::new(SessionByteCounters::default()))
    }

    pub fn with_counters(
        peer_id: DeviceId,
        vfs: Arc<dyn VfsRouter>,
        counters: Arc<SessionByteCounters>,
    ) -> Self {
        Self {
            peer_id,
            vfs,
            counters,
            next_handle: 1,
            handles: HashMap::new(),
            initialized: false,
        }
    }

    fn alloc_handle(&mut self) -> SftpHandle {
        let id = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        SftpHandle::from(format!("h{id}"))
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

impl SftpHandler for CrodefSftpHandler {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusReply::new(StatusCode::OpUnsupported)
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> std::result::Result<Version, Self::Error> {
        if self.initialized {
            return Err(StatusCode::BadMessage.with_message("duplicate SSH_FXP_INIT"));
        }
        self.initialized = true;
        let mut version = Version::new();
        version
            .extensions
            .insert(extensions::STATVFS.to_string(), "2".to_string());
        Ok(version)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> std::result::Result<Handle, Self::Error> {
        let path = normalize_virtual_path(&filename).map_err(map_crodef_error)?;
        let perms = attrs.permissions.map(|p| p & 0o777).filter(|&p| p != 0).unwrap_or(0o644);
        let wants_write =
            pflags.intersects(OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE);
        let writable =
            pflags.intersects(OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::TRUNCATE);
        let readable = pflags.contains(OpenFlags::READ) || !wants_write;

        if pflags.contains(OpenFlags::CREATE) {
            match self.vfs.stat(&self.peer_id, &path).await {
                Ok(meta) => {
                    if meta.kind == VfsNodeKind::Directory {
                        return Err(StatusCode::Failure.with_message("is a directory: cannot open as file"));
                    }
                    if pflags.contains(OpenFlags::EXCLUDE) {
                        return Err(StatusCode::Failure.with_message(format!("already exists: {path}")));
                    }
                    let access = self
                        .vfs
                        .access_for(&self.peer_id, &path)
                        .await
                        .map_err(map_crodef_error)?;
                    if !access.can_write() {
                        return Err(StatusCode::PermissionDenied.with_message("write not permitted"));
                    }
                    if pflags.contains(OpenFlags::TRUNCATE) {
                        self.vfs
                            .truncate(&self.peer_id, &path, 0)
                            .await
                            .map_err(map_crodef_error)?;
                    }
                }
                Err(CrodefError::NotFound(_)) => {
                    self.vfs
                        .create_file(&self.peer_id, &path, perms, pflags.contains(OpenFlags::TRUNCATE))
                        .await
                        .map_err(map_crodef_error)?;
                }
                Err(err) => return Err(map_crodef_error(err)),
            }
        } else {
            let meta = self
                .vfs
                .stat(&self.peer_id, &path)
                .await
                .map_err(map_crodef_error)?;
            if meta.kind == VfsNodeKind::Directory {
                return Err(StatusCode::Failure.with_message("is a directory: cannot open as file"));
            }
            if wants_write {
                let access = self
                    .vfs
                    .access_for(&self.peer_id, &path)
                    .await
                    .map_err(map_crodef_error)?;
                if !access.can_write() {
                    return Err(StatusCode::PermissionDenied.with_message("write not permitted"));
                }
                if pflags.contains(OpenFlags::TRUNCATE) {
                    self.vfs
                        .truncate(&self.peer_id, &path, 0)
                        .await
                        .map_err(map_crodef_error)?;
                }
            }
        }

        let handle = self.alloc_handle();
        self.handles.insert(
            handle.clone(),
            OpenHandle::File {
                path,
                readable,
                writable: writable || pflags.contains(OpenFlags::CREATE),
                append: pflags.contains(OpenFlags::APPEND),
            },
        );
        Ok(Handle { id, handle })
    }

    async fn close(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> std::result::Result<Status, Self::Error> {
        if self.handles.remove(&handle).is_some() {
            Ok(ok_status(id))
        } else {
            Err(StatusCode::Failure.with_message("invalid SFTP handle"))
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> std::result::Result<Data, Self::Error> {
        let (path, readable) = match self.handles.get(&handle) {
            Some(OpenHandle::File { path, readable, .. }) => (path.clone(), *readable),
            Some(OpenHandle::Dir { .. }) => {
                return Err(StatusCode::Failure.with_message("is a directory"));
            }
            None => return Err(StatusCode::Failure.with_message("invalid file handle")),
        };

        if !readable {
            return Err(StatusCode::PermissionDenied.with_message("handle not opened for reading"));
        }

        let clamped_len = len.min(MAX_READ_LEN);
        if clamped_len == 0 {
            return Ok(Data {
                id,
                data: Vec::new(),
            });
        }

        let data = self
            .vfs
            .read_at(&self.peer_id, &path, offset, clamped_len)
            .await
            .map_err(map_crodef_error)?;
        if data.is_empty() {
            return Err(StatusReply::new(StatusCode::Eof));
        }

        self.counters
            .bytes_read
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> std::result::Result<Status, Self::Error> {
        let (path, writable, append) = match self.handles.get(&handle) {
            Some(OpenHandle::File {
                path,
                writable,
                append,
                ..
            }) => (path.clone(), *writable, *append),
            Some(OpenHandle::Dir { .. }) => {
                return Err(StatusCode::Failure.with_message("is a directory"));
            }
            None => return Err(StatusCode::Failure.with_message("invalid file handle")),
        };

        if !writable {
            return Err(StatusCode::PermissionDenied.with_message("handle not opened for writing"));
        }

        let write_offset = if append {
            self.vfs
                .stat(&self.peer_id, &path)
                .await
                .map_err(map_crodef_error)?
                .size
        } else {
            offset
        };

        let mut pos = 0usize;
        while pos < data.len() {
            let written = self
                .vfs
                .write_at(
                    &self.peer_id,
                    &path,
                    write_offset.saturating_add(pos as u64),
                    &data[pos..],
                )
                .await
                .map_err(map_crodef_error)?;
            if written == 0 {
                return Err(StatusCode::Failure.with_message("short write of 0 bytes"));
            }
            self.counters
                .bytes_written
                .fetch_add(written as u64, Ordering::Relaxed);
            pos += written as usize;
        }

        Ok(ok_status(id))
    }

    async fn lstat(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> std::result::Result<Attrs, Self::Error> {
        let path = match self.handles.get(&handle) {
            Some(OpenHandle::File { path, .. } | OpenHandle::Dir { path, .. }) => path.clone(),
            None => return Err(StatusCode::Failure.with_message("invalid handle")),
        };
        let meta = self
            .vfs
            .stat(&self.peer_id, &path)
            .await
            .map_err(map_crodef_error)?;
        Ok(Attrs {
            id,
            attrs: vfs_metadata_to_sftp_attrs(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> std::result::Result<Status, Self::Error> {
        let norm = normalize_virtual_path(&path).map_err(map_crodef_error)?;
        let access = self
            .vfs
            .access_for(&self.peer_id, &norm)
            .await
            .map_err(map_crodef_error)?;
        if !access.can_write() {
            return Err(StatusCode::PermissionDenied.with_message("read-only path"));
        }
        if let Some(new_size) = attrs.size {
            self.vfs
                .truncate(&self.peer_id, &norm, new_size)
                .await
                .map_err(map_crodef_error)?;
        } else {
            let _ = self
                .vfs
                .stat(&self.peer_id, &norm)
                .await
                .map_err(map_crodef_error)?;
        }
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> std::result::Result<Status, Self::Error> {
        let path = match self.handles.get(&handle) {
            Some(OpenHandle::File { path, .. } | OpenHandle::Dir { path, .. }) => path.clone(),
            None => return Err(StatusCode::Failure.with_message("invalid handle")),
        };
        self.setstat(id, path, attrs).await
    }

    async fn opendir(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Handle, Self::Error> {
        let norm = normalize_virtual_path(&path).map_err(map_crodef_error)?;
        let entries = self
            .vfs
            .readdir(&self.peer_id, &norm)
            .await
            .map_err(map_crodef_error)?;
        let handle = self.alloc_handle();
        self.handles.insert(
            handle.clone(),
            OpenHandle::Dir {
                path: norm,
                entries,
                cursor: 0,
            },
        );
        Ok(Handle { id, handle })
    }

    async fn readdir(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> std::result::Result<Name, Self::Error> {
        let Some(OpenHandle::Dir {
            entries, cursor, ..
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::Failure.with_message("invalid directory handle"));
        };

        if *cursor >= entries.len() {
            return Err(StatusReply::new(StatusCode::Eof));
        }

        let end = (*cursor + READDIR_BATCH_SIZE).min(entries.len());
        let files = entries[*cursor..end]
            .iter()
            .map(|entry| File::new(entry.name.clone(), vfs_metadata_to_sftp_attrs(&entry.metadata)))
            .collect();
        *cursor = end;
        Ok(Name { id, files })
    }

    async fn remove(
        &mut self,
        id: u32,
        filename: SftpString,
    ) -> std::result::Result<Status, Self::Error> {
        let norm = normalize_virtual_path(&filename).map_err(map_crodef_error)?;
        self.vfs
            .remove_file(&self.peer_id, &norm)
            .await
            .map_err(map_crodef_error)?;
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> std::result::Result<Status, Self::Error> {
        let norm = normalize_virtual_path(&path).map_err(map_crodef_error)?;
        let perms = attrs.permissions.map(|p| p & 0o777).filter(|&p| p != 0).unwrap_or(0o755);
        self.vfs
            .mkdir(&self.peer_id, &norm, perms)
            .await
            .map_err(map_crodef_error)?;
        Ok(ok_status(id))
    }

    async fn rmdir(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Status, Self::Error> {
        let norm = normalize_virtual_path(&path).map_err(map_crodef_error)?;
        self.vfs
            .remove_dir(&self.peer_id, &norm)
            .await
            .map_err(map_crodef_error)?;
        Ok(ok_status(id))
    }

    async fn realpath(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Name, Self::Error> {
        let norm = normalize_virtual_path(&path).map_err(map_crodef_error)?;
        let meta = self
            .vfs
            .stat(&self.peer_id, &norm)
            .await
            .map_err(map_crodef_error)?;
        Ok(Name {
            id,
            files: vec![File::new(norm, vfs_metadata_to_sftp_attrs(&meta))],
        })
    }

    async fn stat(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Attrs, Self::Error> {
        let norm = normalize_virtual_path(&path).map_err(map_crodef_error)?;
        let meta = self
            .vfs
            .stat(&self.peer_id, &norm)
            .await
            .map_err(map_crodef_error)?;
        Ok(Attrs {
            id,
            attrs: vfs_metadata_to_sftp_attrs(&meta),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> std::result::Result<Status, Self::Error> {
        let old_norm = normalize_virtual_path(&oldpath).map_err(map_crodef_error)?;
        let new_norm = normalize_virtual_path(&newpath).map_err(map_crodef_error)?;
        self.vfs
            .rename(&self.peer_id, &old_norm, &new_norm)
            .await
            .map_err(map_crodef_error)?;
        Ok(ok_status(id))
    }

    async fn readlink(
        &mut self,
        _id: u32,
        _path: SftpString,
    ) -> std::result::Result<Name, Self::Error> {
        Err(StatusCode::OpUnsupported.with_message("readlink disabled in Crodef VFS sandbox"))
    }

    async fn symlink(
        &mut self,
        _id: u32,
        _linkpath: SftpString,
        _targetpath: SftpString,
    ) -> std::result::Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied.with_message("symlink creation disabled in Crodef VFS sandbox"))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> std::result::Result<Packet, Self::Error> {
        if request != extensions::STATVFS {
            return Err(StatusCode::OpUnsupported.into());
        }
        let mut bytes = bytes::Bytes::from(data);
        let req = russh_sftp::de::from_bytes::<StatvfsExtension>(&mut bytes)
            .map_err(|_| StatusCode::BadMessage.with_message("invalid statvfs request"))?;
        let norm = normalize_virtual_path(&req.path).map_err(map_crodef_error)?;
        if norm != "/" {
            let _ = self
                .vfs
                .stat(&self.peer_id, &norm)
                .await
                .map_err(map_crodef_error)?;
        }

        let shares = self
            .vfs
            .list_shares(&self.peer_id)
            .await
            .map_err(map_crodef_error)?;

        let (total_bytes, available_bytes, readonly) = if norm == "/" {
            let mut total = 0u64;
            let mut avail = 0u64;
            for share in &shares {
                total = total.saturating_add(share.total_bytes.unwrap_or(0));
                avail = avail.saturating_add(share.available_bytes.unwrap_or(0));
            }
            (total, avail, true)
        } else {
            let share_name = norm
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap_or_default();
            let share = shares
                .iter()
                .find(|s| s.name == share_name)
                .ok_or_else(|| StatusCode::NoSuchFile.with_message("share not found"))?;
            (
                share.total_bytes.unwrap_or(0),
                share.available_bytes.unwrap_or(0),
                !share.access.can_write(),
            )
        };

        let block_size = 4096u64;
        let statvfs = Statvfs {
            block_size,
            fragment_size: block_size,
            blocks: total_bytes / block_size,
            blocks_free: available_bytes / block_size,
            blocks_avail: available_bytes / block_size,
            inodes: 0,
            inodes_free: 0,
            inodes_avail: 0,
            fs_id: 0,
            flags: u64::from(readonly),
            name_max: 255,
        };
        let encoded = russh_sftp::ser::to_bytes(&statvfs)
            .map_err(|_| StatusCode::Failure.with_message("statvfs encode error"))?;
        Ok(Packet::ExtendedReply(ExtendedReply {
            id,
            data: encoded.to_vec(),
        }))
    }
}
