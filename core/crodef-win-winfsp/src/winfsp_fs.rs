//! Windows-only WinFsp `FileSystemContext` implementation backed by `RemoteFsClient`.
//!
//! All `winfsp 0.13.3` trait signatures and types in this module are verified directly against
//! `winfsp-0.13.3+winfsp-2.1/src/` (`filesystem/context.rs`, `filesystem/directory.rs`,
//! `filesystem/internals/{fileinfo,volumeinfo,widenameinfo}.rs`, `host/{fshost,volumeparams}.rs`,
//! `constants.rs`, `error.rs`, `init.rs`).

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tracing::{debug, warn};

use crodef_types::{CrodefError, RemoteFsClient, Result as CrodefResult, VfsMetadata, VfsNodeKind};
use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, Result as FspResult, U16CStr, winfsp_init};

use crate::env::{WinFspMountOptions, ensure_winfsp_dll_loaded};
use crate::mapping::{
    align_up_allocation_size, create_opts, crodef_error_to_ntstatus, escape_windows_component,
    is_protected_vfs_path, ntstatus, unix_to_windows_filetime, vfs_metadata_to_win_attributes,
    windows_to_vfs_path,
};

const FALLBACK_TOTAL_BYTES: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB
const FALLBACK_FREE_BYTES: u64 = 512 * 1024 * 1024 * 1024; // 512 GiB

/// Per-open-handle context tracked by WinFsp (`UmFileContextIsUserContext2 = 1`).
pub struct CrodefFileContext {
    vfs_path: RwLock<String>,
    is_dir: AtomicBool,
    delete_on_close: AtomicBool,
    dir_buffer: DirBuffer,
    index_number: u64,
}

impl CrodefFileContext {
    fn new(vfs_path: String, is_dir: bool, delete_on_close: bool, index_number: u64) -> Self {
        Self {
            vfs_path: RwLock::new(vfs_path),
            is_dir: AtomicBool::new(is_dir),
            delete_on_close: AtomicBool::new(delete_on_close),
            dir_buffer: DirBuffer::new(),
            index_number,
        }
    }

    /// Returns the current VFS path associated with this open handle.
    pub fn current_vfs_path(&self) -> String {
        self.vfs_path
            .read()
            .expect("CrodefFileContext vfs_path lock poisoned")
            .clone()
    }

    /// Returns whether this open handle currently represents a directory.
    pub fn is_dir(&self) -> bool {
        self.is_dir.load(Ordering::Acquire)
    }

    /// Returns whether delete-on-close has been requested for this handle.
    pub fn delete_on_close(&self) -> bool {
        self.delete_on_close.load(Ordering::Acquire)
    }

    /// Returns the synthetic Windows file index number for this handle.
    pub fn index_number(&self) -> u64 {
        self.index_number
    }

    fn set_vfs_path(&self, new_path: String) {
        *self
            .vfs_path
            .write()
            .expect("CrodefFileContext vfs_path lock poisoned") = new_path;
    }
}

/// WinFsp `FileSystemContext` bridging synchronous WinFsp callbacks onto an async `RemoteFsClient`
/// via a Tokio runtime handle.
pub struct CrodefWinFspContext {
    client: Arc<dyn RemoteFsClient>,
    tokio_handle: tokio::runtime::Handle,
    volume_label: String,
}

impl CrodefWinFspContext {
    /// Creates a new WinFsp filesystem context for a paired remote peer.
    pub fn new(
        client: Arc<dyn RemoteFsClient>,
        tokio_handle: tokio::runtime::Handle,
        volume_label: impl Into<String>,
    ) -> Self {
        Self {
            client,
            tokio_handle,
            volume_label: volume_label.into(),
        }
    }

    fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.tokio_handle.block_on(fut)
    }

    fn map_err(err: CrodefError) -> FspError {
        FspError::NTSTATUS(crodef_error_to_ntstatus(&err))
    }

    fn u16_to_vfs_path(file_name: &U16CStr) -> FspResult<String> {
        let win_path = file_name
            .to_string()
            .map_err(|_| FspError::NTSTATUS(ntstatus::STATUS_OBJECT_NAME_INVALID))?;
        windows_to_vfs_path(&win_path).map_err(|err| {
            let status = match &err {
                CrodefError::InvalidInput(_) => ntstatus::STATUS_OBJECT_NAME_INVALID,
                _ => crodef_error_to_ntstatus(&err),
            };
            FspError::NTSTATUS(status)
        })
    }

    fn fill_file_info(out: &mut FileInfo, meta: &VfsMetadata, index_number: u64) {
        let is_dir = meta.kind == VfsNodeKind::Directory;
        out.file_attributes = vfs_metadata_to_win_attributes(meta);
        out.reparse_tag = 0;
        out.file_size = if is_dir { 0 } else { meta.size };
        out.allocation_size = if is_dir {
            0
        } else {
            align_up_allocation_size(meta.size)
        };
        let modified = unix_to_windows_filetime(meta.modified_unix);
        let accessed = meta
            .accessed_unix
            .map(unix_to_windows_filetime)
            .unwrap_or(modified);
        let created = meta
            .created_unix
            .map(unix_to_windows_filetime)
            .unwrap_or(modified);
        out.creation_time = created;
        out.last_access_time = accessed;
        out.last_write_time = modified;
        out.change_time = modified;
        out.index_number = index_number;
        out.hard_links = 0;
        out.ea_size = 0;
    }

    fn path_index_number(vfs_path: &str) -> u64 {
        if vfs_path == "/" {
            return 1;
        }
        // Deterministic 64-bit FNV-1a hash so index numbers stay stable across stat/open/readdir.
        let mut hash: u64 = 0xcbf29ce484222325;
        for byte in vfs_path.as_bytes() {
            hash ^= *byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        if hash <= 1 { 2 } else { hash }
    }

    fn aggregate_share_capacity(&self) -> (u64, u64) {
        let Ok(shares) = self.block_on(self.client.readdir("/")) else {
            return (FALLBACK_TOTAL_BYTES, FALLBACK_FREE_BYTES);
        };
        let mut max_total = 0u64;
        let mut max_avail = 0u64;
        for entry in shares {
            if entry.metadata.kind != VfsNodeKind::Directory {
                continue;
            }
            let share_path = format!("/{}", entry.name);
            if let Ok(st) = self.block_on(self.client.statfs(&share_path)) {
                max_total = max_total.max(st.total_bytes);
                let avail = if st.available_bytes > 0 {
                    st.available_bytes
                } else {
                    st.free_bytes
                };
                max_avail = max_avail.max(avail);
            }
        }
        if max_total > 0 {
            (max_total, max_avail.min(max_total))
        } else {
            (FALLBACK_TOTAL_BYTES, FALLBACK_FREE_BYTES)
        }
    }
}

impl FileSystemContext for CrodefWinFspContext {
    type FileContext = CrodefFileContext;

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        let (total_size, free_size) = match self.block_on(self.client.statfs("/")) {
            Ok(st) if st.total_bytes > 0 => {
                let avail = if st.available_bytes > 0 {
                    st.available_bytes
                } else {
                    st.free_bytes
                };
                (st.total_bytes, avail.min(st.total_bytes))
            }
            Ok(_) | Err(CrodefError::Unsupported(_)) => self.aggregate_share_capacity(),
            Err(err) => return Err(Self::map_err(err)),
        };

        out_volume_info.total_size = total_size;
        out_volume_info.free_size = free_size;
        out_volume_info.set_volume_label(&self.volume_label);
        Ok(())
    }

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let vfs_path = Self::u16_to_vfs_path(file_name)?;
        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;

        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: vfs_metadata_to_win_attributes(&meta),
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let vfs_path = Self::u16_to_vfs_path(file_name)?;
        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        let is_dir = meta.kind == VfsNodeKind::Directory;

        if (create_options & create_opts::FILE_DIRECTORY_FILE) != 0 && !is_dir {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_NOT_A_DIRECTORY));
        }
        if (create_options & create_opts::FILE_NON_DIRECTORY_FILE) != 0 && is_dir {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_FILE_IS_A_DIRECTORY));
        }

        let delete_on_close = (create_options & create_opts::FILE_DELETE_ON_CLOSE) != 0;
        if delete_on_close {
            if is_protected_vfs_path(&vfs_path) {
                return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
            }
            if meta.readonly {
                return Err(FspError::NTSTATUS(ntstatus::STATUS_CANNOT_DELETE));
            }
        }

        let index_number = Self::path_index_number(&vfs_path);
        Self::fill_file_info(file_info.as_mut(), &meta, index_number);

        Ok(CrodefFileContext::new(
            vfs_path,
            is_dir,
            delete_on_close,
            index_number,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        if extra_buffer_is_reparse_point {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_NOT_SUPPORTED));
        }

        let vfs_path = Self::u16_to_vfs_path(file_name)?;
        if is_protected_vfs_path(&vfs_path) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
        }

        let is_dir = (create_options & create_opts::FILE_DIRECTORY_FILE) != 0;
        if is_dir {
            self.block_on(self.client.mkdir(&vfs_path, 0o755))
                .map_err(Self::map_err)?;
        } else {
            self.block_on(self.client.create(&vfs_path, 0o644, false))
                .map_err(Self::map_err)?;
        }

        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        let index_number = Self::path_index_number(&vfs_path);
        Self::fill_file_info(file_info.as_mut(), &meta, index_number);

        let delete_on_close = (create_options & create_opts::FILE_DELETE_ON_CLOSE) != 0;
        Ok(CrodefFileContext::new(
            vfs_path,
            meta.kind == VfsNodeKind::Directory,
            delete_on_close,
            index_number,
        ))
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if context.is_dir.load(Ordering::Acquire) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_FILE_IS_A_DIRECTORY));
        }
        let vfs_path = context.current_vfs_path();
        if is_protected_vfs_path(&vfs_path) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
        }
        self.block_on(self.client.truncate(&vfs_path, 0))
            .map_err(Self::map_err)?;
        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        Self::fill_file_info(file_info, &meta, context.index_number);
        Ok(())
    }

    fn cleanup(&self, context: &Self::FileContext, file_name: Option<&U16CStr>, flags: u32) {
        if !FspCleanupFlags::FspCleanupDelete.is_flagged(flags) {
            return;
        }
        let vfs_path = match file_name {
            Some(name) => match Self::u16_to_vfs_path(name) {
                Ok(p) => p,
                Err(err) => {
                    warn!(?err, "cleanup failed to translate Windows filename");
                    return;
                }
            },
            None => context.current_vfs_path(),
        };
        if is_protected_vfs_path(&vfs_path) {
            return;
        }

        let res = if context.is_dir.load(Ordering::Acquire) {
            self.block_on(self.client.rmdir(&vfs_path))
        } else {
            self.block_on(self.client.unlink(&vfs_path))
        };
        if let Err(err) = res {
            warn!(path = %vfs_path, error = %err, "WinFsp cleanup delete failed");
        }
    }

    fn close(&self, _context: Self::FileContext) {}

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        if context.is_dir.load(Ordering::Acquire) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_FILE_IS_A_DIRECTORY));
        }
        if buffer.is_empty() {
            return Ok(0);
        }

        let vfs_path = context.current_vfs_path();
        let len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let data = self
            .block_on(self.client.read_at(&vfs_path, offset, len))
            .map_err(Self::map_err)?;
        if data.is_empty() {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_END_OF_FILE));
        }

        let copied = data.len().min(buffer.len());
        buffer[..copied].copy_from_slice(&data[..copied]);
        Ok(copied as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        if context.is_dir.load(Ordering::Acquire) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_FILE_IS_A_DIRECTORY));
        }
        let vfs_path = context.current_vfs_path();
        if is_protected_vfs_path(&vfs_path) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
        }

        let (actual_offset, slice) = if write_to_eof || constrained_io {
            let meta = self
                .block_on(self.client.stat(&vfs_path))
                .map_err(Self::map_err)?;
            let target_offset = if write_to_eof { meta.size } else { offset };
            if constrained_io {
                if target_offset >= meta.size {
                    Self::fill_file_info(file_info, &meta, context.index_number);
                    return Ok(0);
                }
                let max_len = (meta.size - target_offset) as usize;
                let end = buffer.len().min(max_len);
                (target_offset, &buffer[..end])
            } else {
                (target_offset, buffer)
            }
        } else {
            (offset, buffer)
        };

        let written = if slice.is_empty() {
            0
        } else {
            self.block_on(self.client.write_at(&vfs_path, actual_offset, slice))
                .map_err(Self::map_err)?
        };

        let updated = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        Self::fill_file_info(file_info, &updated, context.index_number);
        Ok(written)
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> FspResult<()> {
        let Some(fctx) = context else {
            return Ok(());
        };
        let vfs_path = fctx.current_vfs_path();
        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        Self::fill_file_info(file_info, &meta, fctx.index_number);
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        let vfs_path = context.current_vfs_path();
        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        context
            .is_dir
            .store(meta.kind == VfsNodeKind::Directory, Ordering::Release);
        Self::fill_file_info(file_info, &meta, context.index_number);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        // SFTP v3 RemoteFsClient does not expose remote utimens/attrib mutation; validate the
        // target still exists and refresh FileInfo so Explorer/app copies complete cleanly.
        let vfs_path = context.current_vfs_path();
        let meta = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;
        Self::fill_file_info(file_info, &meta, context.index_number);
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if context.is_dir.load(Ordering::Acquire) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_FILE_IS_A_DIRECTORY));
        }
        let vfs_path = context.current_vfs_path();
        if is_protected_vfs_path(&vfs_path) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
        }

        let current = self
            .block_on(self.client.stat(&vfs_path))
            .map_err(Self::map_err)?;

        if !set_allocation_size || new_size < current.size {
            self.block_on(self.client.truncate(&vfs_path, new_size))
                .map_err(Self::map_err)?;
            let updated = self
                .block_on(self.client.stat(&vfs_path))
                .map_err(Self::map_err)?;
            Self::fill_file_info(file_info, &updated, context.index_number);
            if set_allocation_size {
                file_info.allocation_size = align_up_allocation_size(new_size.max(updated.size));
            }
        } else {
            Self::fill_file_info(file_info, &current, context.index_number);
            file_info.allocation_size = align_up_allocation_size(new_size.max(current.size));
        }
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        if !context.is_dir.load(Ordering::Acquire) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_NOT_A_DIRECTORY));
        }

        let vfs_path = context.current_vfs_path();

        match context.dir_buffer.acquire(marker.is_none(), None) {
            Ok(lock) => {
                let mut dir_info = DirInfo::<255>::new();

                if vfs_path != "/" {
                    let cur_meta = self
                        .block_on(self.client.stat(&vfs_path))
                        .unwrap_or_else(|_| VfsMetadata::directory(0));

                    dir_info.reset();
                    Self::fill_file_info(
                        dir_info.file_info_mut(),
                        &cur_meta,
                        context.index_number,
                    );
                    dir_info.set_name(".")?;
                    lock.write(&mut dir_info)?;

                    let parent_vfs = match vfs_path.rsplit_once('/') {
                        Some(("", _)) | None => "/",
                        Some((parent, _)) => parent,
                    };
                    let parent_meta = self
                        .block_on(self.client.stat(parent_vfs))
                        .unwrap_or_else(|_| VfsMetadata::directory(0));
                    dir_info.reset();
                    Self::fill_file_info(
                        dir_info.file_info_mut(),
                        &parent_meta,
                        Self::path_index_number(parent_vfs),
                    );
                    dir_info.set_name("..")?;
                    lock.write(&mut dir_info)?;
                }

                let entries = self
                    .block_on(self.client.readdir(&vfs_path))
                    .map_err(Self::map_err)?;

                for entry in entries {
                    if entry.name == "." || entry.name == ".." {
                        continue;
                    }
                    let win_name = match escape_windows_component(&entry.name) {
                        Ok(name) => name,
                        Err(err) => {
                            debug!(name = %entry.name, error = %err, "skipping unmappable remote entry");
                            continue;
                        }
                    };

                    let child_vfs = if vfs_path == "/" {
                        format!("/{}", entry.name)
                    } else {
                        format!("{vfs_path}/{}", entry.name)
                    };

                    dir_info.reset();
                    Self::fill_file_info(
                        dir_info.file_info_mut(),
                        &entry.metadata,
                        Self::path_index_number(&child_vfs),
                    );
                    if let Err(err) = dir_info.set_name(&win_name) {
                        debug!(name = %win_name, ?err, "skipping directory entry exceeding DirInfo buffer");
                        continue;
                    }
                    lock.write(&mut dir_info)?;
                }
                drop(lock);
            }
            // WinFsp returns `FALSE` with `STATUS_SUCCESS` when `DirBuffer` is already populated
            // for subsequent paginated `marker` calls.
            Err(FspError::NTSTATUS(status)) if status == ntstatus::STATUS_SUCCESS => {}
            Err(err) => return Err(err),
        }

        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        let from_vfs = Self::u16_to_vfs_path(file_name)?;
        let to_vfs = Self::u16_to_vfs_path(new_file_name)?;

        if is_protected_vfs_path(&from_vfs) || is_protected_vfs_path(&to_vfs) {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
        }

        if from_vfs == to_vfs {
            return Ok(());
        }

        if !replace_if_exists {
            match self.block_on(self.client.stat(&to_vfs)) {
                Ok(_) => {
                    return Err(FspError::NTSTATUS(ntstatus::STATUS_OBJECT_NAME_COLLISION));
                }
                Err(CrodefError::NotFound(_)) => {}
                Err(err) => return Err(Self::map_err(err)),
            }
        }

        self.block_on(self.client.rename(&from_vfs, &to_vfs))
            .map_err(Self::map_err)?;
        context.set_vfs_path(to_vfs);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        let vfs_path = Self::u16_to_vfs_path(file_name)?;
        if delete_file {
            if is_protected_vfs_path(&vfs_path) {
                return Err(FspError::NTSTATUS(ntstatus::STATUS_ACCESS_DENIED));
            }
            let meta = self
                .block_on(self.client.stat(&vfs_path))
                .map_err(Self::map_err)?;
            if meta.readonly {
                return Err(FspError::NTSTATUS(ntstatus::STATUS_CANNOT_DELETE));
            }
            if meta.kind == VfsNodeKind::Directory {
                let children = self
                    .block_on(self.client.readdir(&vfs_path))
                    .map_err(Self::map_err)?;
                if !children.is_empty() {
                    return Err(FspError::NTSTATUS(ntstatus::STATUS_DIRECTORY_NOT_EMPTY));
                }
            }
        }
        context.delete_on_close.store(delete_file, Ordering::Release);
        Ok(())
    }

    fn dispatcher_stopped(&self, normally: bool) {
        if !normally {
            warn!(
                volume_label = %self.volume_label,
                "WinFsp filesystem dispatcher stopped abnormally"
            );
        }
    }
}

pub(crate) async fn mount_windows_drive(
    client: Arc<dyn RemoteFsClient>,
    options: WinFspMountOptions,
) -> CrodefResult<FileSystemHost<CrodefWinFspContext>> {
    options.validate()?;
    let kernel_prefix = options.kernel_volume_prefix()?;
    let drive_letter = options.drive_letter.map(|c| c.to_ascii_uppercase());
    let volume_label = options.share_name.clone();
    let tokio_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || {
        ensure_winfsp_dll_loaded()?;
        let _fsp_init = winfsp_init().map_err(|err| {
            CrodefError::Backend(format!("WinFsp initialization failed: {err:?}"))
        })?;

        let mut volume_params = VolumeParams::new();
        volume_params
            .prefix(&kernel_prefix)
            .filesystem_name("Crodef")
            .sector_size(4096)
            .sectors_per_allocation_unit(1)
            .max_component_length(255)
            .file_info_timeout(1000)
            .case_sensitive_search(true)
            .case_preserved_names(true)
            .unicode_on_disk(true)
            .persistent_acls(false)
            .reparse_points(false)
            .named_streams(false)
            .extended_attributes(false)
            .post_cleanup_when_modified_only(true)
            .supports_posix_unlink_rename(true);

        let context = CrodefWinFspContext::new(client, tokio_handle, volume_label);
        let mut host =
            FileSystemHost::<CrodefWinFspContext>::new(volume_params, context).map_err(|err| {
                CrodefError::Backend(format!(
                    "failed to create WinFsp network host for {kernel_prefix}: {err}"
                ))
            })?;

        if let Some(letter) = drive_letter {
            let drive = format!("{letter}:");
            host.mount(drive.clone()).map_err(|err| {
                CrodefError::Backend(format!("failed to bind WinFsp drive {drive}: {err}"))
            })?;
        }

        if let Err(err) = host.start() {
            host.unmount();
            return Err(CrodefError::Backend(format!(
                "failed to start WinFsp dispatcher for {kernel_prefix}: {err}"
            )));
        }

        Ok(host)
    })
    .await
    .map_err(|err| CrodefError::Backend(format!("WinFsp mount task panicked/cancelled: {err}")))?
}
