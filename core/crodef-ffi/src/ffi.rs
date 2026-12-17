use std::ffi::CString;
use std::os::raw::c_char;

use crodef_types::CrodefError;
use serde::Serialize;

use crate::envelope::{c_str_optional, c_str_required, catch_ffi_json, ok_json};
use crate::node::{CrodefNode, InitConfig};

#[derive(Serialize)]
struct ReadResult {
    bytes_read: usize,
}

#[derive(Serialize)]
struct WriteResult {
    bytes_written: usize,
}

/// Initializes (or re-attaches to) the global `CrodefNode` runtime.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string (or null for error).
/// Caller must free the returned string with [`crodef_string_free`].
#[no_mangle]
pub unsafe extern "C" fn crodef_init(config_json: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let raw = unsafe { c_str_required(config_json, "config_json")? };
        let cfg: InitConfig = if raw.trim().is_empty() {
            InitConfig::default()
        } else {
            serde_json::from_str(&raw)?
        };
        let snapshot = CrodefNode::init_global(cfg)?;
        Ok(ok_json(snapshot))
    })
}

/// Shuts down the global `CrodefNode` runtime cleanly, closing mounts, clients, pairing, and host server.
///
/// Caller must free the returned string with [`crodef_string_free`].
#[no_mangle]
pub extern "C" fn crodef_shutdown() -> *mut c_char {
    catch_ffi_json(|| {
        let was_running = CrodefNode::shutdown_global()?;
        Ok(ok_json(serde_json::json!({ "shutdown": was_running })))
    })
}

/// Returns the complete JSON state snapshot of the running `CrodefNode`.
///
/// Caller must free the returned string with [`crodef_string_free`].
#[no_mangle]
pub extern "C" fn crodef_get_state_json() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let snapshot = node.get_state_snapshot()?;
        Ok(ok_json(snapshot))
    })
}

/// Updates the local device display name and persists `settings.json`.
///
/// # Safety
/// `name` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_set_device_name(name: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let name = unsafe { c_str_required(name, "name")? };
        let node = CrodefNode::global()?;
        let snapshot = node.set_device_name(&name)?;
        Ok(ok_json(snapshot))
    })
}

/// Starts the embedded SSH2/SFTP + `crodef-ctrl` host server.
#[no_mangle]
pub extern "C" fn crodef_start_host() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let info = node.start_host()?;
        Ok(ok_json(info))
    })
}

/// Stops the embedded SSH2/SFTP + `crodef-ctrl` host server.
#[no_mangle]
pub extern "C" fn crodef_stop_host() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let stopped = node.stop_host()?;
        Ok(ok_json(serde_json::json!({ "stopped": stopped })))
    })
}

/// Adds (or upserts) a local shared folder described by `share_json`.
///
/// # Safety
/// `share_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_add_share(share_json: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let raw = unsafe { c_str_required(share_json, "share_json")? };
        let node = CrodefNode::global()?;
        let share = node.add_share(&raw)?;
        Ok(ok_json(share))
    })
}

/// Removes a shared folder by `ShareId` (or share alias name).
///
/// # Safety
/// `share_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_remove_share(share_id: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(share_id, "share_id")? };
        let node = CrodefNode::global()?;
        let removed = node.remove_share(&id)?;
        Ok(ok_json(serde_json::json!({ "removed": removed })))
    })
}

/// Updates default or per-device access (`none`, `read_only`, `read_write`) on a share.
///
/// # Safety
/// `share_id` and `access_level` must be valid NUL-terminated UTF-8 C strings.
/// `device_id_or_null` may be null (updates `default_access`) or a valid UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_set_share_access(
    share_id: *const c_char,
    device_id_or_null: *const c_char,
    access_level: *const c_char,
) -> *mut c_char {
    catch_ffi_json(|| {
        let share_id = unsafe { c_str_required(share_id, "share_id")? };
        let device_id = unsafe { c_str_optional(device_id_or_null, "device_id_or_null")? };
        let access_level = unsafe { c_str_required(access_level, "access_level")? };
        let node = CrodefNode::global()?;
        node.set_share_access(&share_id, device_id.as_deref(), &access_level)?;
        Ok(ok_json(serde_json::json!({ "updated": true })))
    })
}

/// Opens an ephemeral 120s QR pairing window on `port` (`0` picks an OS ephemeral port).
#[no_mangle]
pub extern "C" fn crodef_start_qr_pairing(port: u16) -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let info = node.start_qr_pairing(port)?;
        Ok(ok_json(info))
    })
}

/// Joins a host's QR pairing window using a scanned `crodef://pair?...` URI.
///
/// # Safety
/// `qr_uri` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_join_qr_pairing(qr_uri: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let uri = unsafe { c_str_required(qr_uri, "qr_uri")? };
        let node = CrodefNode::global()?;
        let device = node.join_qr_pairing(&uri)?;
        Ok(ok_json(device))
    })
}

/// Starts 6-digit SAS pairing in responder/listener mode (`peer_json` null/empty/`{"mode":"listen"}`)
/// or initiator/connect mode (`{"ip":...,"port":...}` / `{"addr":"..."}` / `{"device_id":"..."}`).
///
/// # Safety
/// `peer_json` may be null or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_start_sas_pairing(peer_json: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let raw = unsafe { c_str_optional(peer_json, "peer_json")? };
        let node = CrodefNode::global()?;
        let info = node.start_sas_pairing(raw.as_deref())?;
        Ok(ok_json(info))
    })
}

/// Approves or rejects an active pending 6-digit SAS pairing session.
///
/// # Safety
/// `session_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_approve_sas_pairing(
    session_id: *const c_char,
    approve: bool,
) -> *mut c_char {
    catch_ffi_json(|| {
        let sid = unsafe { c_str_required(session_id, "session_id")? };
        let node = CrodefNode::global()?;
        let res = node.approve_sas_pairing(&sid, approve)?;
        Ok(ok_json(res))
    })
}

/// Lists peers discovered via mDNS, Android `NsdManager`, or manual injection.
#[no_mangle]
pub extern "C" fn crodef_list_discovered_peers() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let peers = node.list_discovered_peers();
        Ok(ok_json(peers))
    })
}

/// Injects or updates a discovered peer (e.g. from Android `NsdManager` or manual `IP:Port`).
///
/// # Safety
/// `peer_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_inject_discovered_peer(peer_json: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let raw = unsafe { c_str_required(peer_json, "peer_json")? };
        let node = CrodefNode::global()?;
        let peer = node.inject_discovered_peer(&raw)?;
        Ok(ok_json(peer))
    })
}

/// Removes an external/manual discovered peer entry by `device_id`.
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_remove_discovered_peer(device_id: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let node = CrodefNode::global()?;
        let removed = node.remove_discovered_peer(&id)?;
        Ok(ok_json(serde_json::json!({ "removed": removed })))
    })
}

/// Lists all trusted (and revoked) devices in the local `FileTrustStore`.
#[no_mangle]
pub extern "C" fn crodef_list_trusted_devices() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let devices = node.list_trusted_devices()?;
        Ok(ok_json(devices))
    })
}

/// Revokes trust for `device_id`, clears share ACLs, disconnects active sessions, and unmounts.
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_revoke_device(device_id: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let node = CrodefNode::global()?;
        let revoked = node.revoke_device(&id)?;
        Ok(ok_json(serde_json::json!({ "revoked": revoked })))
    })
}

/// Disconnects all active incoming host sessions for `device_id` without revoking trust.
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_disconnect_peer(device_id: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let node = CrodefNode::global()?;
        let disconnected = node.disconnect_peer(&id)?;
        Ok(ok_json(serde_json::json!({ "disconnected": disconnected })))
    })
}

/// Mounts a trusted remote device into the native desktop filesystem (`~/Crodef/<Device>` or `\\crodef\<Device>`).
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string. `mount_opts_json` may be null.
#[no_mangle]
pub unsafe extern "C" fn crodef_mount_device(
    device_id: *const c_char,
    mount_opts_json: *const c_char,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let opts = unsafe { c_str_optional(mount_opts_json, "mount_opts_json")? };
        let node = CrodefNode::global()?;
        let info = node.mount_device(&id, opts.as_deref())?;
        Ok(ok_json(info))
    })
}

/// Unmounts an active desktop mount for `device_id`.
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_unmount_device(device_id: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let node = CrodefNode::global()?;
        let unmounted = node.unmount_device(&id)?;
        Ok(ok_json(serde_json::json!({ "unmounted": unmounted })))
    })
}

/// Queries Linux FUSE3 / Windows WinFsp environment availability without requiring node init.
#[no_mangle]
pub extern "C" fn crodef_desktop_env_status() -> *mut c_char {
    catch_ffi_json(|| {
        let status = match CrodefNode::global() {
            Ok(node) => node.desktop_env_status(),
            Err(_) => crate::mounts::query_desktop_env_status(),
        };
        Ok(ok_json(status))
    })
}

/// Rotates the persistent localhost WebDAV Hub password and updates any active hub immediately.
#[no_mangle]
pub extern "C" fn crodef_rotate_webdav_password() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let info = node.rotate_webdav_password()?;
        Ok(ok_json(info))
    })
}

/// Configures or updates a local folder mirror (`MirrorConfig`) and returns its `MirrorStatus`.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_configure_mirror(config_json: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let raw = unsafe { c_str_required(config_json, "config_json")? };
        let node = CrodefNode::global()?;
        let status = node.configure_mirror(&raw)?;
        Ok(ok_json(status))
    })
}

/// Removes a configured mirror for `device_id`, optionally deleting its local mirrored folder.
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_remove_mirror(
    device_id: *const c_char,
    delete_local_files: bool,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let node = CrodefNode::global()?;
        let removed = node.remove_mirror(&id, delete_local_files)?;
        Ok(ok_json(serde_json::json!({ "removed": removed })))
    })
}

/// Runs an immediate sync pass for the configured mirror of `device_id` and returns `MirrorStatus`.
///
/// # Safety
/// `device_id` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn crodef_sync_mirror_now(device_id: *const c_char) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let node = CrodefNode::global()?;
        let status = node.sync_mirror_now(&id)?;
        Ok(ok_json(status))
    })
}

/// Lists all configured local folder mirrors and their latest `MirrorStatus` metrics.
#[no_mangle]
pub extern "C" fn crodef_list_mirrors() -> *mut c_char {
    catch_ffi_json(|| {
        let node = CrodefNode::global()?;
        let mirrors = node.list_mirrors()?;
        Ok(ok_json(mirrors))
    })
}

/// Queries remote file or directory metadata on peer `device_id`.
///
/// # Safety
/// `device_id` and `vpath` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_stat(
    device_id: *const c_char,
    vpath: *const c_char,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let node = CrodefNode::global()?;
        let meta = node.client_stat(&id, &path)?;
        Ok(ok_json(meta))
    })
}

/// Lists remote directory entries on peer `device_id` at `vpath`.
///
/// # Safety
/// `device_id` and `vpath` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_readdir(
    device_id: *const c_char,
    vpath: *const c_char,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let node = CrodefNode::global()?;
        let entries = node.client_readdir(&id, &path)?;
        Ok(ok_json(entries))
    })
}

/// Reads up to `buf_len` bytes starting at `offset` from remote file `vpath` on peer `device_id`.
///
/// Writes actual bytes read into `*out_read`.
///
/// # Safety
/// `device_id`, `vpath`, and `out_read` must be non-null; `buf` must point to at least `buf_len`
/// writable bytes when `buf_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_read_at(
    device_id: *const c_char,
    vpath: *const c_char,
    offset: u64,
    buf: *mut u8,
    buf_len: usize,
    out_read: *mut usize,
) -> *mut c_char {
    catch_ffi_json(|| {
        if out_read.is_null() {
            return Err(CrodefError::InvalidInput(
                "FFI argument 'out_read' must not be null".into(),
            ));
        }
        unsafe { *out_read = 0 };
        if buf_len > 0 && buf.is_null() {
            return Err(CrodefError::InvalidInput(
                "FFI argument 'buf' must not be null when buf_len > 0".into(),
            ));
        }
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let node = CrodefNode::global()?;
        let data = node.client_read_at(&id, &path, offset, buf_len)?;
        let n = data.len().min(buf_len);
        if n > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), buf, n);
            }
        }
        unsafe { *out_read = n };
        Ok(ok_json(ReadResult { bytes_read: n }))
    })
}

/// Writes `data_len` bytes starting at `offset` to remote file `vpath` on peer `device_id`.
///
/// Writes actual bytes written into `*out_written`.
///
/// # Safety
/// `device_id`, `vpath`, and `out_written` must be non-null; `data` must point to at least
/// `data_len` readable bytes when `data_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_write_at(
    device_id: *const c_char,
    vpath: *const c_char,
    offset: u64,
    data: *const u8,
    data_len: usize,
    out_written: *mut usize,
) -> *mut c_char {
    catch_ffi_json(|| {
        if out_written.is_null() {
            return Err(CrodefError::InvalidInput(
                "FFI argument 'out_written' must not be null".into(),
            ));
        }
        unsafe { *out_written = 0 };
        if data_len > 0 && data.is_null() {
            return Err(CrodefError::InvalidInput(
                "FFI argument 'data' must not be null when data_len > 0".into(),
            ));
        }
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let slice = if data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data, data_len) }
        };
        let node = CrodefNode::global()?;
        let written = node.client_write_at(&id, &path, offset, slice)?;
        unsafe { *out_written = written };
        Ok(ok_json(WriteResult {
            bytes_written: written,
        }))
    })
}

/// Creates a remote file (`is_dir_or_file == false`) or directory (`is_dir_or_file == true`).
///
/// # Safety
/// `device_id` and `vpath` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_create(
    device_id: *const c_char,
    vpath: *const c_char,
    is_dir_or_file: bool,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let node = CrodefNode::global()?;
        node.client_create(&id, &path, is_dir_or_file)?;
        Ok(ok_json(serde_json::json!({ "created": true })))
    })
}

/// Creates a remote directory at `vpath` on peer `device_id`.
///
/// # Safety
/// `device_id` and `vpath` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_mkdir(
    device_id: *const c_char,
    vpath: *const c_char,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let node = CrodefNode::global()?;
        node.client_mkdir(&id, &path)?;
        Ok(ok_json(serde_json::json!({ "created": true })))
    })
}

/// Renames or moves a remote file or directory from `old_vpath` to `new_vpath`.
///
/// # Safety
/// `device_id`, `old_vpath`, and `new_vpath` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_rename(
    device_id: *const c_char,
    old_vpath: *const c_char,
    new_vpath: *const c_char,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let old = unsafe { c_str_required(old_vpath, "old_vpath")? };
        let new = unsafe { c_str_required(new_vpath, "new_vpath")? };
        let node = CrodefNode::global()?;
        node.client_rename(&id, &old, &new)?;
        Ok(ok_json(serde_json::json!({ "renamed": true })))
    })
}

/// Deletes a remote file or directory (recursively when `recursive == true`).
///
/// # Safety
/// `device_id` and `vpath` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn crodef_client_delete(
    device_id: *const c_char,
    vpath: *const c_char,
    recursive: bool,
) -> *mut c_char {
    catch_ffi_json(|| {
        let id = unsafe { c_str_required(device_id, "device_id")? };
        let path = unsafe { c_str_required(vpath, "vpath")? };
        let node = CrodefNode::global()?;
        node.client_delete(&id, &path, recursive)?;
        Ok(ok_json(serde_json::json!({ "deleted": true })))
    })
}

/// Frees a UTF-8 C string returned by any `crodef_*` FFI function. Safely ignores null pointers.
///
/// # Safety
/// `ptr` must either be null or a pointer previously returned by `crodef_*` that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn crodef_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = std::panic::catch_unwind(|| unsafe {
            drop(CString::from_raw(ptr));
        });
    }
}
