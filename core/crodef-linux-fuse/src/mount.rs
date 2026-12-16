use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crodef_types::{CrodefError, RemoteFsClient, Result};
use fuse3::raw::{MountHandle, Session};
use fuse3::MountOptions;
use tracing::{debug, warn};

use crate::fs::CrodefFuseFs;
use crate::LinuxFuseEnvStatus;

const DEFAULT_FS_NAME: &str = "crodef";

/// Active Linux FUSE3 mount handle.
///
/// Call [`LinuxFuseMount::unmount`] for clean asynchronous unmount, or drop the handle to
/// automatically detach via `fusermount3 -uz` without leaking mounts.
#[derive(Debug)]
pub struct LinuxFuseMount {
    mountpoint: PathBuf,
    canonical_mountpoint: PathBuf,
    handle: Option<MountHandle>,
    mounted_flag: Arc<AtomicBool>,
    rt_handle: Option<tokio::runtime::Handle>,
}

impl LinuxFuseMount {
    /// Returns the mounted filesystem path.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Returns `true` if the FUSE session is active and the mountpoint is currently mounted.
    pub fn is_mounted(&self) -> bool {
        self.mounted_flag.load(Ordering::SeqCst)
            && (is_mountpoint_active(&self.mountpoint)
                || is_mountpoint_active(&self.canonical_mountpoint))
    }

    /// Cleanly unmounts the FUSE3 filesystem and stops the background session task.
    pub async fn unmount(mut self) -> Result<()> {
        self.mounted_flag.store(false, Ordering::SeqCst);
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };

        let unmount_res = handle.unmount().await;
        if let Err(err) = unmount_res {
            if !self.any_mount_active() {
                return Ok(());
            }
            warn!(
                mountpoint = %self.mountpoint.display(),
                error = %err,
                "fusermount3 -u failed; falling back to lazy unmount"
            );
            cleanup_stale_mount(&self.mountpoint)?;
            if self.any_mount_active() && self.canonical_mountpoint != self.mountpoint {
                cleanup_stale_mount(&self.canonical_mountpoint)?;
            }
            if self.any_mount_active() {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("unmount {}", self.mountpoint.display()),
                ));
            }
            return Ok(());
        }

        if self.any_mount_active() {
            cleanup_stale_mount(&self.mountpoint)?;
        }
        Ok(())
    }

    fn any_mount_active(&self) -> bool {
        is_mountpoint_active(&self.mountpoint) || is_mountpoint_active(&self.canonical_mountpoint)
    }
}

impl Drop for LinuxFuseMount {
    fn drop(&mut self) {
        self.mounted_flag.store(false, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                drop(handle);
            } else if let Some(rt) = self.rt_handle.as_ref() {
                let _guard = rt.enter();
                drop(handle);
            } else {
                // Avoid panicking inside `fuse3::MountHandle::drop` when dropped without Tokio.
                std::mem::forget(handle);
            }
            let _ = cleanup_stale_mount(&self.mountpoint);
            if self.canonical_mountpoint != self.mountpoint {
                let _ = cleanup_stale_mount(&self.canonical_mountpoint);
            }
        }
    }
}

/// Mounts a [`RemoteFsClient`] at `mountpoint` using pure-Rust FUSE3 (`fusermount3` unprivileged).
pub async fn mount_remote_fs(
    client: Arc<dyn RemoteFsClient>,
    mountpoint: PathBuf,
    fs_name: Option<String>,
) -> Result<LinuxFuseMount> {
    cleanup_stale_mount(&mountpoint)?;

    tokio::fs::create_dir_all(&mountpoint).await.map_err(|e| {
        CrodefError::from_io_classified(e, format!("create mountpoint {}", mountpoint.display()))
    })?;

    let canonical_mountpoint = tokio::fs::canonicalize(&mountpoint)
        .await
        .unwrap_or_else(|_| mountpoint.clone());

    let sanitized_fs_name = sanitize_fs_name(fs_name.as_deref());
    let mut opts = MountOptions::default();
    opts.fs_name(sanitized_fs_name)
        .default_permissions(false)
        .write_back(false);

    let mounted_flag = Arc::new(AtomicBool::new(true));
    let fs = CrodefFuseFs::new(client, mounted_flag.clone());

    let handle = Session::new(opts)
        .mount_with_unprivileged(fs, &mountpoint)
        .await
        .map_err(|e| {
            mounted_flag.store(false, Ordering::SeqCst);
            CrodefError::from_io_classified(
                e,
                format!("FUSE3 mount failed at {}", mountpoint.display()),
            )
        })?;

    debug!(mountpoint = %mountpoint.display(), "mounted Crodef FUSE3 filesystem");

    Ok(LinuxFuseMount {
        mountpoint,
        canonical_mountpoint,
        handle: Some(handle),
        mounted_flag,
        rt_handle: tokio::runtime::Handle::try_current().ok(),
    })
}

/// Checks `/proc/self/mounts` and `ENOTCONN` state to determine whether `mountpoint` is currently
/// mounted or left in a stale FUSE state.
pub fn is_mountpoint_active(mountpoint: &Path) -> bool {
    if is_enotconn(mountpoint) {
        return true;
    }

    let Ok(mounts) = fs::read("/proc/self/mounts") else {
        return false;
    };
    let canon = fs::canonicalize(mountpoint).ok();
    for line in mounts.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|&b| b == b' ');
        let _src = fields.next();
        let Some(raw_mp) = fields.next() else {
            continue;
        };
        let decoded = unescape_proc_mount_bytes(raw_mp);
        let decoded_path = Path::new(OsStr::from_bytes(&decoded));
        if decoded_path == mountpoint {
            return true;
        }
        if let Some(ref c) = canon {
            if decoded_path == c.as_path() {
                return true;
            }
        }
    }
    false
}

/// Unmounts a stale or still-mounted FUSE3 path cleanly via `fusermount3 -uz`.
///
/// Returns `Ok(())` immediately if `mountpoint` is not currently mounted or stale.
pub fn cleanup_stale_mount(mountpoint: &Path) -> Result<()> {
    if !is_mountpoint_active(mountpoint) {
        return Ok(());
    }

    let binary = find_fusermount3_binary().ok_or_else(|| {
        CrodefError::Unsupported("fusermount3 binary not found in PATH or standard locations".into())
    })?;

    let output = Command::new(&binary)
        .arg("-uz")
        .arg(mountpoint)
        .output()
        .map_err(|e| {
            CrodefError::from_io_classified(e, format!("invoke {} -uz", binary.display()))
        })?;

    if output.status.success() || !is_mountpoint_active(mountpoint) {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(CrodefError::Io(std::io::Error::other(format!(
        "fusermount3 -uz {} failed: {}",
        mountpoint.display(),
        if stderr.is_empty() {
            format!("exit code {:?}", output.status.code())
        } else {
            stderr
        }
    ))))
}

/// Probes Linux FUSE3 runtime availability (`/dev/fuse` and `fusermount3`).
pub fn check_linux_fuse_environment() -> LinuxFuseEnvStatus {
    let dev_fuse_available = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .is_ok();
    let fusermount3_path = find_fusermount3_binary();
    LinuxFuseEnvStatus {
        supported_os: true,
        dev_fuse_available,
        fusermount3_available: fusermount3_path.is_some(),
        fusermount3_path,
    }
}

/// Opens a mounted directory in the user's desktop file manager via `xdg-open`.
pub fn open_mount_in_file_manager(mountpoint: &Path) -> Result<()> {
    Command::new("xdg-open")
        .arg(mountpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| CrodefError::from_io_classified(e, format!("xdg-open {}", mountpoint.display())))
}

fn is_enotconn(mountpoint: &Path) -> bool {
    match fs::symlink_metadata(mountpoint) {
        Err(err) => err.raw_os_error() == Some(libc::ENOTCONN),
        Ok(_) => false,
    }
}

fn find_fusermount3_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("fusermount3");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fallback in ["/usr/bin/fusermount3", "/bin/fusermount3"] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn sanitize_fs_name(raw: Option<&str>) -> String {
    let Some(name) = raw else {
        return DEFAULT_FS_NAME.to_string();
    };
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch == ',' || ch.is_control() || ch == '\0' {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        DEFAULT_FS_NAME.to_string()
    } else {
        trimmed.to_string()
    }
}

fn unescape_proc_mount_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 3 < raw.len() {
            let oct = &raw[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_proc_mounts_octal_sequences() {
        let decoded = unescape_proc_mount_bytes(br"/home/user/My\040Crodef\011Mount\134Dir");
        assert_eq!(
            OsStr::from_bytes(&decoded).to_string_lossy(),
            "/home/user/My Crodef\tMount\\Dir"
        );
    }

    #[test]
    fn cleanup_stale_mount_is_noop_for_unmounted_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(!is_mountpoint_active(tmp.path()));
        cleanup_stale_mount(tmp.path()).unwrap();
    }

    #[test]
    fn sanitizes_fs_name_against_option_injection() {
        assert_eq!(sanitize_fs_name(None), "crodef");
        assert_eq!(sanitize_fs_name(Some("   ")), "crodef");
        assert_eq!(
            sanitize_fs_name(Some("Pixel,allow_other")),
            "Pixel_allow_other"
        );
    }
}
