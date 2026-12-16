//! Crodef Linux pure-Rust FUSE3 mount adapter.

use std::path::{Component, Path, PathBuf};

pub use crodef_types;

#[cfg(target_os = "linux")]
mod error;
#[cfg(target_os = "linux")]
mod fs;
#[cfg(target_os = "linux")]
mod inode;
#[cfg(target_os = "linux")]
mod mount;

#[cfg(target_os = "linux")]
pub use error::{crodef_error_to_errno, rename_error_to_errno};
#[cfg(target_os = "linux")]
pub use fs::CrodefFuseFs;
#[cfg(target_os = "linux")]
pub use mount::{
    check_linux_fuse_environment, cleanup_stale_mount, is_mountpoint_active, mount_remote_fs,
    open_mount_in_file_manager, LinuxFuseMount,
};

/// Diagnostic status of the local Linux FUSE3 runtime environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxFuseEnvStatus {
    pub supported_os: bool,
    pub dev_fuse_available: bool,
    pub fusermount3_available: bool,
    pub fusermount3_path: Option<PathBuf>,
}

/// Returns the default Crodef mount root directory (`~/Crodef`).
pub fn default_mount_root() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("Crodef")
}

/// Sanitizes an untrusted peer display name into a single safe directory name that cannot
/// traverse outside [`default_mount_root`].
pub fn sanitize_device_mount_name(device_name: &str) -> String {
    const FORBIDDEN: &[char] = &['/', '\\', '\0', ':', '*', '?', '"', '<', '>', '|'];
    const MAX_NAME_BYTES: usize = 200;

    let mut out = String::with_capacity(device_name.len());
    for ch in device_name.chars() {
        if ch.is_control() || FORBIDDEN.contains(&ch) {
            out.push('_');
        } else {
            out.push(ch);
        }
    }

    let trimmed = out.trim().trim_end_matches('.');
    let safe = if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.chars().all(|c| c == '.')
    {
        "device".to_string()
    } else if trimmed.starts_with("..") {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    };

    // Enforce bounded byte length on a UTF-8 char boundary.
    let mut bounded = String::new();
    for ch in safe.chars() {
        if bounded.len() + ch.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        bounded.push(ch);
    }
    let final_name = bounded.trim_end_matches([' ', '.']);
    let candidate = if final_name.is_empty() || final_name == "." || final_name == ".." {
        "device".to_string()
    } else {
        final_name.to_string()
    };

    // Final invariant check: must be a single `Component::Normal` segment.
    let mut comps = Path::new(&candidate).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => candidate,
        _ => "device".to_string(),
    }
}

/// Resolves the sanitized mount directory path (`~/Crodef/<SanitizedDeviceName>`) for a peer.
pub fn default_device_mountpoint(device_name: &str) -> PathBuf {
    default_mount_root().join(sanitize_device_mount_name(device_name))
}

#[cfg(not(target_os = "linux"))]
mod non_linux {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use crodef_types::{CrodefError, RemoteFsClient, Result};

    use crate::LinuxFuseEnvStatus;

    /// Stub handle on non-Linux targets.
    #[derive(Debug)]
    pub struct LinuxFuseMount {
        mountpoint: PathBuf,
    }

    impl LinuxFuseMount {
        pub fn mountpoint(&self) -> &Path {
            &self.mountpoint
        }

        pub fn is_mounted(&self) -> bool {
            false
        }

        pub async fn unmount(self) -> Result<()> {
            Err(CrodefError::Unsupported(
                "FUSE3 mounts are only supported on Linux".into(),
            ))
        }
    }

    pub fn is_mountpoint_active(_mountpoint: &Path) -> bool {
        false
    }

    pub fn cleanup_stale_mount(_mountpoint: &Path) -> Result<()> {
        Err(CrodefError::Unsupported(
            "FUSE3 mounts are only supported on Linux".into(),
        ))
    }

    pub async fn mount_remote_fs(
        _client: Arc<dyn RemoteFsClient>,
        _mountpoint: PathBuf,
        _fs_name: Option<String>,
    ) -> Result<LinuxFuseMount> {
        Err(CrodefError::Unsupported(
            "FUSE3 mounts are only supported on Linux".into(),
        ))
    }

    pub fn check_linux_fuse_environment() -> LinuxFuseEnvStatus {
        LinuxFuseEnvStatus {
            supported_os: false,
            dev_fuse_available: false,
            fusermount3_available: false,
            fusermount3_path: None,
        }
    }

    pub fn open_mount_in_file_manager(_mountpoint: &Path) -> Result<()> {
        Err(CrodefError::Unsupported(
            "Linux file manager integration is only supported on Linux".into(),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
pub use non_linux::{
    check_linux_fuse_environment, cleanup_stale_mount, is_mountpoint_active, mount_remote_fs,
    open_mount_in_file_manager, LinuxFuseMount,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mount_root_ends_with_crodef() {
        let root = default_mount_root();
        assert_eq!(root.file_name().and_then(|s| s.to_str()), Some("Crodef"));
    }

    #[test]
    fn device_mountpoint_blocks_traversal_and_sanitizes() {
        let root = default_mount_root();
        for raw in [
            "",
            "   ",
            ".",
            "..",
            "...",
            "../etc/passwd",
            "../../secret",
            "/etc/shadow",
            "dev\\..\\evil",
            "bad\0name",
            "My.Pixel:9*?",
        ] {
            let mp = default_device_mountpoint(raw);
            assert_eq!(
                mp.parent(),
                Some(root.as_path()),
                "mountpoint {mp:?} escaped root for input {raw:?}"
            );
            let leaf = mp.file_name().and_then(|s| s.to_str()).unwrap();
            assert!(!leaf.is_empty());
            assert_ne!(leaf, ".");
            assert_ne!(leaf, "..");
            assert!(!leaf.contains('/'));
            assert!(!leaf.contains('\\'));
            assert!(!leaf.contains('\0'));
        }
        assert_eq!(
            default_device_mountpoint("Work Laptop"),
            root.join("Work Laptop")
        );
    }
}
