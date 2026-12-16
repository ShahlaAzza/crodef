//! Crodef Windows WinFsp network filesystem adapter (`\\crodef\<DeviceName>` + optional drive map).

pub use crodef_client;
pub use crodef_types;

pub mod env;
pub mod mapping;
pub mod mount;
#[cfg(windows)]
pub mod winfsp_fs;

pub use env::{
    CRODEF_UNC_SERVER, DEFAULT_PAIRING_PORT, DEFAULT_SFTP_PORT, MAX_WINFSP_PREFIX_UTF16,
    WinFspMountOptions, WindowsEnvironmentStatus, check_windows_environment,
    private_firewall_rule_powershell, private_firewall_rules_powershell, validate_drive_letter,
};
pub use mapping::{
    ESCAPE_PREFIX, WINFSP_ALLOCATION_UNIT, WINDOWS_EPOCH_OFFSET_100NS, align_up_allocation_size,
    create_opts, crodef_error_to_ntstatus, crodef_error_to_win32, escape_windows_component,
    file_attrs, is_protected_vfs_path, ntstatus, unescape_windows_component,
    unix_to_windows_filetime, vfs_metadata_to_win_attributes, vfs_to_windows_path, win32,
    windows_to_vfs_path,
};
pub use mount::{WinFspMountHandle, mount_network_drive};
#[cfg(windows)]
pub use winfsp_fs::{CrodefFileContext, CrodefWinFspContext};
