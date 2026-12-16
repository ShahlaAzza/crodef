//! Crodef virtual filesystem sandbox, per-device ACL enforcement, and POSIX storage backend.

pub mod path_util;
pub mod posix;
pub mod registry;
pub mod vfs;

pub use crodef_types;
pub use path_util::{
    VirtualPath, WINDOWS_FORBIDDEN_CHARS, WINDOWS_RESERVED_NAMES, is_valid_windows_component,
    normalize_virtual_path, sanitize_mount_name, sanitize_windows_component,
    validate_relative_path, validate_windows_component, validate_windows_rel_path,
};
pub use posix::LocalPosixBackend;
pub use registry::{
    DEFAULT_SHARES_FILENAME, ShareRegistry, effective_access, effective_access_for_device,
    generate_share_id,
};
pub use vfs::VirtualFs;
