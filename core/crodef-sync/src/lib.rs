//! Pure-Rust cross-device folder synchronization engine for Crodef.

pub mod engine;
pub mod path_safety;
pub mod registry;
mod sha256;
pub mod types;

pub use engine::{sync_mirror, SYNC_CHUNK_SIZE};
pub use path_safety::{clear_mirror_local_dir, manifest_path_for, validate_safe_mirror_dir};
pub use registry::{MirrorRegistry, DEFAULT_MIRRORS_FILENAME};
pub use types::{
    MirrorConfig, MirrorMode, MirrorStatus, SyncReport, DEFAULT_AUTO_SYNC_INTERVAL_SECS,
    DEFAULT_MAX_FILE_SIZE_MB,
};

use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UNIX timestamp in whole seconds using `std::time::SystemTime`.
pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
