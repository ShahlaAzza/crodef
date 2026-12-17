use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Default per-file size limit in megabytes (`100 MiB`). `0` means unlimited.
pub const DEFAULT_MAX_FILE_SIZE_MB: u64 = 100;

/// Default background auto-sync interval in seconds (`30`).
pub const DEFAULT_AUTO_SYNC_INTERVAL_SECS: u64 = 30;

/// Synchronization direction mode for a device mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorMode {
    #[default]
    PullOnly,
    TwoWay,
}

/// Configuration for mirroring one paired remote peer into a local directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorConfig {
    pub device_id: String,
    pub local_dir: PathBuf,
    #[serde(default)]
    pub remote_shares: Vec<String>,
    #[serde(default)]
    pub mode: MirrorMode,
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_auto_sync_interval_secs")]
    pub auto_sync_interval_secs: u64,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            device_id: String::new(),
            local_dir: PathBuf::new(),
            remote_shares: Vec::new(),
            mode: MirrorMode::PullOnly,
            max_file_size_mb: DEFAULT_MAX_FILE_SIZE_MB,
            enabled: true,
            auto_sync_interval_secs: DEFAULT_AUTO_SYNC_INTERVAL_SECS,
        }
    }
}

const fn default_max_file_size_mb() -> u64 {
    DEFAULT_MAX_FILE_SIZE_MB
}

const fn default_enabled() -> bool {
    true
}

const fn default_auto_sync_interval_secs() -> u64 {
    DEFAULT_AUTO_SYNC_INTERVAL_SECS
}

/// Combined mirror configuration and last-known sync metrics exposed via FFI/JNI/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorStatus {
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    pub local_dir: String,
    #[serde(default)]
    pub remote_shares: Vec<String>,
    #[serde(default)]
    pub mode: MirrorMode,
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_auto_sync_interval_secs")]
    pub auto_sync_interval_secs: u64,
    #[serde(default)]
    pub syncing: bool,
    #[serde(default)]
    pub last_sync_unix: Option<u64>,
    #[serde(default)]
    pub files_synced: u64,
    #[serde(default)]
    pub bytes_synced: u64,
    #[serde(default)]
    pub skipped_oversized: u64,
    #[serde(default)]
    pub skipped_readonly: u64,
    #[serde(default)]
    pub conflicts: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub touched_local_paths: Vec<String>,
}

/// Result summary returned by [`crate::sync_mirror`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SyncReport {
    pub files_synced: u64,
    pub bytes_synced: u64,
    pub skipped_oversized: u64,
    pub skipped_readonly: u64,
    pub conflicts: u64,
    pub touched_local_paths: Vec<PathBuf>,
    pub synced_at_unix: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_config_defaults_and_mode_serde() {
        let minimal = r#"{"device_id":"DEV-1","local_dir":"/tmp/crodef_mirror"}"#;
        let cfg: MirrorConfig = serde_json::from_str(minimal).unwrap();
        assert_eq!(cfg.device_id, "DEV-1");
        assert_eq!(cfg.local_dir, PathBuf::from("/tmp/crodef_mirror"));
        assert!(cfg.remote_shares.is_empty());
        assert_eq!(cfg.mode, MirrorMode::PullOnly);
        assert_eq!(cfg.max_file_size_mb, 100);
        assert!(cfg.enabled);
        assert_eq!(cfg.auto_sync_interval_secs, 30);

        let two_way_json = serde_json::to_string(&MirrorMode::TwoWay).unwrap();
        assert_eq!(two_way_json, "\"two_way\"");
        assert_eq!(
            serde_json::to_string(&MirrorMode::PullOnly).unwrap(),
            "\"pull_only\""
        );
    }

    #[test]
    fn mirror_status_exact_json_schema() {
        let status = MirrorStatus {
            device_id: "DEV-1".into(),
            device_name: "Desktop".into(),
            local_dir: "/tmp/mirror".into(),
            remote_shares: vec!["Docs".into()],
            mode: MirrorMode::TwoWay,
            max_file_size_mb: 100,
            enabled: true,
            auto_sync_interval_secs: 30,
            syncing: false,
            last_sync_unix: Some(1_730_000_000),
            files_synced: 3,
            bytes_synced: 2048,
            skipped_oversized: 1,
            skipped_readonly: 2,
            conflicts: 1,
            last_error: None,
            touched_local_paths: vec!["/tmp/mirror/Docs/a.txt".into()],
        };

        let val = serde_json::to_value(&status).unwrap();
        let obj = val.as_object().unwrap();
        for key in [
            "device_id",
            "device_name",
            "local_dir",
            "remote_shares",
            "mode",
            "max_file_size_mb",
            "enabled",
            "auto_sync_interval_secs",
            "syncing",
            "last_sync_unix",
            "files_synced",
            "bytes_synced",
            "skipped_oversized",
            "skipped_readonly",
            "conflicts",
            "last_error",
            "touched_local_paths",
        ] {
            assert!(obj.contains_key(key), "MirrorStatus JSON missing key {key}");
        }
        assert_eq!(obj.len(), 17);

        let roundtrip: MirrorStatus = serde_json::from_value(val).unwrap();
        assert_eq!(roundtrip, status);
    }
}
