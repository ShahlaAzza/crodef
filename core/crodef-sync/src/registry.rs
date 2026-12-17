use crate::now_unix;
use crate::path_safety::validate_safe_mirror_dir;
use crate::types::{MirrorConfig, MirrorStatus, SyncReport};
use crodef_types::{CrodefError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use tracing::{info, warn};

/// Default filename for the persisted mirror registry.
pub const DEFAULT_MIRRORS_FILENAME: &str = "mirrors.json";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MirrorRecord {
    config: MirrorConfig,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    syncing: bool,
    #[serde(default)]
    last_sync_unix: Option<u64>,
    #[serde(default)]
    files_synced: u64,
    #[serde(default)]
    bytes_synced: u64,
    #[serde(default)]
    skipped_oversized: u64,
    #[serde(default)]
    skipped_readonly: u64,
    #[serde(default)]
    conflicts: u64,
    #[serde(default)]
    last_error: Option<String>,
    #[serde(default)]
    touched_local_paths: Vec<String>,
}

impl MirrorRecord {
    fn from_config(config: MirrorConfig, device_name: String) -> Self {
        Self {
            config,
            device_name,
            syncing: false,
            last_sync_unix: None,
            files_synced: 0,
            bytes_synced: 0,
            skipped_oversized: 0,
            skipped_readonly: 0,
            conflicts: 0,
            last_error: None,
            touched_local_paths: Vec::new(),
        }
    }

    fn to_status(&self) -> MirrorStatus {
        let name = if self.device_name.is_empty() {
            self.config.device_id.clone()
        } else {
            self.device_name.clone()
        };
        MirrorStatus {
            device_id: self.config.device_id.clone(),
            device_name: name,
            local_dir: self.config.local_dir.to_string_lossy().into_owned(),
            remote_shares: self.config.remote_shares.clone(),
            mode: self.config.mode,
            max_file_size_mb: self.config.max_file_size_mb,
            enabled: self.config.enabled,
            auto_sync_interval_secs: self.config.auto_sync_interval_secs,
            syncing: self.syncing,
            last_sync_unix: self.last_sync_unix,
            files_synced: self.files_synced,
            bytes_synced: self.bytes_synced,
            skipped_oversized: self.skipped_oversized,
            skipped_readonly: self.skipped_readonly,
            conflicts: self.conflicts,
            last_error: self.last_error.clone(),
            touched_local_paths: self.touched_local_paths.clone(),
        }
    }
}

/// Thread-safe registry of device mirror configurations and last-known sync metrics,
/// backed by atomic JSON persistence (`<data_dir>/mirrors.json`).
pub struct MirrorRegistry {
    path: Option<PathBuf>,
    records: RwLock<BTreeMap<String, MirrorRecord>>,
}

impl MirrorRegistry {
    /// Opens an existing `mirrors.json` file at `path`, or initializes an empty registry if missing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let list: Vec<MirrorRecord> = match fs::read_to_string(&path) {
            Ok(contents) => serde_json::from_str(&contents)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("read mirrors registry {}", path.display()),
                ));
            }
        };

        let mut map = BTreeMap::new();
        for mut rec in list {
            validate_mirror_config(&rec.config)?;
            // Never resurrect a stale in-flight `syncing` flag after a process restart.
            rec.syncing = false;
            map.insert(rec.config.device_id.clone(), rec);
        }

        Ok(Self {
            path: Some(path),
            records: RwLock::new(map),
        })
    }

    /// Creates an in-memory `MirrorRegistry` without disk persistence (for unit tests).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            records: RwLock::new(BTreeMap::new()),
        }
    }

    /// Returns the filesystem path of `mirrors.json`, if file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Inserts or updates a mirror configuration while preserving existing metrics and device name.
    pub fn upsert_config(&self, config: MirrorConfig) -> Result<MirrorStatus> {
        self.upsert_inner(config, None)
    }

    /// Inserts or updates a mirror configuration along with the peer's display `device_name`.
    pub fn upsert_config_with_name(
        &self,
        config: MirrorConfig,
        device_name: impl Into<String>,
    ) -> Result<MirrorStatus> {
        let name = device_name.into();
        self.upsert_inner(config, Some(name))
    }

    fn upsert_inner(
        &self,
        config: MirrorConfig,
        device_name: Option<String>,
    ) -> Result<MirrorStatus> {
        validate_mirror_config(&config)?;
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;

        let status = match guard.get_mut(&config.device_id) {
            Some(existing) => {
                existing.config = config;
                if let Some(name) = device_name.filter(|n| !n.trim().is_empty()) {
                    existing.device_name = name;
                }
                existing.to_status()
            }
            None => {
                let id = config.device_id.clone();
                let resolved_name = device_name
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| id.clone());
                let rec = MirrorRecord::from_config(config, resolved_name);
                let st = rec.to_status();
                guard.insert(id, rec);
                st
            }
        };

        self.persist_locked(&guard)?;
        info!(device_id = %status.device_id, local_dir = %status.local_dir, "configured mirror");
        Ok(status)
    }

    /// Updates the stored display name for a configured mirror.
    pub fn set_device_name(&self, device_id: &str, device_name: impl Into<String>) -> Result<()> {
        let name = device_name.into();
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| CrodefError::NotFound(format!("mirror for '{device_id}' not found")))?;
        if rec.device_name != name {
            rec.device_name = name;
            self.persist_locked(&guard)?;
        }
        Ok(())
    }

    /// Removes a mirror configuration by `device_id`, returning the removed `MirrorConfig` if any.
    pub fn remove_config(&self, device_id: &str) -> Result<Option<MirrorConfig>> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;
        let removed = guard.remove(device_id).map(|rec| rec.config);
        if removed.is_some() {
            self.persist_locked(&guard)?;
            info!(device_id = %device_id, "removed mirror config");
        }
        Ok(removed)
    }

    /// Returns the `MirrorConfig` for `device_id`, if configured.
    pub fn get_config(&self, device_id: &str) -> Option<MirrorConfig> {
        let guard = self.records.read().ok()?;
        guard.get(device_id).map(|rec| rec.config.clone())
    }

    /// Returns the full `MirrorStatus` for `device_id`, if configured.
    pub fn get_status(&self, device_id: &str) -> Option<MirrorStatus> {
        let guard = self.records.read().ok()?;
        guard.get(device_id).map(MirrorRecord::to_status)
    }

    /// Lists all configured `MirrorConfig` entries, sorted by `device_id`.
    pub fn list_configs(&self) -> Vec<MirrorConfig> {
        let Ok(guard) = self.records.read() else {
            return Vec::new();
        };
        guard.values().map(|rec| rec.config.clone()).collect()
    }

    /// Lists all `MirrorStatus` records, sorted by `device_id`.
    pub fn list_statuses(&self) -> Vec<MirrorStatus> {
        let Ok(guard) = self.records.read() else {
            return Vec::new();
        };
        guard.values().map(MirrorRecord::to_status).collect()
    }

    /// Updates metrics and clears `syncing`/`last_error` after a completed sync pass.
    pub fn update_after_sync(
        &self,
        device_id: &str,
        report: &SyncReport,
    ) -> Result<MirrorStatus> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| CrodefError::NotFound(format!("mirror for '{device_id}' not found")))?;
        rec.syncing = false;
        rec.last_sync_unix = Some(report.synced_at_unix);
        rec.files_synced = report.files_synced;
        rec.bytes_synced = report.bytes_synced;
        rec.skipped_oversized = report.skipped_oversized;
        rec.skipped_readonly = report.skipped_readonly;
        rec.conflicts = report.conflicts;
        rec.last_error = None;
        rec.touched_local_paths = report
            .touched_local_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let status = rec.to_status();
        self.persist_locked(&guard)?;
        info!(device_id = %status.device_id, local_dir = %status.local_dir, "configured mirror");
        Ok(status)
    }

    /// Records a sync failure message and clears `syncing`.
    pub fn set_error(&self, device_id: &str, error: impl Into<String>) -> Result<()> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| CrodefError::NotFound(format!("mirror for '{device_id}' not found")))?;
        let err_msg = error.into();
        rec.syncing = false;
        rec.last_error = Some(err_msg.clone());
        self.persist_locked(&guard)?;
        warn!(device_id = %device_id, error = %err_msg, "recorded mirror sync error");
        Ok(())
    }

    /// Sets the `syncing` flag for `device_id`.
    pub fn set_syncing(&self, device_id: &str, syncing: bool) -> Result<()> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| CrodefError::NotFound(format!("mirror for '{device_id}' not found")))?;
        rec.syncing = syncing;
        self.persist_locked(&guard)?;
        Ok(())
    }

    /// Atomically marks `device_id` as `syncing = true` if it is not already syncing.
    ///
    /// Returns `Ok(true)` if acquired, or `Ok(false)` if a sync is already in progress.
    pub fn try_begin_sync(&self, device_id: &str) -> Result<bool> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| CrodefError::Backend("mirror registry lock poisoned".into()))?;
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| CrodefError::NotFound(format!("mirror for '{device_id}' not found")))?;
        if rec.syncing {
            return Ok(false);
        }
        rec.syncing = true;
        self.persist_locked(&guard)?;
        Ok(true)
    }

    fn persist_locked(&self, map: &BTreeMap<String, MirrorRecord>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let list: Vec<&MirrorRecord> = map.values().collect();
        let json = serde_json::to_vec_pretty(&list)?;
        write_bytes_atomic(path, &json, "mirrors")
    }
}

fn validate_mirror_config(config: &MirrorConfig) -> Result<()> {
    if config.device_id.trim().is_empty() {
        return Err(CrodefError::InvalidInput(
            "mirror device_id must not be empty".into(),
        ));
    }
    validate_safe_mirror_dir(&config.local_dir)?;
    for share in &config.remote_shares {
        crate::path_safety::validate_segment(share)?;
    }
    Ok(())
}

/// RAII guard that removes a temporary file if not explicitly disarmed after rename.
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Creates a uniquely named temporary file in `dir` with `0o600` permissions on Unix.
pub(crate) fn create_unique_temp_file(
    dir: &Path,
    prefix: &str,
) -> Result<(PathBuf, fs::File, TempFileGuard)> {
    fs::create_dir_all(dir).map_err(|e| {
        CrodefError::from_io_classified(e, format!("create directory {}", dir.display()))
    })?;

    let pid = std::process::id();
    let ts = now_unix();
    loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".{prefix}.{pid}.{ts}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                let guard = TempFileGuard::new(tmp_path.clone());
                return Ok((tmp_path, file, guard));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("create temp file {}", tmp_path.display()),
                ));
            }
        }
    }
}

/// Writes `data` atomically to `path` via temp file + `sync_all` + close + `rename`.
pub(crate) fn write_bytes_atomic(path: &Path, data: &[u8], prefix: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let (tmp_path, mut file, mut guard) = create_unique_temp_file(parent, prefix)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MirrorMode;

    #[test]
    fn registry_crud_metrics_and_atomic_reload() {
        let dir = tempfile::tempdir().unwrap();
        let reg_path = dir.path().join(DEFAULT_MIRRORS_FILENAME);
        let mirror_dir = dir.path().join("MirrorPeerA");

        let reg = MirrorRegistry::open(&reg_path).unwrap();
        let cfg = MirrorConfig {
            device_id: "PEER-A".into(),
            local_dir: mirror_dir.clone(),
            remote_shares: vec!["Docs".into()],
            mode: MirrorMode::TwoWay,
            max_file_size_mb: 50,
            enabled: true,
            auto_sync_interval_secs: 45,
        };

        let st = reg
            .upsert_config_with_name(cfg.clone(), "Office PC")
            .unwrap();
        assert_eq!(st.device_name, "Office PC");
        assert!(!st.syncing);
        assert_eq!(reg.get_config("PEER-A"), Some(cfg.clone()));
        assert_eq!(reg.list_configs().len(), 1);

        assert!(reg.try_begin_sync("PEER-A").unwrap());
        assert!(!reg.try_begin_sync("PEER-A").unwrap());

        // Reopening from disk clears any stale `syncing: true` flag.
        let reopened = MirrorRegistry::open(&reg_path).unwrap();
        assert!(!reopened.get_status("PEER-A").unwrap().syncing);

        let report = SyncReport {
            files_synced: 4,
            bytes_synced: 4096,
            skipped_oversized: 1,
            skipped_readonly: 2,
            conflicts: 1,
            touched_local_paths: vec![mirror_dir.join("Docs").join("note.txt")],
            synced_at_unix: 1_730_000_999,
        };
        let after = reopened.update_after_sync("PEER-A", &report).unwrap();
        assert_eq!(after.files_synced, 4);
        assert_eq!(after.bytes_synced, 4096);
        assert_eq!(after.skipped_oversized, 1);
        assert_eq!(after.skipped_readonly, 2);
        assert_eq!(after.conflicts, 1);
        assert_eq!(after.last_sync_unix, Some(1_730_000_999));
        assert!(after.last_error.is_none());

        reopened.set_error("PEER-A", "network timeout").unwrap();
        let err_st = reopened.get_status("PEER-A").unwrap();
        assert_eq!(err_st.last_error.as_deref(), Some("network timeout"));
        assert!(!err_st.syncing);

        assert!(reopened.remove_config("PEER-A").unwrap().is_some());
        assert!(reopened.list_configs().is_empty());
    }

    #[test]
    fn registry_rejects_unsafe_local_dir() {
        let reg = MirrorRegistry::in_memory();
        let bad = MirrorConfig {
            device_id: "PEER-BAD".into(),
            local_dir: PathBuf::from("/storage/emulated/0"),
            ..Default::default()
        };
        assert!(reg.upsert_config(bad).is_err());
    }
}
