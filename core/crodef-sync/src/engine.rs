use crate::now_unix;
use crate::path_safety::{
    conflict_path_for, manifest_path_for, validate_safe_mirror_dir, validate_segment,
};
use crate::registry::{create_unique_temp_file, write_bytes_atomic};
use crate::sha256::Sha256;
use crate::types::{MirrorConfig, MirrorMode, SyncReport};
use crodef_types::{CrodefError, RemoteFsClient, Result, VfsNodeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, warn};

/// Chunk size used for streaming remote reads and writes (`256 KiB`).
pub const SYNC_CHUNK_SIZE: usize = 256 * 1024;

const TEMP_FILE_PREFIX: &str = "crodef_sync_tmp";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ManifestEntry {
    remote_size: u64,
    remote_mtime_unix: u64,
    local_size: u64,
    local_mtime_secs: u64,
    local_mtime_nanos: u128,
    local_sha256: String,
    synced_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SyncManifest {
    #[serde(default)]
    files: BTreeMap<String, ManifestEntry>,
    #[serde(default)]
    dirs: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct RemoteFile {
    size: u64,
    modified_unix: u64,
}

#[derive(Debug, Clone)]
struct LocalFile {
    path: PathBuf,
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u128,
}

/// Synchronizes `config.local_dir` against `client` according to `config.mode`, storing the
/// incremental baseline manifest privately under `<manifest_dir>/<sanitized_device_id>.json`.
pub async fn sync_mirror(
    client: Arc<dyn RemoteFsClient>,
    config: &MirrorConfig,
    manifest_dir: &Path,
) -> Result<SyncReport> {
    if config.device_id.trim().is_empty() {
        return Err(CrodefError::InvalidInput(
            "mirror device_id must not be empty".into(),
        ));
    }
    validate_safe_mirror_dir(&config.local_dir)?;
    for share in &config.remote_shares {
        validate_segment(share)?;
    }

    let local_dir = config.local_dir.clone();
    let manifest_path = manifest_path_for(manifest_dir, &config.device_id);
    let manifest_dir_buf = manifest_dir.to_path_buf();

    let mut manifest = tokio::task::spawn_blocking(move || -> Result<SyncManifest> {
        fs::create_dir_all(&local_dir).map_err(|e| {
            CrodefError::from_io_classified(e, format!("create mirror dir {}", local_dir.display()))
        })?;
        fs::create_dir_all(&manifest_dir_buf).map_err(|e| {
            CrodefError::from_io_classified(
                e,
                format!("create manifest dir {}", manifest_dir_buf.display()),
            )
        })?;
        load_manifest(&manifest_path)
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("sync init task panicked: {e}")))??;

    let manifest_path = manifest_path_for(manifest_dir, &config.device_id);
    let selected_shares: BTreeSet<String> = config.remote_shares.iter().cloned().collect();
    let max_bytes = config.max_file_size_mb.saturating_mul(1024 * 1024);

    // 1. Discover visible shares at remote `/`.
    let root_entries = client.readdir("/").await?;
    let mut active_shares = Vec::new();
    for entry in root_entries {
        validate_segment(&entry.name)?;
        if entry.metadata.kind != VfsNodeKind::Directory {
            continue;
        }
        if !selected_shares.is_empty() && !selected_shares.contains(&entry.name) {
            continue;
        }
        active_shares.push(entry.name);
    }
    active_shares.sort();
    active_shares.dedup();
    let active_share_set: BTreeSet<String> = active_shares.iter().cloned().collect();

    // 2. Walk remote shares and local share subdirectories.
    let (remote_files, mut remote_dirs) = walk_remote(&*client, &active_shares).await?;

    let local_dir_for_walk = config.local_dir.clone();
    let shares_for_walk = active_shares.clone();
    let (local_files, local_dirs) = tokio::task::spawn_blocking(move || {
        walk_local(&local_dir_for_walk, &shares_for_walk)
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("local walk task panicked: {e}")))??;

    // Preserve baseline entries belonging to shares outside `active_shares`.
    let mut next_files: BTreeMap<String, ManifestEntry> = manifest
        .files
        .iter()
        .filter(|(k, _)| {
            let share = k.split('/').next().unwrap_or("");
            !active_share_set.contains(share)
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut next_dirs: BTreeSet<String> = manifest
        .dirs
        .iter()
        .filter(|k| {
            let share = k.split('/').next().unwrap_or("");
            !active_share_set.contains(share)
        })
        .cloned()
        .collect();

    let mut report = SyncReport {
        synced_at_unix: now_unix(),
        ..Default::default()
    };
    let mut touched_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut readonly_prefixes: BTreeSet<String> = BTreeSet::new();

    let mut all_file_keys: BTreeSet<String> = BTreeSet::new();
    all_file_keys.extend(remote_files.keys().cloned());
    all_file_keys.extend(local_files.keys().cloned());
    for k in manifest.files.keys() {
        let share = k.split('/').next().unwrap_or("");
        if active_share_set.contains(share) {
            all_file_keys.insert(k.clone());
        }
    }

    // Track whether any incremental progress occurred so partial progress survives a later failure.
    let mut dirty_manifest = false;

    let sync_res: Result<()> = async {
        // Ensure active share root folders exist locally if remote has them.
        for share in &active_shares {
            let share_path = config.local_dir.join(share);
            ensure_local_dir(&share_path).await?;
        }

        match config.mode {
            MirrorMode::PullOnly => {
                // Ensure all remote subdirectories exist locally.
                for dir_rel in &remote_dirs {
                    if !local_files.contains_key(dir_rel) {
                        let dir_path = join_rel_path(&config.local_dir, dir_rel);
                        ensure_local_dir(&dir_path).await?;
                    }
                    next_dirs.insert(dir_rel.clone());
                }

                for rel in all_file_keys {
                    let remote = remote_files.get(&rel);
                    let local = local_files.get(&rel);
                    let baseline = manifest.files.get(&rel);
                    let local_path = join_rel_path(&config.local_dir, &rel);

                    match (remote, local, baseline) {
                        (Some(r), Some(l), Some(m)) => {
                            let remote_unchanged =
                                r.size == m.remote_size && r.modified_unix == m.remote_mtime_unix;
                            let local_unchanged =
                                !local_has_changed(l, m).await?;
                            if remote_unchanged && local_unchanged {
                                next_files.insert(rel, m.clone());
                                continue;
                            }
                            if max_bytes > 0 && r.size > max_bytes {
                                report.skipped_oversized += 1;
                                continue;
                            }
                            match pull_file(
                                &*client,
                                &config.local_dir,
                                &rel,
                                &local_path,
                                r,
                                max_bytes,
                            )
                            .await?
                            {
                                PullOutcome::Pulled(bytes, entry) => {
                                    report.files_synced += 1;
                                    report.bytes_synced += bytes;
                                    record_touched(&mut report, &mut touched_set, local_path);
                                    next_files.insert(rel, entry);
                                    dirty_manifest = true;
                                }
                                PullOutcome::Oversized => {
                                    report.skipped_oversized += 1;
                                }
                            }
                        }
                        (Some(r), _, _) => {
                            // If a local directory occupies the same path as a remote file, remove it if empty.
                            if local_dirs.contains(&rel) {
                                remove_local_dir_if_empty(&local_path).await?;
                            }
                            if max_bytes > 0 && r.size > max_bytes {
                                report.skipped_oversized += 1;
                                continue;
                            }
                            match pull_file(
                                &*client,
                                &config.local_dir,
                                &rel,
                                &local_path,
                                r,
                                max_bytes,
                            )
                            .await?
                            {
                                PullOutcome::Pulled(bytes, entry) => {
                                    report.files_synced += 1;
                                    report.bytes_synced += bytes;
                                    record_touched(&mut report, &mut touched_set, local_path);
                                    next_files.insert(rel, entry);
                                    dirty_manifest = true;
                                }
                                PullOutcome::Oversized => {
                                    report.skipped_oversized += 1;
                                }
                            }
                        }
                        (None, Some(_), Some(_)) => {
                            // Previously tracked file vanished on remote -> delete locally.
                            remove_local_file_safe(&local_path).await?;
                            record_touched(&mut report, &mut touched_set, local_path);
                            dirty_manifest = true;
                        }
                        (None, _, None) | (None, None, Some(_)) => {
                            // Either untracked local file (preserve) or already deleted locally.
                        }
                    }
                }

                // Prune local directories that became empty and are no longer present on remote.
                let mut candidate_dirs: Vec<String> = local_dirs
                    .difference(&remote_dirs)
                    .cloned()
                    .collect();
                candidate_dirs.sort_by(|a, b| b.len().cmp(&a.len()));
                for dir_rel in candidate_dirs {
                    let dir_path = join_rel_path(&config.local_dir, &dir_rel);
                    let _ = remove_local_dir_if_empty(&dir_path).await?;
                }
            }
            MirrorMode::TwoWay => {
                // Reconcile directories first (create remote-only dirs locally, or local-only dirs remotely).
                let mut deleted_remote_dirs = BTreeSet::new();
                for dir_rel in &remote_dirs {
                    if local_dirs.contains(dir_rel) {
                        next_dirs.insert(dir_rel.clone());
                    } else if !local_files.contains_key(dir_rel) {
                        if manifest.dirs.contains(dir_rel)
                            && !has_files_under_prefix(&remote_files, dir_rel)
                        {
                            // Directory was previously synced, missing locally, and empty on remote -> delete remotely later.
                            deleted_remote_dirs.insert(dir_rel.clone());
                        } else {
                            let dir_path = join_rel_path(&config.local_dir, dir_rel);
                            ensure_local_dir(&dir_path).await?;
                            next_dirs.insert(dir_rel.clone());
                        }
                    }
                }

                let mut candidate_local_only_dirs: Vec<String> =
                    local_dirs.difference(&remote_dirs).cloned().collect();
                // Create shallowest remote directories first when pushing new local directories.
                candidate_local_only_dirs.sort_by(|a, b| a.len().cmp(&b.len()));
                let mut removed_local_dirs = BTreeSet::new();

                for dir_rel in &candidate_local_only_dirs {
                    if manifest.dirs.contains(dir_rel)
                        && !has_local_changes_under_prefix(&local_files, &manifest.files, dir_rel).await?
                    {
                        // Remote deleted this directory (we'll prune if empty after file reconciliation).
                        removed_local_dirs.insert(dir_rel.clone());
                    } else if !is_under_readonly_prefix(&readonly_prefixes, dir_rel) {
                        let remote_dir_vpath = format!("/{dir_rel}");
                        match ensure_remote_dir_chain(&*client, &remote_dir_vpath, &mut readonly_prefixes)
                            .await?
                        {
                            RemoteDirOutcome::Ok => {
                                remote_dirs.insert(dir_rel.clone());
                                next_dirs.insert(dir_rel.clone());
                            }
                            RemoteDirOutcome::ReadOnly(prefix_hit) => {
                                readonly_prefixes.insert(prefix_hit);
                                if !has_files_under_local_prefix(&local_files, dir_rel) {
                                    report.skipped_readonly += 1;
                                }
                            }
                        }
                    } else if !has_files_under_local_prefix(&local_files, dir_rel) {
                        report.skipped_readonly += 1;
                    }
                }

                // Reconcile files.
                for rel in all_file_keys {
                    let remote = remote_files.get(&rel);
                    let local = local_files.get(&rel);
                    let baseline = manifest.files.get(&rel);
                    let local_path = join_rel_path(&config.local_dir, &rel);

                    match (remote, local, baseline) {
                        (Some(r), Some(l), Some(m)) => {
                            let r_changed =
                                r.size != m.remote_size || r.modified_unix != m.remote_mtime_unix;
                            let l_changed = local_has_changed(l, m).await?;

                            match (r_changed, l_changed) {
                                (false, false) => {
                                    next_files.insert(rel, m.clone());
                                }
                                (true, false) => {
                                    if max_bytes > 0 && r.size > max_bytes {
                                        report.skipped_oversized += 1;
                                        next_files.insert(rel, m.clone());
                                        continue;
                                    }
                                    match pull_file(
                                        &*client,
                                        &config.local_dir,
                                        &rel,
                                        &local_path,
                                        r,
                                        max_bytes,
                                    )
                                    .await?
                                    {
                                        PullOutcome::Pulled(bytes, entry) => {
                                            report.files_synced += 1;
                                            report.bytes_synced += bytes;
                                            record_touched(&mut report, &mut touched_set, local_path);
                                            next_files.insert(rel, entry);
                                            dirty_manifest = true;
                                        }
                                        PullOutcome::Oversized => {
                                            report.skipped_oversized += 1;
                                            next_files.insert(rel, m.clone());
                                        }
                                    }
                                }
                                (false, true) => {
                                    if max_bytes > 0 && l.size > max_bytes {
                                        report.skipped_oversized += 1;
                                        next_files.insert(rel, m.clone());
                                        continue;
                                    }
                                    if is_under_readonly_prefix(&readonly_prefixes, &rel) {
                                        report.skipped_readonly += 1;
                                        next_files.insert(rel, m.clone());
                                        continue;
                                    }
                                    match push_file(
                                        &*client,
                                        &rel,
                                        l,
                                        &mut readonly_prefixes,
                                    )
                                    .await?
                                    {
                                        PushOutcome::Pushed(bytes, entry) => {
                                            report.files_synced += 1;
                                            report.bytes_synced += bytes;
                                            next_files.insert(rel, entry);
                                            dirty_manifest = true;
                                        }
                                        PushOutcome::ReadOnly => {
                                            report.skipped_readonly += 1;
                                            next_files.insert(rel, m.clone());
                                        }
                                    }
                                }
                                (true, true) => {
                                    // Dual-edit conflict: preserve local copy as `<stem>.conflict-<unix>.<ext>` before pulling remote.
                                    if max_bytes > 0 && r.size > max_bytes {
                                        report.skipped_oversized += 1;
                                        next_files.insert(rel, m.clone());
                                        continue;
                                    }
                                    match pull_to_temp_and_hash(
                                        &*client,
                                        &config.local_dir,
                                        &rel,
                                        max_bytes,
                                    )
                                    .await?
                                    {
                                        TempPullOutcome::Ready {
                                            tmp_path,
                                            mut guard,
                                            bytes_read,
                                            sha256: remote_hash,
                                        } => {
                                            let conflict_ts = now_unix();
                                            let conflict_path =
                                                conflict_path_for(&local_path, conflict_ts);
                                            rename_local_file_sync(&local_path, &conflict_path)
                                                .await?;
                                            rename_local_file_sync(&tmp_path, &local_path).await?;
                                            guard.disarm();

                                            let entry = build_manifest_entry(
                                                r,
                                                &local_path,
                                                bytes_read,
                                                remote_hash,
                                            )
                                            .await?;
                                            report.conflicts += 1;
                                            report.files_synced += 1;
                                            report.bytes_synced += bytes_read;
                                            record_touched(
                                                &mut report,
                                                &mut touched_set,
                                                conflict_path,
                                            );
                                            record_touched(
                                                &mut report,
                                                &mut touched_set,
                                                local_path,
                                            );
                                            next_files.insert(rel, entry);
                                            dirty_manifest = true;
                                        }
                                        TempPullOutcome::Oversized => {
                                            report.skipped_oversized += 1;
                                            next_files.insert(rel, m.clone());
                                        }
                                    }
                                }
                            }
                        }
                        (Some(r), Some(l), None) => {
                            // Both exist with no baseline: check if content already matches before raising conflict.
                            if max_bytes > 0 && r.size > max_bytes {
                                report.skipped_oversized += 1;
                                continue;
                            }
                            match pull_to_temp_and_hash(
                                &*client,
                                &config.local_dir,
                                &rel,
                                max_bytes,
                            )
                            .await?
                            {
                                TempPullOutcome::Ready {
                                    tmp_path,
                                    mut guard,
                                    bytes_read,
                                    sha256: remote_hash,
                                } => {
                                    let local_hash = hash_local_file(&l.path).await?;
                                    if local_hash == remote_hash {
                                        drop(guard);
                                        let entry = build_manifest_entry(
                                            r,
                                            &local_path,
                                            l.size,
                                            local_hash,
                                        )
                                        .await?;
                                        next_files.insert(rel, entry);
                                        dirty_manifest = true;
                                    } else {
                                        let conflict_path =
                                            conflict_path_for(&local_path, now_unix());
                                        rename_local_file_sync(&local_path, &conflict_path).await?;
                                        rename_local_file_sync(&tmp_path, &local_path).await?;
                                        guard.disarm();

                                        let entry = build_manifest_entry(
                                            r,
                                            &local_path,
                                            bytes_read,
                                            remote_hash,
                                        )
                                        .await?;
                                        report.conflicts += 1;
                                        report.files_synced += 1;
                                        report.bytes_synced += bytes_read;
                                        record_touched(
                                            &mut report,
                                            &mut touched_set,
                                            conflict_path,
                                        );
                                        record_touched(&mut report, &mut touched_set, local_path);
                                        next_files.insert(rel, entry);
                                        dirty_manifest = true;
                                    }
                                }
                                TempPullOutcome::Oversized => {
                                    report.skipped_oversized += 1;
                                }
                            }
                        }
                        (Some(r), None, None) => {
                            if local_dirs.contains(&rel) {
                                // Type mismatch: preserve non-empty local dir or replace empty one.
                                if remove_local_dir_if_empty(&local_path).await? {
                                    // emptied dir removed, proceed to pull below
                                } else {
                                    let conflict_path = conflict_path_for(&local_path, now_unix());
                                    rename_local_file_sync(&local_path, &conflict_path).await?;
                                    record_touched(&mut report, &mut touched_set, conflict_path);
                                    report.conflicts += 1;
                                }
                            }
                            if max_bytes > 0 && r.size > max_bytes {
                                report.skipped_oversized += 1;
                                continue;
                            }
                            match pull_file(
                                &*client,
                                &config.local_dir,
                                &rel,
                                &local_path,
                                r,
                                max_bytes,
                            )
                            .await?
                            {
                                PullOutcome::Pulled(bytes, entry) => {
                                    report.files_synced += 1;
                                    report.bytes_synced += bytes;
                                    record_touched(&mut report, &mut touched_set, local_path);
                                    next_files.insert(rel, entry);
                                    dirty_manifest = true;
                                }
                                PullOutcome::Oversized => {
                                    report.skipped_oversized += 1;
                                }
                            }
                        }
                        (Some(r), None, Some(m)) => {
                            let r_changed =
                                r.size != m.remote_size || r.modified_unix != m.remote_mtime_unix;
                            if r_changed {
                                // Delete/edit conflict: remote edited while local deleted -> pull remote (zero data loss).
                                if max_bytes > 0 && r.size > max_bytes {
                                    report.skipped_oversized += 1;
                                    continue;
                                }
                                match pull_file(
                                    &*client,
                                    &config.local_dir,
                                    &rel,
                                    &local_path,
                                    r,
                                    max_bytes,
                                )
                                .await?
                                {
                                    PullOutcome::Pulled(bytes, entry) => {
                                        report.conflicts += 1;
                                        report.files_synced += 1;
                                        report.bytes_synced += bytes;
                                        record_touched(&mut report, &mut touched_set, local_path);
                                        next_files.insert(rel, entry);
                                        dirty_manifest = true;
                                    }
                                    PullOutcome::Oversized => {
                                        report.skipped_oversized += 1;
                                    }
                                }
                            } else {
                                // Local deleted an unmodified baseline file -> propagate delete to remote.
                                let remote_vpath = format!("/{rel}");
                                match client.unlink(&remote_vpath).await {
                                    Ok(()) | Err(CrodefError::NotFound(_)) => {
                                        dirty_manifest = true;
                                    }
                                    Err(CrodefError::PermissionDenied(_)) => {
                                        report.skipped_readonly += 1;
                                        next_files.insert(rel, m.clone());
                                    }
                                    Err(err) => return Err(err),
                                }
                            }
                        }
                        (None, Some(l), None) => {
                            if max_bytes > 0 && l.size > max_bytes {
                                report.skipped_oversized += 1;
                                continue;
                            }
                            if is_under_readonly_prefix(&readonly_prefixes, &rel) {
                                report.skipped_readonly += 1;
                                continue;
                            }
                            match push_file(&*client, &rel, l, &mut readonly_prefixes).await? {
                                PushOutcome::Pushed(bytes, entry) => {
                                    report.files_synced += 1;
                                    report.bytes_synced += bytes;
                                    next_files.insert(rel, entry);
                                    dirty_manifest = true;
                                }
                                PushOutcome::ReadOnly => {
                                    report.skipped_readonly += 1;
                                }
                            }
                        }
                        (None, Some(l), Some(m)) => {
                            if local_has_changed(l, m).await? {
                                // Remote deleted while local edited -> push local edit back (zero data loss).
                                if max_bytes > 0 && l.size > max_bytes {
                                    report.skipped_oversized += 1;
                                    next_files.insert(rel, m.clone());
                                    continue;
                                }
                                if is_under_readonly_prefix(&readonly_prefixes, &rel) {
                                    report.skipped_readonly += 1;
                                    continue;
                                }
                                match push_file(&*client, &rel, l, &mut readonly_prefixes).await? {
                                    PushOutcome::Pushed(bytes, entry) => {
                                        report.conflicts += 1;
                                        report.files_synced += 1;
                                        report.bytes_synced += bytes;
                                        next_files.insert(rel, entry);
                                        dirty_manifest = true;
                                    }
                                    PushOutcome::ReadOnly => {
                                        report.skipped_readonly += 1;
                                    }
                                }
                            } else {
                                // Remote deleted an unmodified baseline file -> delete locally.
                                remove_local_file_safe(&local_path).await?;
                                record_touched(&mut report, &mut touched_set, local_path);
                                dirty_manifest = true;
                            }
                        }
                        (None, None, Some(_)) => {
                            // Both sides already deleted.
                            dirty_manifest = true;
                        }
                        (None, None, None) => {}
                    }
                }

                // Prune emptied directories from bottom-up.
                let mut local_prune: Vec<String> = removed_local_dirs.into_iter().collect();
                local_prune.sort_by(|a, b| b.len().cmp(&a.len()));
                for dir_rel in local_prune {
                    let dir_path = join_rel_path(&config.local_dir, &dir_rel);
                    let removed = remove_local_dir_if_empty(&dir_path).await?;
                    if !removed && dir_path.exists() {
                        next_dirs.insert(dir_rel);
                    }
                }

                let mut remote_prune: Vec<String> = deleted_remote_dirs.into_iter().collect();
                remote_prune.sort_by(|a, b| b.len().cmp(&a.len()));
                for dir_rel in remote_prune {
                    let remote_vpath = format!("/{dir_rel}");
                    match client.rmdir(&remote_vpath).await {
                        Ok(()) | Err(CrodefError::NotFound(_)) => {
                            next_dirs.remove(&dir_rel);
                            dirty_manifest = true;
                        }
                        Err(CrodefError::DirectoryNotEmpty(_)) => {
                            next_dirs.insert(dir_rel);
                        }
                        Err(CrodefError::PermissionDenied(_)) => {
                            report.skipped_readonly += 1;
                            next_dirs.insert(dir_rel);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    // Persist manifest updates on success OR whenever partial file sync progress happened.
    if sync_res.is_ok() || dirty_manifest {
        manifest.files = next_files;
        manifest.dirs = next_dirs;
        let path_clone = manifest_path.clone();
        let save_res = tokio::task::spawn_blocking(move || save_manifest(&path_clone, &manifest))
            .await
            .map_err(|e| CrodefError::Backend(format!("save manifest task panicked: {e}")))?;
        if let Err(err) = save_res {
            if sync_res.is_ok() {
                return Err(err);
            }
        }
    }

    if let Err(err) = &sync_res {
        warn!(device_id = %config.device_id, error = %err, "mirror sync failed");
    }
    sync_res?;
    report.synced_at_unix = now_unix();
    info!(
        device_id = %config.device_id,
        mode = ?config.mode,
        files_synced = report.files_synced,
        bytes_synced = report.bytes_synced,
        skipped_oversized = report.skipped_oversized,
        skipped_readonly = report.skipped_readonly,
        conflicts = report.conflicts,
        "mirror sync completed"
    );
    Ok(report)
}

fn record_touched(report: &mut SyncReport, seen: &mut BTreeSet<PathBuf>, path: PathBuf) {
    if seen.insert(path.clone()) {
        report.touched_local_paths.push(path);
    }
}

async fn walk_remote(
    client: &dyn RemoteFsClient,
    active_shares: &[String],
) -> Result<(BTreeMap<String, RemoteFile>, BTreeSet<String>)> {
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut queue: Vec<String> = active_shares.to_vec();

    while let Some(cur_rel) = queue.pop() {
        let vpath = format!("/{cur_rel}");
        let entries = client.readdir(&vpath).await?;
        for entry in entries {
            validate_segment(&entry.name)?;
            let child_rel = format!("{cur_rel}/{}", entry.name);
            match entry.metadata.kind {
                VfsNodeKind::Symlink => {
                    // Never mirror symlinks across devices.
                    debug!(path = %child_rel, "skipping remote symlink during mirror walk");
                    continue;
                }
                VfsNodeKind::Directory => {
                    if dirs.insert(child_rel.clone()) {
                        queue.push(child_rel);
                    }
                }
                VfsNodeKind::File => {
                    files.insert(
                        child_rel,
                        RemoteFile {
                            size: entry.metadata.size,
                            modified_unix: entry.metadata.modified_unix,
                        },
                    );
                }
            }
        }
    }

    Ok((files, dirs))
}

fn walk_local(
    local_dir: &Path,
    active_shares: &[String],
) -> Result<(BTreeMap<String, LocalFile>, BTreeSet<String>)> {
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();

    for share in active_shares {
        let share_root = local_dir.join(share);
        let sym_meta = match fs::symlink_metadata(&share_root) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("stat local share dir {}", share_root.display()),
                ));
            }
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.is_dir() {
            continue;
        }

        let mut queue = vec![(share.clone(), share_root)];
        while let Some((cur_rel, cur_path)) = queue.pop() {
            let rd = fs::read_dir(&cur_path).map_err(|e| {
                CrodefError::from_io_classified(e, format!("read_dir {}", cur_path.display()))
            })?;
            for item in rd {
                let entry = item.map_err(|e| {
                    CrodefError::from_io_classified(e, format!("read_dir item in {}", cur_path.display()))
                })?;
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else {
                    return Err(CrodefError::InvalidInput(format!(
                        "non-UTF-8 local filename in {}",
                        cur_path.display()
                    )));
                };
                if name_str.starts_with(&format!(".{TEMP_FILE_PREFIX}.")) {
                    continue;
                }
                validate_segment(name_str)?;

                let child_path = entry.path();
                let child_meta = match fs::symlink_metadata(&child_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(CrodefError::from_io_classified(
                            err,
                            format!("stat {}", child_path.display()),
                        ));
                    }
                };

                if child_meta.file_type().is_symlink() {
                    debug!(path = %child_path.display(), "skipping local symlink during mirror walk");
                    continue;
                }

                let child_rel = format!("{cur_rel}/{name_str}");
                if child_meta.is_dir() {
                    if dirs.insert(child_rel.clone()) {
                        queue.push((child_rel, child_path));
                    }
                } else if child_meta.is_file() {
                    let (mtime_secs, mtime_nanos) = extract_mtime(&child_meta);
                    files.insert(
                        child_rel,
                        LocalFile {
                            path: child_path,
                            size: child_meta.len(),
                            mtime_secs,
                            mtime_nanos,
                        },
                    );
                }
            }
        }
    }

    Ok((files, dirs))
}

fn extract_mtime(meta: &fs::Metadata) -> (u64, u128) {
    match meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
        Some(dur) => (dur.as_secs(), dur.as_nanos()),
        None => (0, 0),
    }
}

async fn local_has_changed(local: &LocalFile, baseline: &ManifestEntry) -> Result<bool> {
    if local.size != baseline.local_size {
        return Ok(true);
    }
    if local.mtime_nanos != baseline.local_mtime_nanos {
        let actual_hash = hash_local_file(&local.path).await?;
        return Ok(actual_hash != baseline.local_sha256);
    }
    // Guard against coarse 1-second filesystems when modified within the exact sync second.
    if local.mtime_nanos % 1_000_000_000 == 0 && local.mtime_secs == baseline.synced_at_unix {
        let actual_hash = hash_local_file(&local.path).await?;
        return Ok(actual_hash != baseline.local_sha256);
    }
    Ok(false)
}

async fn hash_local_file(path: &Path) -> Result<String> {
    let mut file = tokio::fs::File::open(path).await.map_err(|e| {
        CrodefError::from_io_classified(e, format!("open local file {}", path.display()))
    })?;
    let mut buf = vec![0u8; SYNC_CHUNK_SIZE];
    let mut hasher = Sha256::new();
    loop {
        let n = file.read(&mut buf).await.map_err(|e| {
            CrodefError::from_io_classified(e, format!("read local file {}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

enum PullOutcome {
    Pulled(u64, ManifestEntry),
    Oversized,
}

enum TempPullOutcome {
    Ready {
        tmp_path: PathBuf,
        guard: crate::registry::TempFileGuard,
        bytes_read: u64,
        sha256: String,
    },
    Oversized,
}

async fn pull_to_temp_and_hash(
    client: &dyn RemoteFsClient,
    local_dir: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<TempPullOutcome> {
    let local_dir_buf = local_dir.to_path_buf();
    let (tmp_path, std_file, guard) = tokio::task::spawn_blocking(move || {
        create_unique_temp_file(&local_dir_buf, TEMP_FILE_PREFIX)
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("temp file task panicked: {e}")))??;

    let mut file = tokio::fs::File::from_std(std_file);
    let remote_vpath = format!("/{rel}");
    let mut offset = 0u64;
    let mut hasher = Sha256::new();

    loop {
        let chunk = client
            .read_at(&remote_vpath, offset, SYNC_CHUNK_SIZE as u32)
            .await?;
        if chunk.is_empty() {
            break;
        }
        let next_offset = offset.saturating_add(chunk.len() as u64);
        if max_bytes > 0 && next_offset > max_bytes {
            return Ok(TempPullOutcome::Oversized);
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(|e| {
            CrodefError::from_io_classified(e, format!("write temp file {}", tmp_path.display()))
        })?;
        offset = next_offset;
    }

    file.flush().await.map_err(|e| {
        CrodefError::from_io_classified(e, format!("flush temp file {}", tmp_path.display()))
    })?;
    file.sync_all().await.map_err(|e| {
        CrodefError::from_io_classified(e, format!("sync temp file {}", tmp_path.display()))
    })?;
    // Synchronously close the handle before `fs::rename` (required on Windows).
    let std_closed = file.into_std().await;
    drop(std_closed);

    Ok(TempPullOutcome::Ready {
        tmp_path,
        guard,
        bytes_read: offset,
        sha256: hasher.finalize_hex(),
    })
}

async fn pull_file(
    client: &dyn RemoteFsClient,
    local_dir: &Path,
    rel: &str,
    dest_path: &Path,
    remote: &RemoteFile,
    max_bytes: u64,
) -> Result<PullOutcome> {
    match pull_to_temp_and_hash(client, local_dir, rel, max_bytes).await? {
        TempPullOutcome::Oversized => Ok(PullOutcome::Oversized),
        TempPullOutcome::Ready {
            tmp_path,
            mut guard,
            bytes_read,
            sha256,
        } => {
            if let Some(parent) = dest_path.parent() {
                ensure_local_dir(parent).await?;
            }
            rename_local_file_sync(&tmp_path, dest_path).await?;
            guard.disarm();
            let entry = build_manifest_entry(remote, dest_path, bytes_read, sha256).await?;
            Ok(PullOutcome::Pulled(bytes_read, entry))
        }
    }
}

async fn build_manifest_entry(
    remote: &RemoteFile,
    local_path: &Path,
    expected_size: u64,
    local_sha256: String,
) -> Result<ManifestEntry> {
    let p = local_path.to_path_buf();
    let (local_size, local_mtime_secs, local_mtime_nanos) =
        tokio::task::spawn_blocking(move || -> Result<(u64, u64, u128)> {
            let meta = fs::metadata(&p).map_err(|e| {
                CrodefError::from_io_classified(e, format!("stat synced file {}", p.display()))
            })?;
            let (secs, nanos) = extract_mtime(&meta);
            Ok((meta.len(), secs, nanos))
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("stat task panicked: {e}")))??;

    Ok(ManifestEntry {
        remote_size: expected_size,
        remote_mtime_unix: remote.modified_unix,
        local_size,
        local_mtime_secs,
        local_mtime_nanos,
        local_sha256,
        synced_at_unix: now_unix(),
    })
}

enum PushOutcome {
    Pushed(u64, ManifestEntry),
    ReadOnly,
}

async fn push_file(
    client: &dyn RemoteFsClient,
    rel: &str,
    local: &LocalFile,
    readonly_prefixes: &mut BTreeSet<String>,
) -> Result<PushOutcome> {
    let remote_vpath = format!("/{rel}");
    if let Some((parent_rel, _)) = rel.rsplit_once('/') {
        let parent_vpath = format!("/{parent_rel}");
        match ensure_remote_dir_chain(client, &parent_vpath, readonly_prefixes).await? {
            RemoteDirOutcome::Ok => {}
            RemoteDirOutcome::ReadOnly(prefix) => {
                readonly_prefixes.insert(prefix);
                return Ok(PushOutcome::ReadOnly);
            }
        }
    }

    match client.create(&remote_vpath, 0o644, true).await {
        Ok(()) => {}
        Err(CrodefError::PermissionDenied(_)) => return Ok(PushOutcome::ReadOnly),
        Err(err) => return Err(err),
    }

    let mut file = tokio::fs::File::open(&local.path).await.map_err(|e| {
        CrodefError::from_io_classified(e, format!("open local file {}", local.path.display()))
    })?;
    let mut buf = vec![0u8; SYNC_CHUNK_SIZE];
    let mut offset = 0u64;
    let mut hasher = Sha256::new();

    loop {
        let n = file.read(&mut buf).await.map_err(|e| {
            CrodefError::from_io_classified(e, format!("read local file {}", local.path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        match write_all_at(client, &remote_vpath, offset, &buf[..n]).await {
            Ok(()) => {}
            Err(CrodefError::PermissionDenied(_)) => return Ok(PushOutcome::ReadOnly),
            Err(err) => return Err(err),
        }
        offset = offset.saturating_add(n as u64);
    }

    let remote_meta = client.stat(&remote_vpath).await?;
    let entry = ManifestEntry {
        remote_size: remote_meta.size,
        remote_mtime_unix: remote_meta.modified_unix,
        local_size: local.size,
        local_mtime_secs: local.mtime_secs,
        local_mtime_nanos: local.mtime_nanos,
        local_sha256: hasher.finalize_hex(),
        synced_at_unix: now_unix(),
    };
    Ok(PushOutcome::Pushed(offset, entry))
}

async fn write_all_at(
    client: &dyn RemoteFsClient,
    remote_vpath: &str,
    offset: u64,
    data: &[u8],
) -> Result<()> {
    let mut sent = 0usize;
    while sent < data.len() {
        let n = client
            .write_at(remote_vpath, offset + sent as u64, &data[sent..])
            .await?;
        if n == 0 {
            return Err(CrodefError::Io(std::io::Error::new(
                ErrorKind::WriteZero,
                format!("remote write_at returned 0 bytes for {remote_vpath}"),
            )));
        }
        sent += n as usize;
    }
    Ok(())
}

enum RemoteDirOutcome {
    Ok,
    ReadOnly(String),
}

async fn ensure_remote_dir_chain(
    client: &dyn RemoteFsClient,
    remote_dir_vpath: &str,
    readonly_prefixes: &BTreeSet<String>,
) -> Result<RemoteDirOutcome> {
    let parts: Vec<&str> = remote_dir_vpath
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() <= 1 {
        return Ok(RemoteDirOutcome::Ok);
    }

    let mut cur_rel = parts[0].to_string();
    for seg in &parts[1..] {
        cur_rel.push('/');
        cur_rel.push_str(seg);
        if is_under_readonly_prefix(readonly_prefixes, &cur_rel) {
            return Ok(RemoteDirOutcome::ReadOnly(cur_rel));
        }
        let cur_vpath = format!("/{cur_rel}");
        match client.stat(&cur_vpath).await {
            Ok(meta) if meta.kind == VfsNodeKind::Directory => continue,
            Ok(_) => {
                return Err(CrodefError::AlreadyExists(format!(
                    "remote path is a file, expected directory: {cur_vpath}"
                )));
            }
            Err(CrodefError::NotFound(_)) => match client.mkdir(&cur_vpath, 0o755).await {
                Ok(()) | Err(CrodefError::AlreadyExists(_)) => {}
                Err(CrodefError::PermissionDenied(_)) => {
                    return Ok(RemoteDirOutcome::ReadOnly(cur_rel));
                }
                Err(err) => return Err(err),
            },
            Err(err) => return Err(err),
        }
    }
    Ok(RemoteDirOutcome::Ok)
}

fn is_under_readonly_prefix(prefixes: &BTreeSet<String>, rel: &str) -> bool {
    prefixes
        .iter()
        .any(|p| rel == p || rel.starts_with(&format!("{p}/")))
}

fn has_files_under_prefix(files: &BTreeMap<String, RemoteFile>, dir_rel: &str) -> bool {
    let prefix = format!("{dir_rel}/");
    files.keys().any(|k| k.starts_with(&prefix))
}

fn has_files_under_local_prefix(files: &BTreeMap<String, LocalFile>, dir_rel: &str) -> bool {
    let prefix = format!("{dir_rel}/");
    files.keys().any(|k| k.starts_with(&prefix))
}

async fn has_local_changes_under_prefix(
    local_files: &BTreeMap<String, LocalFile>,
    manifest_files: &BTreeMap<String, ManifestEntry>,
    dir_rel: &str,
) -> Result<bool> {
    let prefix = format!("{dir_rel}/");
    for (rel, local) in local_files {
        if rel.starts_with(&prefix) {
            match manifest_files.get(rel) {
                None => return Ok(true),
                Some(m) => {
                    if local_has_changed(local, m).await? {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

fn join_rel_path(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

async fn ensure_local_dir(path: &Path) -> Result<()> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                return Err(CrodefError::SymlinkEscape(format!(
                    "refusing symlink directory in mirror: {}",
                    p.display()
                )));
            }
        }
        fs::create_dir_all(&p).map_err(|e| {
            CrodefError::from_io_classified(e, format!("create dir {}", p.display()))
        })
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("create dir task panicked: {e}")))?
}

async fn rename_local_file_sync(from: &Path, to: &Path) -> Result<()> {
    let src = from.to_path_buf();
    let dst = to.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        fs::rename(&src, &dst).map_err(|e| {
            CrodefError::from_io_classified(
                e,
                format!("rename {} -> {}", src.display(), dst.display()),
            )
        })
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("rename task panicked: {e}")))?
}

async fn remove_local_file_safe(path: &Path) -> Result<()> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        match fs::symlink_metadata(&p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(());
                }
                match fs::remove_file(&p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(CrodefError::from_io_classified(
                        e,
                        format!("remove local file {}", p.display()),
                    )),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CrodefError::from_io_classified(
                e,
                format!("stat local file {}", p.display()),
            )),
        }
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("remove file task panicked: {e}")))?
}

async fn remove_local_dir_if_empty(path: &Path) -> Result<bool> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<bool> {
        match fs::symlink_metadata(&p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Ok(false);
                }
                match fs::remove_dir(&p) {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
                    Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => Ok(false),
                    Err(e) => Err(CrodefError::from_io_classified(
                        e,
                        format!("remove empty dir {}", p.display()),
                    )),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
            Err(e) => Err(CrodefError::from_io_classified(
                e,
                format!("stat local dir {}", p.display()),
            )),
        }
    })
    .await
    .map_err(|e| CrodefError::Backend(format!("remove dir task panicked: {e}")))?
}

fn load_manifest(path: &Path) -> Result<SyncManifest> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(Into::into),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(SyncManifest::default()),
        Err(err) => Err(CrodefError::from_io_classified(
            err,
            format!("read sync manifest {}", path.display()),
        )),
    }
}

fn save_manifest(path: &Path, manifest: &SyncManifest) -> Result<()> {
    let json = serde_json::to_vec_pretty(manifest)?;
    write_bytes_atomic(path, &json, "manifest")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crodef_types::{VfsDirEntry, VfsMetadata, VfsStatFs};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    struct MockRemoteFs {
        dirs: BTreeMap<String, Vec<VfsDirEntry>>,
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        max_write_step: usize,
    }

    impl MockRemoteFs {
        fn new(dirs: BTreeMap<String, Vec<VfsDirEntry>>, files: BTreeMap<String, Vec<u8>>) -> Self {
            Self {
                dirs,
                files: Mutex::new(files),
                max_write_step: usize::MAX,
            }
        }
    }

    impl RemoteFsClient for MockRemoteFs {
        fn stat<'life0, 'life1, 'async_trait>(
            &'life0 self,
            path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<VfsMetadata>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let path = path.to_string();
            Box::pin(async move {
                if self.dirs.contains_key(&path) {
                    return Ok(VfsMetadata::directory(1_700_000_000));
                }
                if let Some(data) = self.files.lock().unwrap().get(&path) {
                    return Ok(VfsMetadata::file(data.len() as u64, 1_700_000_000));
                }
                Err(CrodefError::NotFound(path))
            })
        }

        fn readdir<'life0, 'life1, 'async_trait>(
            &'life0 self,
            path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<VfsDirEntry>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let path = path.to_string();
            Box::pin(async move {
                self.dirs
                    .get(&path)
                    .cloned()
                    .ok_or_else(|| CrodefError::NotFound(path))
            })
        }

        fn read_at<'life0, 'life1, 'async_trait>(
            &'life0 self,
            path: &'life1 str,
            offset: u64,
            len: u32,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let path = path.to_string();
            Box::pin(async move {
                let guard = self.files.lock().unwrap();
                let data = guard.get(&path).ok_or_else(|| CrodefError::NotFound(path))?;
                let off = offset as usize;
                if off >= data.len() {
                    return Ok(Vec::new());
                }
                let end = off.saturating_add(len as usize).min(data.len());
                Ok(data[off..end].to_vec())
            })
        }

        fn write_at<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            path: &'life1 str,
            offset: u64,
            data: &'life2 [u8],
        ) -> Pin<Box<dyn Future<Output = Result<u32>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let path = path.to_string();
            let chunk = data[..data.len().min(self.max_write_step)].to_vec();
            Box::pin(async move {
                let mut guard = self.files.lock().unwrap();
                let buf = guard.get_mut(&path).ok_or_else(|| CrodefError::NotFound(path))?;
                let off = offset as usize;
                if buf.len() < off + chunk.len() {
                    buf.resize(off + chunk.len(), 0);
                }
                buf[off..off + chunk.len()].copy_from_slice(&chunk);
                Ok(chunk.len() as u32)
            })
        }

        fn create<'life0, 'life1, 'async_trait>(
            &'life0 self,
            path: &'life1 str,
            _permissions: u32,
            truncate: bool,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let path = path.to_string();
            Box::pin(async move {
                let mut guard = self.files.lock().unwrap();
                let entry = guard.entry(path).or_default();
                if truncate {
                    entry.clear();
                }
                Ok(())
            })
        }

        fn mkdir<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _path: &'life1 str,
            _permissions: u32,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn unlink<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn rmdir<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn rename<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _from: &'life1 str,
            _to: &'life2 str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn truncate<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _path: &'life1 str,
            _new_size: u64,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn statfs<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _path: &'life1 str,
        ) -> Pin<Box<dyn Future<Output = Result<VfsStatFs>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {
                Ok(VfsStatFs {
                    total_bytes: 0,
                    free_bytes: 0,
                    available_bytes: 0,
                    block_size: 4096,
                    max_name_len: 255,
                })
            })
        }
    }

    #[tokio::test]
    async fn skips_remote_symlinks_and_rejects_traversal_segments() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror_dir = tmp.path().join("mirror");
        let manifest_dir = tmp.path().join("manifests");

        let mut dirs = BTreeMap::new();
        dirs.insert(
            "/".into(),
            vec![VfsDirEntry {
                name: "Docs".into(),
                metadata: VfsMetadata::directory(1_700_000_000),
            }],
        );
        dirs.insert(
            "/Docs".into(),
            vec![
                VfsDirEntry {
                    name: "safe.txt".into(),
                    metadata: VfsMetadata::file(4, 1_700_000_000),
                },
                VfsDirEntry {
                    name: "sym_link".into(),
                    metadata: VfsMetadata {
                        kind: VfsNodeKind::Symlink,
                        ..VfsMetadata::file(10, 1_700_000_000)
                    },
                },
            ],
        );
        let mut files = BTreeMap::new();
        files.insert("/Docs/safe.txt".into(), b"good".to_vec());

        let mock = Arc::new(MockRemoteFs::new(dirs, files));
        let cfg = MirrorConfig {
            device_id: "MOCK-1".into(),
            local_dir: mirror_dir.clone(),
            ..Default::default()
        };

        let report = sync_mirror(mock, &cfg, &manifest_dir).await.unwrap();
        assert_eq!(report.files_synced, 1);
        assert_eq!(fs::read(mirror_dir.join("Docs/safe.txt")).unwrap(), b"good");
        assert!(!mirror_dir.join("Docs/sym_link").exists());

        // Malicious traversal entry from remote must error cleanly.
        let mut bad_dirs = BTreeMap::new();
        bad_dirs.insert(
            "/".into(),
            vec![VfsDirEntry {
                name: "Docs".into(),
                metadata: VfsMetadata::directory(1_700_000_000),
            }],
        );
        bad_dirs.insert(
            "/Docs".into(),
            vec![VfsDirEntry {
                name: "..".into(),
                metadata: VfsMetadata::file(4, 1_700_000_000),
            }],
        );
        let bad_mock = Arc::new(MockRemoteFs::new(bad_dirs, BTreeMap::new()));
        assert!(sync_mirror(bad_mock, &cfg, &manifest_dir).await.is_err());
    }

    #[tokio::test]
    async fn handles_partial_write_at_chunks_during_two_way_push() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror_dir = tmp.path().join("mirror");
        let manifest_dir = tmp.path().join("manifests");
        fs::create_dir_all(mirror_dir.join("Docs")).unwrap();

        let payload: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(mirror_dir.join("Docs/streamed.bin"), &payload).unwrap();

        let mut dirs = BTreeMap::new();
        dirs.insert(
            "/".into(),
            vec![VfsDirEntry {
                name: "Docs".into(),
                metadata: VfsMetadata::directory(1_700_000_000),
            }],
        );
        dirs.insert("/Docs".into(), Vec::new());

        let mut mock = MockRemoteFs::new(dirs, BTreeMap::new());
        mock.max_write_step = 70_000;
        let mock = Arc::new(mock);

        let cfg = MirrorConfig {
            device_id: "MOCK-2".into(),
            local_dir: mirror_dir.clone(),
            mode: MirrorMode::TwoWay,
            ..Default::default()
        };

        let report = sync_mirror(mock.clone(), &cfg, &manifest_dir)
            .await
            .unwrap();
        assert_eq!(report.files_synced, 1);
        assert_eq!(report.bytes_synced, payload.len() as u64);
        assert_eq!(
            mock.files.lock().unwrap().get("/Docs/streamed.bin").unwrap(),
            &payload
        );
    }
}
