use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crodef_types::Result;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{OpenFlags, SftpHandle, StatusCode};
use tokio::sync::Mutex;

use crate::client::map_sftp_error;

/// Default sequential read-ahead chunk size (`256 KiB`).
pub const DEFAULT_READ_AHEAD_CHUNK_SIZE: usize = 256 * 1024;
/// Default maximum buffered read-ahead bytes per file (`1 MiB`).
pub const DEFAULT_MAX_FILE_CACHE_BYTES: usize = 1024 * 1024;
/// Default global cap on read-ahead cache across all files (`8 MiB`).
pub const DEFAULT_MAX_TOTAL_CACHE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
struct FileReadCache {
    last_end: Option<u64>,
    eof_offset: Option<u64>,
    chunks: BTreeMap<u64, Vec<u8>>,
    total_bytes: usize,
    access_seq: u64,
}

impl FileReadCache {
    fn read_from_chunks(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        if let Some(eof) = self.eof_offset {
            if offset >= eof {
                return Some(Vec::new());
            }
        }

        let target_len = if let Some(eof) = self.eof_offset {
            len.min((eof - offset) as usize)
        } else {
            len
        };
        if target_len == 0 {
            return Some(Vec::new());
        }

        let mut out = Vec::with_capacity(target_len);
        let mut cursor = offset;

        while out.len() < target_len {
            // Find the chunk with the largest start <= cursor.
            let found = self
                .chunks
                .range(..=cursor)
                .next_back()
                .and_then(|(&start, data)| {
                    let end = start.saturating_add(data.len() as u64);
                    if cursor < end {
                        let start_idx = (cursor - start) as usize;
                        let take = (target_len - out.len()).min(data.len() - start_idx);
                        Some(&data[start_idx..start_idx + take])
                    } else {
                        None
                    }
                });

            match found {
                Some(slice) if !slice.is_empty() => {
                    out.extend_from_slice(slice);
                    cursor = cursor.saturating_add(slice.len() as u64);
                }
                _ => return None,
            }
        }

        Some(out)
    }

    fn insert_chunk(&mut self, offset: u64, data: Vec<u8>, max_file_bytes: usize) {
        if data.is_empty() {
            return;
        }
        // Evict overlapping or stale chunks if exceeding per-file window.
        let new_len = data.len();
        if let Some(old) = self.chunks.insert(offset, data) {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(new_len);

        while self.total_bytes > max_file_bytes && self.chunks.len() > 1 {
            // Evict the lowest-offset chunk behind the cursor if possible.
            let drop_key = self
                .chunks
                .keys()
                .copied()
                .find(|&k| k != offset)
                .unwrap_or(offset);
            if let Some(removed) = self.chunks.remove(&drop_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            } else {
                break;
            }
        }
    }

    fn clear_chunks(&mut self) {
        self.chunks.clear();
        self.total_bytes = 0;
        self.eof_offset = None;
    }

    fn has_chunk_covering(&self, offset: u64) -> bool {
        if let Some(eof) = self.eof_offset {
            if offset >= eof {
                return true;
            }
        }
        self.chunks
            .range(..=offset)
            .next_back()
            .is_some_and(|(&start, data)| offset < start.saturating_add(data.len() as u64))
    }
}

struct ReadCacheState {
    chunk_size: usize,
    max_file_bytes: usize,
    max_total_bytes: usize,
    seq_counter: u64,
    global_epoch: u64,
    path_epochs: HashMap<String, u64>,
    prefetch_seq: u64,
    total_bytes: usize,
    files: HashMap<String, FileReadCache>,
    open_read_handles: HashMap<String, SftpHandle>,
    inflight_prefetch: HashMap<(String, u64), u64>,
}

impl ReadCacheState {
    fn new(chunk_size: usize, max_file_bytes: usize, max_total_bytes: usize) -> Self {
        Self {
            chunk_size: chunk_size.max(4096),
            max_file_bytes: max_file_bytes.max(chunk_size.max(4096)),
            max_total_bytes: max_total_bytes.max(max_file_bytes.max(4096)),
            seq_counter: 0,
            global_epoch: 0,
            path_epochs: HashMap::new(),
            prefetch_seq: 0,
            total_bytes: 0,
            files: HashMap::new(),
            open_read_handles: HashMap::new(),
            inflight_prefetch: HashMap::new(),
        }
    }

    fn path_generation(&self, path: &str) -> (u64, u64) {
        (
            self.global_epoch,
            self.path_epochs.get(path).copied().unwrap_or(0),
        )
    }

    fn bump_path_epoch(&mut self, path: &str) {
        let entry = self.path_epochs.entry(path.to_string()).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    fn next_prefetch_id(&mut self) -> u64 {
        self.prefetch_seq = self.prefetch_seq.wrapping_add(1);
        self.prefetch_seq
    }

    fn enforce_global_cap(&mut self, protect_path: &str) {
        while self.total_bytes > self.max_total_bytes {
            let victim = self
                .files
                .iter()
                .filter(|(p, c)| p.as_str() != protect_path && c.total_bytes > 0)
                .min_by_key(|(_, c)| c.access_seq)
                .map(|(p, _)| p.clone());
            let Some(victim_path) = victim else {
                break;
            };
            if let Some(entry) = self.files.get_mut(&victim_path) {
                self.total_bytes = self.total_bytes.saturating_sub(entry.total_bytes);
                entry.clear_chunks();
            }
        }
    }
}

/// Manages sequential read-ahead buffering (256 KiB chunks) and random-access `read_at`
/// over a `RawSftpSession`.
pub struct ReadAheadBuffer {
    state: Arc<Mutex<ReadCacheState>>,
}

impl ReadAheadBuffer {
    pub fn new(chunk_size: usize, max_file_bytes: usize, max_total_bytes: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(ReadCacheState::new(
                chunk_size,
                max_file_bytes,
                max_total_bytes,
            ))),
        }
    }

    /// Reads `len` bytes at `offset` from `path`, leveraging 256 KiB sequential read-ahead
    /// while keeping arbitrary random-access reads exact without over-reading.
    pub async fn read_at(
        &self,
        sftp: &Arc<RawSftpSession>,
        path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let req_len = len as usize;
        let chunk_size: usize;
        let max_file_bytes: usize;
        let is_sequential;
        let expected_gen: (u64, u64);
        let mut next_prefetch: Option<(u64, u64)> = None;

        {
            let mut guard = self.state.lock().await;
            chunk_size = guard.chunk_size;
            max_file_bytes = guard.max_file_bytes;
            guard.seq_counter = guard.seq_counter.wrapping_add(1);
            let seq = guard.seq_counter;
            expected_gen = guard.path_generation(path);

            let file_cache = guard.files.entry(path.to_string()).or_default();
            file_cache.access_seq = seq;

            if file_cache.eof_offset.is_some_and(|eof| offset >= eof) {
                file_cache.last_end = Some(offset);
                return Ok(Vec::new());
            }

            if let Some(hit) = file_cache.read_from_chunks(offset, req_len) {
                let end = offset.saturating_add(hit.len() as u64);
                file_cache.last_end = Some(end);

                // If we're serving sequentially from cache and the next chunk isn't cached yet, prefetch it.
                if hit.len() == req_len
                    && file_cache.eof_offset.is_none()
                    && !file_cache.has_chunk_covering(end)
                {
                    let aligned_next = end;
                    if !guard
                        .inflight_prefetch
                        .contains_key(&(path.to_string(), aligned_next))
                    {
                        let pf_id = guard.next_prefetch_id();
                        guard
                            .inflight_prefetch
                            .insert((path.to_string(), aligned_next), pf_id);
                        next_prefetch = Some((aligned_next, pf_id));
                    }
                }
                drop(guard);
                if let Some((pf_off, pf_id)) = next_prefetch {
                    self.spawn_prefetch(
                        sftp.clone(),
                        path.to_string(),
                        pf_off,
                        chunk_size,
                        expected_gen,
                        pf_id,
                    );
                }
                return Ok(hit);
            }

            // Cache miss. Determine sequential vs random access.
            is_sequential = file_cache.last_end == Some(offset)
                || (offset == 0 && req_len <= chunk_size);
            if !is_sequential {
                // Random-access jump: discard stale sequential prefetch window so we don't serve old data or waste RAM.
                let freed = file_cache.total_bytes;
                file_cache.clear_chunks();
                guard.total_bytes = guard.total_bytes.saturating_sub(freed);
            }
        }

        let (handle, ephemeral_handle) = self
            .get_or_open_read_handle(sftp, path, expected_gen)
            .await?;

        if is_sequential {
            // Fetch in chunk_size (256 KiB) chunks.
            let mut out = Vec::with_capacity(req_len);
            let mut cur_offset = offset;
            let mut hit_eof = false;

            while out.len() < req_len {
                let remaining = req_len - out.len();
                let fetch_len = remaining.max(chunk_size);
                let (chunk_data, reached_eof) =
                    match sftp_read_up_to(sftp, &handle, cur_offset, fetch_len).await {
                        Ok(res) => res,
                        Err(err) => {
                            if ephemeral_handle {
                                let _ = sftp.close(handle).await;
                            } else {
                                self.drop_open_handle(sftp, path).await;
                            }
                            return Err(err);
                        }
                    };

                let got = chunk_data.len();
                let take = got.min(remaining);
                out.extend_from_slice(&chunk_data[..take]);

                {
                    let mut guard = self.state.lock().await;
                    if guard.path_generation(path) == expected_gen {
                        let prev_file_bytes = guard
                            .files
                            .get(path)
                            .map(|f| f.total_bytes)
                            .unwrap_or(0);
                        let entry = guard.files.entry(path.to_string()).or_default();
                        if reached_eof {
                            entry.eof_offset = Some(cur_offset.saturating_add(got as u64));
                        }
                        entry.insert_chunk(cur_offset, chunk_data, max_file_bytes);
                        let new_file_bytes = entry.total_bytes;
                        guard.total_bytes = guard
                            .total_bytes
                            .saturating_sub(prev_file_bytes)
                            .saturating_add(new_file_bytes);
                        guard.enforce_global_cap(path);
                    }
                }

                if reached_eof || got == 0 {
                    hit_eof = true;
                    break;
                }
                cur_offset = cur_offset.saturating_add(got as u64);
            }

            let end = offset.saturating_add(out.len() as u64);
            let mut prefetch_req: Option<(u64, u64)> = None;
            {
                let mut guard = self.state.lock().await;
                if guard.path_generation(path) == expected_gen {
                    let can_prefetch = !hit_eof
                        && guard
                            .files
                            .get(path)
                            .is_some_and(|f| f.eof_offset.is_none() && !f.has_chunk_covering(end));
                    if can_prefetch
                        && !guard
                            .inflight_prefetch
                            .contains_key(&(path.to_string(), end))
                    {
                        let pf_id = guard.next_prefetch_id();
                        guard
                            .inflight_prefetch
                            .insert((path.to_string(), end), pf_id);
                        prefetch_req = Some((end, pf_id));
                    }
                    if let Some(entry) = guard.files.get_mut(path) {
                        entry.last_end = Some(end);
                    }
                }
            }
            if ephemeral_handle {
                let _ = sftp.close(handle).await;
            }
            if let Some((pf_off, pf_id)) = prefetch_req {
                self.spawn_prefetch(
                    sftp.clone(),
                    path.to_string(),
                    pf_off,
                    chunk_size,
                    expected_gen,
                    pf_id,
                );
            }

            Ok(out)
        } else {
            // Exact random-access read without over-reading.
            let (data, reached_eof) = match sftp_read_up_to(sftp, &handle, offset, req_len).await {
                Ok(res) => res,
                Err(err) => {
                    if ephemeral_handle {
                        let _ = sftp.close(handle).await;
                    } else {
                        self.drop_open_handle(sftp, path).await;
                    }
                    return Err(err);
                }
            };
            let end = offset.saturating_add(data.len() as u64);
            {
                let mut guard = self.state.lock().await;
                if guard.path_generation(path) == expected_gen {
                    let entry = guard.files.entry(path.to_string()).or_default();
                    entry.last_end = Some(end);
                    if reached_eof {
                        entry.eof_offset = Some(end);
                    }
                }
            }
            if ephemeral_handle {
                let _ = sftp.close(handle).await;
            }
            Ok(data)
        }
    }

    fn spawn_prefetch(
        &self,
        sftp: Arc<RawSftpSession>,
        path: String,
        offset: u64,
        chunk_size: usize,
        expected_gen: (u64, u64),
        prefetch_id: u64,
    ) {
        let state = self.state.clone();
        tokio::spawn(async move {
            let cached_or_stale = {
                let mut guard = state.lock().await;
                if guard.path_generation(&path) != expected_gen {
                    if guard.inflight_prefetch.get(&(path.clone(), offset)) == Some(&prefetch_id) {
                        guard.inflight_prefetch.remove(&(path.clone(), offset));
                    }
                    return;
                }
                guard.open_read_handles.get(&path).cloned()
            };

            let (handle, opened_here) = match cached_or_stale {
                Some(h) => (h, false),
                None => match sftp
                    .open(
                        path.clone(),
                        OpenFlags::READ,
                        russh_sftp::protocol::FileAttributes::empty(),
                    )
                    .await
                {
                    Ok(opened) => {
                        let mut close_handle = None;
                        let selected = {
                            let mut guard = state.lock().await;
                            if guard.path_generation(&path) != expected_gen {
                                if guard.inflight_prefetch.get(&(path.clone(), offset))
                                    == Some(&prefetch_id)
                                {
                                    guard.inflight_prefetch.remove(&(path.clone(), offset));
                                }
                                close_handle = Some(opened.handle);
                                None
                            } else {
                                if let Some(existing) = guard.open_read_handles.get(&path).cloned() {
                                    close_handle = Some(opened.handle);
                                    Some(existing)
                                } else {
                                    guard
                                        .open_read_handles
                                        .insert(path.clone(), opened.handle.clone());
                                    Some(opened.handle)
                                }
                            }
                        };
                        if let Some(h) = close_handle {
                            let _ = sftp.close(h).await;
                        }
                        match selected {
                            Some(h) => (h, true),
                            None => return,
                        }
                    }
                    Err(_) => {
                        let mut guard = state.lock().await;
                        if guard.inflight_prefetch.get(&(path.clone(), offset))
                            == Some(&prefetch_id)
                        {
                            guard.inflight_prefetch.remove(&(path, offset));
                        }
                        return;
                    }
                },
            };

            let read_res = sftp_read_up_to(&sftp, &handle, offset, chunk_size).await;
            let _ = opened_here;
            match read_res {
                Ok((data, reached_eof)) => {
                    let mut guard = state.lock().await;
                    if guard.inflight_prefetch.get(&(path.clone(), offset)) == Some(&prefetch_id) {
                        guard.inflight_prefetch.remove(&(path.clone(), offset));
                    }
                    if guard.path_generation(&path) != expected_gen {
                        // Cache was invalidated while prefetch was in flight; discard stale bytes.
                        return;
                    }
                    let max_file_bytes = guard.max_file_bytes;
                    let prev_file_bytes = guard
                        .files
                        .get(&path)
                        .map(|f| f.total_bytes)
                        .unwrap_or(0);
                    let got = data.len();
                    let entry = guard.files.entry(path.clone()).or_default();
                    if reached_eof {
                        entry.eof_offset = Some(offset.saturating_add(got as u64));
                    }
                    entry.insert_chunk(offset, data, max_file_bytes);
                    let new_file_bytes = entry.total_bytes;
                    guard.total_bytes = guard
                        .total_bytes
                        .saturating_sub(prev_file_bytes)
                        .saturating_add(new_file_bytes);
                    guard.enforce_global_cap(&path);
                }
                Err(_) => {
                    let mut guard = state.lock().await;
                    if guard.inflight_prefetch.get(&(path.clone(), offset)) == Some(&prefetch_id) {
                        guard.inflight_prefetch.remove(&(path, offset));
                    }
                }
            }
        });
    }

    async fn get_or_open_read_handle(
        &self,
        sftp: &RawSftpSession,
        path: &str,
        expected_gen: (u64, u64),
    ) -> Result<(SftpHandle, bool)> {
        {
            let guard = self.state.lock().await;
            if guard.path_generation(path) == expected_gen {
                if let Some(h) = guard.open_read_handles.get(path) {
                    return Ok((h.clone(), false));
                }
            }
        }
        let opened = sftp
            .open(
                path,
                OpenFlags::READ,
                russh_sftp::protocol::FileAttributes::empty(),
            )
            .await
            .map_err(map_sftp_error)?;

        let (selected, ephemeral, evicted) = {
            let mut guard = self.state.lock().await;
            if guard.path_generation(path) != expected_gen {
                // Invalidated concurrently while opening; use once without poisoning handle cache.
                return Ok((opened.handle, true));
            }
            if let Some(existing) = guard.open_read_handles.get(path).cloned() {
                (existing, false, Some(opened.handle))
            } else {
                let mut evict = None;
                // Keep handle cache bounded so we never exhaust server open handles.
                if guard.open_read_handles.len() >= 32 {
                    if let Some(old_key) = guard.open_read_handles.keys().next().cloned() {
                        evict = guard.open_read_handles.remove(&old_key);
                    }
                }
                guard
                    .open_read_handles
                    .insert(path.to_string(), opened.handle.clone());
                (opened.handle, false, evict)
            }
        };
        if let Some(old_h) = evicted {
            let _ = sftp.close(old_h).await;
        }
        Ok((selected, ephemeral))
    }

    async fn drop_open_handle(&self, sftp: &RawSftpSession, path: &str) {
        let handle = {
            let mut guard = self.state.lock().await;
            guard.open_read_handles.remove(path)
        };
        if let Some(h) = handle {
            let _ = sftp.close(h).await;
        }
    }

    /// Invalidates cached read-ahead data and closes any cached read handle for `path`.
    pub async fn invalidate_path(&self, sftp: Option<&RawSftpSession>, path: &str) {
        let handle = {
            let mut guard = self.state.lock().await;
            guard.bump_path_epoch(path);
            if let Some(removed) = guard.files.remove(path) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.total_bytes);
            }
            guard.inflight_prefetch.retain(|(p, _), _| p != path);
            guard.open_read_handles.remove(path)
        };
        if let (Some(sess), Some(h)) = (sftp, handle) {
            let _ = sess.close(h).await;
        }
    }

    /// Invalidates cached read-ahead data and open read handles for `path` and any descendants.
    pub async fn invalidate_subtree(&self, sftp: Option<&RawSftpSession>, path: &str) {
        let prefix = if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        };
        let handles_to_close: Vec<SftpHandle> = {
            let mut guard = self.state.lock().await;
            // Bump global epoch so every descendant/rename path epoch is strictly newer.
            guard.global_epoch = guard.global_epoch.wrapping_add(1);
            let keys: Vec<String> = guard
                .files
                .keys()
                .filter(|k| k.as_str() == path || k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in keys {
                if let Some(removed) = guard.files.remove(&k) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.total_bytes);
                }
            }
            guard
                .path_epochs
                .retain(|k, _| !(k.as_str() == path || k.starts_with(&prefix)));
            guard
                .inflight_prefetch
                .retain(|(k, _), _| !(k.as_str() == path || k.starts_with(&prefix)));
            let h_keys: Vec<String> = guard
                .open_read_handles
                .keys()
                .filter(|k| k.as_str() == path || k.starts_with(&prefix))
                .cloned()
                .collect();
            h_keys
                .into_iter()
                .filter_map(|k| guard.open_read_handles.remove(&k))
                .collect()
        };
        if let Some(sess) = sftp {
            for h in handles_to_close {
                let _ = sess.close(h).await;
            }
        }
    }

    /// Clears all buffered data and cached open handles (e.g., on disconnect or `SharesUpdated`).
    pub async fn invalidate_all(&self) {
        let mut guard = self.state.lock().await;
        guard.global_epoch = guard.global_epoch.wrapping_add(1);
        guard.path_epochs.clear();
        guard.files.clear();
        guard.open_read_handles.clear();
        guard.inflight_prefetch.clear();
        guard.total_bytes = 0;
    }
}

async fn sftp_read_up_to(
    sftp: &RawSftpSession,
    handle: &SftpHandle,
    start_offset: u64,
    desired_len: usize,
) -> Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(desired_len.min(DEFAULT_READ_AHEAD_CHUNK_SIZE));
    let mut cur_offset = start_offset;
    let mut hit_eof = false;

    while buf.len() < desired_len {
        let ask = (desired_len - buf.len()).min(u32::MAX as usize) as u32;
        match sftp.read(handle.clone(), cur_offset, ask).await {
            Ok(data) => {
                if data.data.is_empty() {
                    hit_eof = true;
                    break;
                }
                cur_offset = cur_offset.saturating_add(data.data.len() as u64);
                buf.extend_from_slice(&data.data);
            }
            Err(russh_sftp::client::error::Error::Status(st))
                if st.status_code == StatusCode::Eof =>
            {
                hit_eof = true;
                break;
            }
            Err(err) => return Err(map_sftp_error(err)),
        }
    }

    Ok((buf, hit_eof))
}
