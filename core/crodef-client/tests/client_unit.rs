use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use crodef_client::{
    ClientEvent, ConnectionState, CrodefClientConfig, CrodefSftpClient, ReadAheadBuffer,
    DEFAULT_MAX_FILE_CACHE_BYTES, DEFAULT_MAX_TOTAL_CACHE_BYTES, DEFAULT_READ_AHEAD_CHUNK_SIZE,
};
use crodef_crypto::{DeviceIdentity, FileTrustStore};
use crodef_protocol::{CrodefServer, CrodefServerConfig, CrodefServerHandle};
use crodef_types::{
    AccessLevel, CrodefError, DeviceId, OsType, RemoteFsClient, RemoteShareInfo, Result,
    ShareBackend, ShareId, SharedFolder, TrustStoreBackend, TrustedDevice, VfsDirEntry,
    VfsMetadata, VfsRouter,
};
use crodef_vfs::{ShareRegistry, VirtualFs};
use tempfile::TempDir;

#[derive(Default)]
struct VfsCounters {
    stat: AtomicUsize,
    readdir: AtomicUsize,
    read_at: AtomicUsize,
    write_at: AtomicUsize,
    create_file: AtomicUsize,
    mkdir: AtomicUsize,
    remove_file: AtomicUsize,
    remove_dir: AtomicUsize,
    rename: AtomicUsize,
    truncate: AtomicUsize,
}

struct CountingVfsRouter {
    inner: Arc<VirtualFs>,
    counts: Arc<VfsCounters>,
}

impl CountingVfsRouter {
    fn new(inner: Arc<VirtualFs>) -> Self {
        Self {
            inner,
            counts: Arc::new(VfsCounters::default()),
        }
    }
}

#[async_trait]
impl VfsRouter for CountingVfsRouter {
    async fn list_shares(&self, peer: &DeviceId) -> Result<Vec<RemoteShareInfo>> {
        self.inner.list_shares(peer).await
    }

    async fn access_for(&self, peer: &DeviceId, virtual_path: &str) -> Result<AccessLevel> {
        self.inner.access_for(peer, virtual_path).await
    }

    async fn stat(&self, peer: &DeviceId, virtual_path: &str) -> Result<VfsMetadata> {
        self.counts.stat.fetch_add(1, Ordering::SeqCst);
        self.inner.stat(peer, virtual_path).await
    }

    async fn readdir(&self, peer: &DeviceId, virtual_path: &str) -> Result<Vec<VfsDirEntry>> {
        self.counts.readdir.fetch_add(1, Ordering::SeqCst);
        self.inner.readdir(peer, virtual_path).await
    }

    async fn read_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>> {
        self.counts.read_at.fetch_add(1, Ordering::SeqCst);
        self.inner.read_at(peer, virtual_path, offset, len).await
    }

    async fn write_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u32> {
        self.counts.write_at.fetch_add(1, Ordering::SeqCst);
        self.inner.write_at(peer, virtual_path, offset, data).await
    }

    async fn create_file(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        permissions: u32,
        truncate: bool,
    ) -> Result<()> {
        self.counts.create_file.fetch_add(1, Ordering::SeqCst);
        self.inner
            .create_file(peer, virtual_path, permissions, truncate)
            .await
    }

    async fn mkdir(&self, peer: &DeviceId, virtual_path: &str, permissions: u32) -> Result<()> {
        self.counts.mkdir.fetch_add(1, Ordering::SeqCst);
        self.inner.mkdir(peer, virtual_path, permissions).await
    }

    async fn remove_file(&self, peer: &DeviceId, virtual_path: &str) -> Result<()> {
        self.counts.remove_file.fetch_add(1, Ordering::SeqCst);
        self.inner.remove_file(peer, virtual_path).await
    }

    async fn remove_dir(&self, peer: &DeviceId, virtual_path: &str) -> Result<()> {
        self.counts.remove_dir.fetch_add(1, Ordering::SeqCst);
        self.inner.remove_dir(peer, virtual_path).await
    }

    async fn rename(&self, peer: &DeviceId, old_path: &str, new_path: &str) -> Result<()> {
        self.counts.rename.fetch_add(1, Ordering::SeqCst);
        self.inner.rename(peer, old_path, new_path).await
    }

    async fn truncate(&self, peer: &DeviceId, virtual_path: &str, size: u64) -> Result<()> {
        self.counts.truncate.fetch_add(1, Ordering::SeqCst);
        self.inner.truncate(peer, virtual_path, size).await
    }
}

fn trusted_from_identity(id: &DeviceIdentity, name: &str, os: OsType) -> TrustedDevice {
    TrustedDevice {
        id: id.device_id().clone(),
        name: name.to_string(),
        os,
        ed25519_pubkey: id.public_key_bytes(),
        fingerprint: id.fingerprint().to_string(),
        paired_at_unix: 1000,
        last_seen_unix: Some(1000),
        last_addrs: vec![],
        default_access: AccessLevel::ReadWrite,
        revoked: false,
    }
}

struct TestRig {
    _dir: TempDir,
    server_id: DeviceIdentity,
    client_id: DeviceIdentity,
    server_trust: Arc<FileTrustStore>,
    client_trust: Arc<FileTrustStore>,
    registry: Arc<ShareRegistry>,
    counting_vfs: Arc<CountingVfsRouter>,
    share_dir: std::path::PathBuf,
    server: CrodefServerHandle,
    addr: SocketAddr,
}

async fn setup_rig() -> TestRig {
    let dir = TempDir::new().unwrap();
    let share_dir = dir.path().join("docs");
    std::fs::create_dir_all(&share_dir).unwrap();
    std::fs::write(share_dir.join("a.txt"), b"hello crodef").unwrap();
    std::fs::create_dir_all(share_dir.join("sub")).unwrap();

    let server_id = DeviceIdentity::generate();
    let client_id = DeviceIdentity::generate();

    let server_trust = Arc::new(FileTrustStore::open(dir.path().join("server_trust.json")).unwrap());
    let client_trust = Arc::new(FileTrustStore::open(dir.path().join("client_trust.json")).unwrap());

    server_trust
        .upsert_device(trusted_from_identity(&client_id, "ClientNode", OsType::Linux))
        .await
        .unwrap();
    client_trust
        .upsert_device(trusted_from_identity(&server_id, "ServerNode", OsType::Linux))
        .await
        .unwrap();

    let registry = Arc::new(ShareRegistry::in_memory());
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-docs"),
            name: "docs".to_string(),
            backend: ShareBackend::PosixPath(share_dir.clone()),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();

    let vfs = Arc::new(VirtualFs::with_trust_store(
        registry.clone(),
        server_trust.clone(),
    ));
    let counting_vfs = Arc::new(CountingVfsRouter::new(vfs));

    let cfg = CrodefServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "ServerNode",
        OsType::Linux,
        *server_id.seed_bytes(),
        server_trust.clone(),
        counting_vfs.clone(),
    );
    let server = CrodefServer::start(cfg).await.unwrap();
    let addr = server.local_addr();

    TestRig {
        _dir: dir,
        server_id,
        client_id,
        server_trust,
        client_trust,
        registry,
        counting_vfs,
        share_dir,
        server,
        addr,
    }
}

#[tokio::test]
async fn host_key_pinning_rejects_mismatch_untrusted_and_revoked() {
    let rig = setup_rig().await;

    // 1. Mismatched server public key -> HostKeyMismatch
    let dir2 = TempDir::new().unwrap();
    let wrong_trust = Arc::new(FileTrustStore::open(dir2.path().join("wrong.json")).unwrap());
    let impostor_key = DeviceIdentity::generate();
    let mut bad_pinned = trusted_from_identity(&rig.server_id, "ImpostorPin", OsType::Linux);
    bad_pinned.ed25519_pubkey = impostor_key.public_key_bytes();
    wrong_trust.upsert_device(bad_pinned).await.unwrap();

    let cfg_mismatch = CrodefClientConfig::from_identity(
        rig.server_id.device_id().clone(),
        vec![rig.addr],
        &rig.client_id,
        wrong_trust.clone(),
    );
    let err = CrodefSftpClient::connect(cfg_mismatch).await.unwrap_err();
    assert!(
        matches!(err, CrodefError::HostKeyMismatch { .. }),
        "expected HostKeyMismatch, got {err:?}"
    );

    // 2. Untrusted server (absent from client trust store) -> UntrustedPeer
    let empty_trust = Arc::new(FileTrustStore::open(dir2.path().join("empty.json")).unwrap());
    let cfg_untrusted = CrodefClientConfig::from_identity(
        rig.server_id.device_id().clone(),
        vec![rig.addr],
        &rig.client_id,
        empty_trust,
    );
    let err = CrodefSftpClient::connect(cfg_untrusted).await.unwrap_err();
    assert!(
        matches!(err, CrodefError::UntrustedPeer(_)),
        "expected UntrustedPeer, got {err:?}"
    );

    // 3. Revoked server in client trust store -> UntrustedPeer
    let revoked_trust = Arc::new(FileTrustStore::open(dir2.path().join("revoked.json")).unwrap());
    let mut revoked_dev = trusted_from_identity(&rig.server_id, "ServerNode", OsType::Linux);
    revoked_dev.revoked = true;
    revoked_trust.upsert_device(revoked_dev).await.unwrap();

    let cfg_revoked = CrodefClientConfig::from_identity(
        rig.server_id.device_id().clone(),
        vec![rig.addr],
        &rig.client_id,
        revoked_trust,
    );
    let err = CrodefSftpClient::connect(cfg_revoked).await.unwrap_err();
    assert!(
        matches!(err, CrodefError::UntrustedPeer(_)),
        "expected UntrustedPeer on revoked peer, got {err:?}"
    );

    rig.server.shutdown();
}

#[tokio::test]
async fn metadata_cache_ttl_local_mutation_and_shares_updated_invalidation() {
    let rig = setup_rig().await;

    let mut cfg = CrodefClientConfig::from_identity(
        rig.server_id.device_id().clone(),
        vec![rig.addr],
        &rig.client_id,
        rig.client_trust.clone(),
    );
    cfg.cache_ttl = Duration::from_millis(160);
    cfg.negative_cache_ttl = Duration::from_millis(160);
    cfg.heartbeat_interval = Duration::from_secs(60);

    let client = CrodefSftpClient::connect(cfg).await.unwrap();
    let mut events = client.subscribe_events();

    // Stat caching (hit on 2nd call)
    let m1 = client.stat("/docs/a.txt").await.unwrap();
    assert_eq!(m1.size, 12);
    let before = rig.counting_vfs.counts.stat.load(Ordering::SeqCst);
    let m2 = client.stat("/docs/a.txt").await.unwrap();
    assert_eq!(m2.size, 12);
    assert_eq!(
        rig.counting_vfs.counts.stat.load(Ordering::SeqCst),
        before,
        "2nd stat within TTL must be served from cache"
    );

    // Negative stat cache hit
    assert!(matches!(
        client.stat("/docs/missing.txt").await,
        Err(CrodefError::NotFound(_))
    ));
    let neg_before = rig.counting_vfs.counts.stat.load(Ordering::SeqCst);
    assert!(matches!(
        client.stat("/docs/missing.txt").await,
        Err(CrodefError::NotFound(_))
    ));
    assert_eq!(
        rig.counting_vfs.counts.stat.load(Ordering::SeqCst),
        neg_before,
        "2nd missing stat within negative TTL must be served from negative cache"
    );

    // Wait past TTL -> hits server again
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ttl_before = rig.counting_vfs.counts.stat.load(Ordering::SeqCst);
    let _ = client.stat("/docs/a.txt").await.unwrap();
    assert_eq!(
        rig.counting_vfs.counts.stat.load(Ordering::SeqCst),
        ttl_before + 1
    );

    // Readdir caching + immediate create invalidation (without sleeping)
    let entries1 = client.readdir("/docs").await.unwrap();
    assert!(entries1.iter().any(|e| e.name == "a.txt"));
    let rd_before = rig.counting_vfs.counts.readdir.load(Ordering::SeqCst);
    let _ = client.readdir("/docs").await.unwrap();
    assert_eq!(
        rig.counting_vfs.counts.readdir.load(Ordering::SeqCst),
        rd_before
    );

    // create + write_at + rename + truncate + unlink + mkdir + rmdir invalidate caches immediately
    client.create("/docs/b.txt", 0o644, true).await.unwrap();
    let entries2 = client.readdir("/docs").await.unwrap();
    assert!(entries2.iter().any(|e| e.name == "b.txt"));

    client.write_at("/docs/b.txt", 0, b"0123456789").await.unwrap();
    assert_eq!(client.stat("/docs/b.txt").await.unwrap().size, 10);

    client.truncate("/docs/b.txt", 4).await.unwrap();
    assert_eq!(client.stat("/docs/b.txt").await.unwrap().size, 4);

    client
        .rename("/docs/b.txt", "/docs/c.txt")
        .await
        .unwrap();
    assert!(matches!(
        client.stat("/docs/b.txt").await,
        Err(CrodefError::NotFound(_))
    ));
    assert_eq!(client.stat("/docs/c.txt").await.unwrap().size, 4);

    client.unlink("/docs/c.txt").await.unwrap();
    assert!(matches!(
        client.stat("/docs/c.txt").await,
        Err(CrodefError::NotFound(_))
    ));

    client.mkdir("/docs/newdir", 0o755).await.unwrap();
    assert!(client.readdir("/docs").await.unwrap().iter().any(|e| e.name == "newdir"));
    client.rmdir("/docs/newdir").await.unwrap();
    assert!(!client.readdir("/docs").await.unwrap().iter().any(|e| e.name == "newdir"));

    // SharesUpdated push notification invalidates metadata cache immediately
    // Populate cache right now with a long TTL or quick check before expiry:
    let _ = client.stat("/docs/a.txt").await.unwrap();
    let stat_cached_before_push = rig.counting_vfs.counts.stat.load(Ordering::SeqCst);

    let extra_dir = rig._dir.path().join("extra");
    std::fs::create_dir_all(&extra_dir).unwrap();
    rig.registry
        .add_share(SharedFolder {
            id: ShareId::new("share-extra"),
            name: "extra".to_string(),
            backend: ShareBackend::PosixPath(extra_dir),
            default_access: AccessLevel::ReadOnly,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();

    rig.server
        .notify_shares_updated(rig.client_id.device_id())
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Ok(ClientEvent::SharesUpdated(shares))) => {
                assert!(shares.iter().any(|s| s.name == "extra"));
                break;
            }
            Ok(Ok(_)) => continue,
            other => panic!("did not receive SharesUpdated event: {other:?}"),
        }
    }

    // Even if we had cached stat, SharesUpdated cleared cache, so next stat hits server!
    let _ = client.stat("/docs/a.txt").await.unwrap();
    assert_eq!(
        rig.counting_vfs.counts.stat.load(Ordering::SeqCst),
        stat_cached_before_push + 1
    );

    client.close().await;
    rig.server.shutdown();
}

#[tokio::test]
async fn sequential_read_ahead_random_access_and_write_invalidation() {
    let rig = setup_rig().await;

    // 700 KiB deterministic payload (> 2 x 256 KiB chunks)
    let file_size = 700 * 1024usize;
    let payload: Vec<u8> = (0..file_size)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
        .collect();
    std::fs::write(rig.share_dir.join("big.bin"), &payload).unwrap();

    let mut cfg = CrodefClientConfig::from_identity(
        rig.server_id.device_id().clone(),
        vec![rig.addr],
        &rig.client_id,
        rig.client_trust.clone(),
    );
    cfg.heartbeat_interval = Duration::from_secs(60);
    assert_eq!(cfg.read_ahead_chunk_size, DEFAULT_READ_AHEAD_CHUNK_SIZE);

    let client = CrodefSftpClient::connect(cfg).await.unwrap();

    // Sequential 32 KiB reads from start to EOF
    let mut reconstructed = Vec::with_capacity(file_size);
    let mut offset = 0u64;
    let step = 32 * 1024u32;
    loop {
        let chunk = client.read_at("/docs/big.bin", offset, step).await.unwrap();
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        reconstructed.extend_from_slice(&chunk);
    }
    assert_eq!(reconstructed.len(), payload.len());
    assert_eq!(reconstructed, payload);

    // With 256 KiB read-ahead, 23 sequential 32 KiB reads must coalesce into far fewer server reads!
    let seq_reads = rig.counting_vfs.counts.read_at.load(Ordering::SeqCst);
    assert!(
        seq_reads <= 8,
        "expected read-ahead chunking (<= 8 server reads for 700 KiB), got {seq_reads}"
    );

    // Arbitrary random-access reads including chunk-boundary spanning, short tail, zero-length, past-EOF
    assert!(client.read_at("/docs/big.bin", 123, 0).await.unwrap().is_empty());
    assert!(client
        .read_at("/docs/big.bin", file_size as u64 + 100, 64)
        .await
        .unwrap()
        .is_empty());

    let span_off = (256 * 1024 - 17) as u64;
    let span_len = 512u32;
    let got_span = client
        .read_at("/docs/big.bin", span_off, span_len)
        .await
        .unwrap();
    assert_eq!(
        got_span,
        payload[span_off as usize..span_off as usize + span_len as usize]
    );

    let tail_off = (file_size - 50) as u64;
    let got_tail = client.read_at("/docs/big.bin", tail_off, 500).await.unwrap();
    assert_eq!(got_tail, payload[tail_off as usize..]);

    // Write invalidates buffered read-ahead data so subsequent read sees new bytes immediately
    let patch_off = 1000u64;
    let patch = b"PATCHED_BYTES_1234";
    client.write_at("/docs/big.bin", patch_off, patch).await.unwrap();
    let read_back = client
        .read_at("/docs/big.bin", patch_off, patch.len() as u32)
        .await
        .unwrap();
    assert_eq!(read_back.as_slice(), patch);

    // statfs check
    let stfs = client.statfs("/docs").await.unwrap();
    assert!(stfs.block_size > 0);

    client.close().await;
    rig.server.shutdown();
}

#[tokio::test]
async fn ctrl_rpcs_and_heartbeat_auto_reconnect_with_updated_addr() {
    let rig = setup_rig().await;

    let mut cfg = CrodefClientConfig::from_identity(
        rig.server_id.device_id().clone(),
        vec![rig.addr],
        &rig.client_id,
        rig.client_trust.clone(),
    );
    cfg.heartbeat_interval = Duration::from_millis(120);
    cfg.heartbeat_timeout = Duration::from_millis(500);
    cfg.io_timeout = Duration::from_secs(2);

    let client = CrodefSftpClient::connect(cfg).await.unwrap();
    assert_eq!(client.state(), ConnectionState::Connected);

    let rtt = client.ping().await.unwrap();
    assert!(rtt < Duration::from_secs(2));

    let dev_info = client.device_info().await.unwrap();
    assert_eq!(dev_info.device_id, *rig.server_id.device_id());
    assert_eq!(dev_info.name, "ServerNode");
    assert_eq!(dev_info.os, OsType::Linux);

    let shares = client.list_shares().await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].name, "docs");
    assert_eq!(shares[0].access, AccessLevel::ReadWrite);

    let mut events = client.subscribe_events();

    // Shut down old server -> heartbeat / transport drop moves client to Reconnecting.
    rig.server.shutdown();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Ok(ClientEvent::StateChanged(ConnectionState::Reconnecting))) => break,
            Ok(Ok(_)) => continue,
            other => panic!("expected Reconnecting event after server stop, got {other:?}"),
        }
    }

    // Start new server on a fresh ephemeral port and update addrs.
    let new_cfg = CrodefServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "ServerNodeV2",
        OsType::Linux,
        *rig.server_id.seed_bytes(),
        rig.server_trust.clone(),
        rig.counting_vfs.clone(),
    );
    let new_server = CrodefServer::start(new_cfg).await.unwrap();
    let new_addr = new_server.local_addr();
    client.update_addrs(vec![new_addr]).await;

    // Wait for Connected state via auto-reconnect.
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
    if client.state() != ConnectionState::Connected {
        loop {
            match tokio::time::timeout_at(deadline2, events.recv()).await {
                Ok(Ok(ClientEvent::StateChanged(ConnectionState::Connected))) => break,
                Ok(Ok(_)) => continue,
                other => panic!("expected Connected event after update_addrs, got {other:?}"),
            }
        }
    }

    let info_v2 = client.device_info().await.unwrap();
    assert_eq!(info_v2.name, "ServerNodeV2");
    assert_eq!(client.read_at("/docs/a.txt", 0, 64).await.unwrap(), b"hello crodef");

    client.close().await;
    new_server.shutdown();
}

struct GatedReadVfs {
    inner: Arc<VirtualFs>,
    target_offset: Arc<std::sync::atomic::AtomicU64>,
    armed: Arc<AtomicBool>,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl VfsRouter for GatedReadVfs {
    async fn list_shares(&self, peer: &DeviceId) -> Result<Vec<RemoteShareInfo>> {
        self.inner.list_shares(peer).await
    }
    async fn access_for(&self, peer: &DeviceId, virtual_path: &str) -> Result<AccessLevel> {
        self.inner.access_for(peer, virtual_path).await
    }
    async fn stat(&self, peer: &DeviceId, virtual_path: &str) -> Result<VfsMetadata> {
        self.inner.stat(peer, virtual_path).await
    }
    async fn readdir(&self, peer: &DeviceId, virtual_path: &str) -> Result<Vec<VfsDirEntry>> {
        self.inner.readdir(peer, virtual_path).await
    }
    async fn read_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>> {
        let data = self.inner.read_at(peer, virtual_path, offset, len).await?;
        let gate_off = self.target_offset.load(Ordering::SeqCst);
        if virtual_path == "/docs/race.bin"
            && offset == gate_off
            && self.armed.swap(false, Ordering::SeqCst)
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        Ok(data)
    }
    async fn write_at(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u32> {
        self.inner.write_at(peer, virtual_path, offset, data).await
    }
    async fn create_file(
        &self,
        peer: &DeviceId,
        virtual_path: &str,
        permissions: u32,
        truncate: bool,
    ) -> Result<()> {
        self.inner
            .create_file(peer, virtual_path, permissions, truncate)
            .await
    }
    async fn mkdir(&self, peer: &DeviceId, virtual_path: &str, permissions: u32) -> Result<()> {
        self.inner.mkdir(peer, virtual_path, permissions).await
    }
    async fn remove_file(&self, peer: &DeviceId, virtual_path: &str) -> Result<()> {
        self.inner.remove_file(peer, virtual_path).await
    }
    async fn remove_dir(&self, peer: &DeviceId, virtual_path: &str) -> Result<()> {
        self.inner.remove_dir(peer, virtual_path).await
    }
    async fn rename(&self, peer: &DeviceId, old_path: &str, new_path: &str) -> Result<()> {
        self.inner.rename(peer, old_path, new_path).await
    }
    async fn truncate(&self, peer: &DeviceId, virtual_path: &str, size: u64) -> Result<()> {
        self.inner.truncate(peer, virtual_path, size).await
    }
}

#[tokio::test]
async fn inflight_prefetch_invalidated_before_completion_does_not_poison_cache() {
    let dir = TempDir::new().unwrap();
    let share_dir = dir.path().join("docs");
    std::fs::create_dir_all(&share_dir).unwrap();
    let file_path = share_dir.join("race.bin");
    std::fs::write(&file_path, vec![b'A'; 800 * 1024]).unwrap();

    let server_id = DeviceIdentity::generate();
    let client_id = DeviceIdentity::generate();
    let server_trust = Arc::new(FileTrustStore::open(dir.path().join("server_trust.json")).unwrap());
    let client_trust = Arc::new(FileTrustStore::open(dir.path().join("client_trust.json")).unwrap());
    server_trust
        .upsert_device(trusted_from_identity(&client_id, "ClientNode", OsType::Linux))
        .await
        .unwrap();
    client_trust
        .upsert_device(trusted_from_identity(&server_id, "ServerNode", OsType::Linux))
        .await
        .unwrap();

    let registry = Arc::new(ShareRegistry::in_memory());
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-docs"),
            name: "docs".to_string(),
            backend: ShareBackend::PosixPath(share_dir),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();

    let vfs = Arc::new(VirtualFs::with_trust_store(registry, server_trust.clone()));
    let target_offset = Arc::new(std::sync::atomic::AtomicU64::new(256 * 1024));
    let armed = Arc::new(AtomicBool::new(true));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let gated_vfs = Arc::new(GatedReadVfs {
        inner: vfs,
        target_offset: target_offset.clone(),
        armed: armed.clone(),
        entered: entered.clone(),
        release: release.clone(),
    });

    let cfg = CrodefServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "RaceServer",
        OsType::Linux,
        *server_id.seed_bytes(),
        server_trust,
        gated_vfs,
    );
    let server = CrodefServer::start(cfg).await.unwrap();

    let mut cli_cfg = CrodefClientConfig::from_identity(
        server_id.device_id().clone(),
        vec![server.local_addr()],
        &client_id,
        client_trust,
    );
    cli_cfg.heartbeat_interval = Duration::from_secs(60);
    let client = CrodefSftpClient::connect(cli_cfg).await.unwrap();
    let mut events = client.subscribe_events();

    // Part 1: Race against concurrent write_at -> invalidate_path
    let mut off = 0u64;
    let step = 32 * 1024u32;
    while off < 256 * 1024 {
        let got = client.read_at("/docs/race.bin", off, step).await.unwrap();
        assert_eq!(got.len(), step as usize);
        off += step as u64;
    }

    // Background prefetch for offset 256 KiB now holds stale 'A's and pauses at the gate.
    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("background prefetch did not enter target offset");

    let new_bytes = b"NEW_DATA_AFTER_WRITE";
    let client_for_write = client.clone();
    let write_task = tokio::spawn(async move {
        client_for_write
            .write_at("/docs/race.bin", 256 * 1024, new_bytes)
            .await
    });

    // Let write_at execute its pre-mutation invalidate_path while prefetch is still paused in flight.
    tokio::time::sleep(Duration::from_millis(40)).await;
    release.notify_one();

    write_task.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let observed = client
        .read_at("/docs/race.bin", 256 * 1024, new_bytes.len() as u32)
        .await
        .unwrap();
    assert_eq!(
        observed.as_slice(),
        new_bytes,
        "stale in-flight prefetch poisoned cache after write_at invalidation"
    );

    // Part 2: Race against SharesUpdated (independent crodef-ctrl channel) -> invalidate_all
    let target2 = (512 * 1024 + new_bytes.len()) as u64;
    target_offset.store(target2, Ordering::SeqCst);
    armed.store(true, Ordering::SeqCst);

    let mut off2 = (256 * 1024 + new_bytes.len()) as u64;
    while off2 < target2 {
        let ask = ((target2 - off2) as u32).min(step);
        let got = client.read_at("/docs/race.bin", off2, ask).await.unwrap();
        assert_eq!(got.len(), ask as usize);
        off2 += ask as u64;
    }

    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("second background prefetch at target2 did not enter gate");

    // Mutate file on server disk directly & push SharesUpdated (calling invalidate_all strictly before release).
    let disk_new = b"SHARES_UPDATED_BYTES";
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap();
        f.seek(SeekFrom::Start(target2)).unwrap();
        f.write_all(disk_new).unwrap();
    }
    server
        .notify_shares_updated(client_id.device_id())
        .await
        .unwrap();

    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match tokio::time::timeout_at(dl, events.recv()).await {
            Ok(Ok(ClientEvent::SharesUpdated(_))) => break,
            Ok(Ok(_)) => continue,
            other => panic!("did not receive SharesUpdated: {other:?}"),
        }
    }

    // Release stale target2 prefetch holding 'A's AFTER invalidate_all has completed.
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let observed2 = client
        .read_at("/docs/race.bin", target2, disk_new.len() as u32)
        .await
        .unwrap();
    assert_eq!(
        observed2.as_slice(),
        disk_new,
        "stale in-flight prefetch poisoned cache after SharesUpdated invalidate_all"
    );

    client.close().await;

    // Part 3: Direct ReadAheadBuffer test verifying invalidate_path completes strictly before stale prefetch finishes.
    struct AcceptServer;
    impl russh::client::Handler for AcceptServer {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> std::result::Result<bool, Self::Error> {
            Ok(true)
        }
    }
    let mut ssh = russh::client::connect(
        Arc::new(russh::client::Config::default()),
        server.local_addr(),
        AcceptServer,
    )
    .await
    .unwrap();
    let priv_key =
        crodef_protocol::russh_private_key_from_ed25519_seed(client_id.seed_bytes()).unwrap();
    let auth = ssh
        .authenticate_publickey(
            "crodef",
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(priv_key), None),
        )
        .await
        .unwrap();
    assert!(matches!(auth, russh::client::AuthResult::Success));
    let ch = ssh.channel_open_session().await.unwrap();
    ch.request_subsystem(true, "sftp").await.unwrap();
    let sftp_cfg = russh_sftp::client::Config {
        max_packet_len: 512 * 1024,
        max_concurrent_reads: 16,
        max_concurrent_writes: 16,
        max_write_packet_len: 256 * 1024,
        request_timeout_secs: 8,
    };
    let raw_sftp = Arc::new(russh_sftp::client::RawSftpSession::new_with_config(
        ch.into_stream(),
        sftp_cfg,
    ));
    raw_sftp.init().await.unwrap();

    target_offset.store(256 * 1024, Ordering::SeqCst);
    armed.store(true, Ordering::SeqCst);
    let rab = ReadAheadBuffer::new(
        DEFAULT_READ_AHEAD_CHUNK_SIZE,
        DEFAULT_MAX_FILE_CACHE_BYTES,
        DEFAULT_MAX_TOTAL_CACHE_BYTES,
    );

    let mut off3 = 0u64;
    while off3 < 256 * 1024 {
        let got = rab.read_at(&raw_sftp, "/docs/race.bin", off3, step).await.unwrap();
        assert_eq!(got.len(), step as usize);
        off3 += step as u64;
    }

    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("ReadAheadBuffer prefetch at 256 KiB did not enter gate");

    let direct_new = b"DIRECT_INVALIDATE_PATH_OK";
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap();
        f.seek(SeekFrom::Start(256 * 1024)).unwrap();
        f.write_all(direct_new).unwrap();
    }
    // Call invalidate_path BEFORE releasing stale prefetch!
    rab.invalidate_path(None, "/docs/race.bin").await;
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let observed3 = rab
        .read_at(&raw_sftp, "/docs/race.bin", 256 * 1024, direct_new.len() as u32)
        .await
        .unwrap();
    assert_eq!(
        observed3.as_slice(),
        direct_new,
        "stale ReadAheadBuffer prefetch poisoned cache after direct invalidate_path"
    );

    let _ = raw_sftp.close_session();
    server.shutdown();
}
