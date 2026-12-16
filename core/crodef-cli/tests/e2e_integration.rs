use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crodef_cli::commands::{run_cli, CatArgs, Cli, Command, InitArgs, LsArgs, MkdirArgs, PutArgs, RmArgs, StatusArgs};
use crodef_client::{CrodefClientConfig, CrodefSftpClient};
use crodef_crypto::{parse_pairing_uri_checked, DeviceIdentity, FileTrustStore};
use crodef_protocol::{
    CrodefServer, CrodefServerConfig, CrodefServerHandle, FnSasApprovalHandler, PairingClient,
    PairingIdentity, PairingServer, PairingWindowConfig, SasPrompt,
};
use crodef_types::{
    AccessLevel, CrodefError, OsType, RemoteFsClient, ShareBackend, ShareId, SharedFolder,
    TrustStoreBackend, TrustedDevice,
};
use crodef_vfs::{ShareRegistry, VirtualFs};
use russh::client::{self, AuthResult, Handler as RusshHandler};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::RawSftpSession;
use tempfile::TempDir;
use tokio::sync::Mutex;

struct TestPeer {
    _dir: TempDir,
    name: String,
    identity: DeviceIdentity,
    trust_store: Arc<FileTrustStore>,
    share_dir: PathBuf,
    server: CrodefServerHandle,
    sftp_addr: SocketAddr,
}

impl TestPeer {
    async fn spawn(name: &str, share_name: &str, default_access: AccessLevel) -> Self {
        let dir = TempDir::new().unwrap();
        let share_dir = dir.path().join("shared");
        std::fs::create_dir_all(&share_dir).unwrap();

        let identity = DeviceIdentity::generate();
        let trust_store =
            Arc::new(FileTrustStore::open(dir.path().join("trusted_devices.json")).unwrap());
        let registry =
            Arc::new(ShareRegistry::open(dir.path().join("shares.json")).unwrap());
        registry
            .add_share(SharedFolder {
                id: ShareId::new(format!("share-{share_name}")),
                name: share_name.to_string(),
                backend: ShareBackend::PosixPath(share_dir.clone()),
                default_access,
                per_device_access: BTreeMap::new(),
                enabled: true,
            })
            .await
            .unwrap();

        let vfs = Arc::new(VirtualFs::with_trust_store(
            registry.clone(),
            trust_store.clone(),
        ));
        let cfg = CrodefServerConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            name,
            OsType::Linux,
            *identity.seed_bytes(),
            trust_store.clone(),
            vfs,
        );
        let server = CrodefServer::start(cfg).await.unwrap();
        let sftp_addr = server.local_addr();

        Self {
            _dir: dir,
            name: name.to_string(),
            identity,
            trust_store,
            share_dir,
            server,
            sftp_addr,
        }
    }

    fn pairing_identity(&self) -> PairingIdentity {
        PairingIdentity::from_device_identity(
            &self.identity,
            &self.name,
            OsType::Linux,
            self.sftp_addr.port(),
        )
    }

    fn connect_client_to(&self, remote: &TestPeer) -> impl std::future::Future<Output = crodef_types::Result<CrodefSftpClient>> + '_ {
        let mut cfg = CrodefClientConfig::from_identity(
            remote.identity.device_id().clone(),
            vec![remote.sftp_addr],
            &self.identity,
            self.trust_store.clone(),
        );
        cfg.auto_reconnect = false;
        cfg.heartbeat_interval = Duration::from_secs(30);
        CrodefSftpClient::connect(cfg)
    }

    fn shutdown(&self) {
        self.server.shutdown();
    }
}

async fn pair_peers_qr(host: &TestPeer, client: &TestPeer) {
    let mut cfg = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.advertise_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    cfg.ttl = Duration::from_secs(30);

    let (mut handle, payload) =
        PairingServer::open_qr(host.pairing_identity(), host.trust_store.clone(), cfg)
            .await
            .unwrap();
    let uri = payload.to_uri();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let parsed = parse_pairing_uri_checked(&uri, now_unix).unwrap();

    let (client_res, server_outcome) = tokio::join!(
        PairingClient::pair_qr(client.pairing_identity(), client.trust_store.clone(), &parsed),
        handle.next_outcome()
    );
    client_res.unwrap();
    server_outcome.unwrap().unwrap();
    handle.cancel();
}

fn trusted_record(id: &DeviceIdentity, name: &str) -> TrustedDevice {
    TrustedDevice {
        id: id.device_id().clone(),
        name: name.to_string(),
        os: OsType::Linux,
        ed25519_pubkey: id.public_key_bytes(),
        fingerprint: id.fingerprint().to_string(),
        paired_at_unix: 1000,
        last_seen_unix: Some(1000),
        last_addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        default_access: AccessLevel::ReadWrite,
        revoked: false,
    }
}

#[tokio::test]
async fn e2e_qr_pairing_and_bidirectional_sftp_read_write() {
    let peer_a = TestPeer::spawn("PeerA", "alpha", AccessLevel::ReadWrite).await;
    let peer_b = TestPeer::spawn("PeerB", "beta", AccessLevel::ReadWrite).await;

    std::fs::write(peer_a.share_dir.join("from_a.txt"), b"initial-a").unwrap();
    std::fs::write(peer_b.share_dir.join("from_b.txt"), b"initial-b").unwrap();

    // QR pairing window -> URI -> mutual trust established
    let mut p_cfg = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    p_cfg.advertise_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (mut handle, payload) =
        PairingServer::open_qr(peer_a.pairing_identity(), peer_a.trust_store.clone(), p_cfg)
            .await
            .unwrap();
    let pair_addr = handle.local_addr();
    let uri = payload.to_uri();

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let parsed_qr = parse_pairing_uri_checked(&uri, now_unix).unwrap();
    let (b_paired, a_outcome) = tokio::join!(
        PairingClient::pair_qr(peer_b.pairing_identity(), peer_b.trust_store.clone(), &parsed_qr),
        handle.next_outcome()
    );
    let b_paired = b_paired.unwrap();
    let a_paired = a_outcome.unwrap().unwrap();
    assert_eq!(b_paired.id, *peer_a.identity.device_id());
    assert_eq!(a_paired.id, *peer_b.identity.device_id());

    // Closing ephemeral pairing listener stops listening immediately.
    handle.cancel();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(tokio::net::TcpStream::connect(pair_addr).await.is_err());

    // Verify mutual trust persisted in both FileTrustStores
    let a_on_disk = FileTrustStore::open(peer_a._dir.path().join("trusted_devices.json")).unwrap();
    let b_on_disk = FileTrustStore::open(peer_b._dir.path().join("trusted_devices.json")).unwrap();
    assert!(a_on_disk
        .get_device(peer_b.identity.device_id())
        .await
        .unwrap()
        .is_some());
    assert!(b_on_disk
        .get_device(peer_a.identity.device_id())
        .await
        .unwrap()
        .is_some());

    // Direction 1: Peer B -> Peer A (full read/write/create/mkdir/rename/truncate/unlink/rmdir + ctrl)
    let client_b_to_a = peer_b.connect_client_to(&peer_a).await.unwrap();
    assert!(client_b_to_a.ping().await.is_ok());
    assert_eq!(
        client_b_to_a.device_info().await.unwrap().device_id,
        *peer_a.identity.device_id()
    );
    let shares_on_a = client_b_to_a.list_shares().await.unwrap();
    assert_eq!(shares_on_a.len(), 1);
    assert_eq!(shares_on_a[0].name, "alpha");

    assert_eq!(
        client_b_to_a.read_at("/alpha/from_a.txt", 0, 128).await.unwrap(),
        b"initial-a"
    );

    client_b_to_a
        .create("/alpha/written_by_b.txt", 0o644, true)
        .await
        .unwrap();
    client_b_to_a
        .write_at("/alpha/written_by_b.txt", 0, b"hello from peer B!")
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(peer_a.share_dir.join("written_by_b.txt")).unwrap(),
        b"hello from peer B!"
    );

    client_b_to_a.mkdir("/alpha/nested", 0o755).await.unwrap();
    client_b_to_a
        .rename("/alpha/written_by_b.txt", "/alpha/nested/moved.txt")
        .await
        .unwrap();
    client_b_to_a
        .truncate("/alpha/nested/moved.txt", 5)
        .await
        .unwrap();
    assert_eq!(
        client_b_to_a
            .read_at("/alpha/nested/moved.txt", 0, 64)
            .await
            .unwrap(),
        b"hello"
    );
    client_b_to_a.unlink("/alpha/nested/moved.txt").await.unwrap();
    client_b_to_a.rmdir("/alpha/nested").await.unwrap();
    client_b_to_a.close().await;

    // Direction 2: Peer A -> Peer B (bidirectional!)
    let client_a_to_b = peer_a.connect_client_to(&peer_b).await.unwrap();
    assert_eq!(
        client_a_to_b.read_at("/beta/from_b.txt", 0, 128).await.unwrap(),
        b"initial-b"
    );
    client_a_to_b
        .create("/beta/written_by_a.txt", 0o644, true)
        .await
        .unwrap();
    client_a_to_b
        .write_at("/beta/written_by_a.txt", 0, b"hello from peer A!")
        .await
        .unwrap();
    assert_eq!(
        client_a_to_b
            .read_at("/beta/written_by_a.txt", 0, 128)
            .await
            .unwrap(),
        b"hello from peer A!"
    );
    assert_eq!(
        std::fs::read(peer_b.share_dir.join("written_by_a.txt")).unwrap(),
        b"hello from peer A!"
    );
    client_a_to_b.close().await;

    peer_a.shutdown();
    peer_b.shutdown();
}

#[tokio::test]
async fn e2e_readonly_share_rejects_writes_deletes_renames_and_truncates() {
    let peer_a = TestPeer::spawn("PeerA", "ro_docs", AccessLevel::ReadOnly).await;
    let peer_b = TestPeer::spawn("PeerB", "unused", AccessLevel::ReadWrite).await;
    pair_peers_qr(&peer_a, &peer_b).await;

    std::fs::write(peer_a.share_dir.join("readme.txt"), b"readonly content").unwrap();
    std::fs::create_dir_all(peer_a.share_dir.join("sub")).unwrap();
    std::fs::write(peer_a.share_dir.join("sub/inner.txt"), b"inner").unwrap();

    let client = peer_b.connect_client_to(&peer_a).await.unwrap();

    // Reads work
    assert!(client.readdir("/ro_docs").await.unwrap().len() >= 2);
    assert_eq!(
        client.read_at("/ro_docs/readme.txt", 0, 64).await.unwrap(),
        b"readonly content"
    );

    // Every mutating operation on ReadOnly share is denied
    assert!(matches!(
        client.write_at("/ro_docs/readme.txt", 0, b"tamper").await,
        Err(CrodefError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.create("/ro_docs/new.txt", 0o644, true).await,
        Err(CrodefError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.mkdir("/ro_docs/newdir", 0o755).await,
        Err(CrodefError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.unlink("/ro_docs/readme.txt").await,
        Err(CrodefError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.rmdir("/ro_docs/sub").await,
        Err(CrodefError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.rename("/ro_docs/readme.txt", "/ro_docs/moved.txt").await,
        Err(CrodefError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.truncate("/ro_docs/readme.txt", 2).await,
        Err(CrodefError::PermissionDenied(_))
    ));

    // Confirm on-disk file remained untouched
    assert_eq!(
        std::fs::read(peer_a.share_dir.join("readme.txt")).unwrap(),
        b"readonly content"
    );

    client.close().await;
    peer_a.shutdown();
    peer_b.shutdown();
}

struct RawSshAcceptAll;

impl RusshHandler for RawSshAcceptAll {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test]
async fn e2e_symlink_escape_and_traversal_blocked_over_sftp() {
    let peer_a = TestPeer::spawn("PeerA", "docs", AccessLevel::ReadWrite).await;
    let peer_b = TestPeer::spawn("PeerB", "b", AccessLevel::ReadWrite).await;
    pair_peers_qr(&peer_a, &peer_b).await;

    // Secret file outside shared directory
    let outside_dir = peer_a._dir.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_secret = outside_dir.join("secret.txt");
    std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE").unwrap();

    std::fs::write(peer_a.share_dir.join("normal.txt"), b"safe").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, peer_a.share_dir.join("escape_file_link"))
            .unwrap();
        std::os::unix::fs::symlink(&outside_dir, peer_a.share_dir.join("escape_dir_link"))
            .unwrap();
    }

    let client = peer_b.connect_client_to(&peer_a).await.unwrap();
    assert_eq!(
        client.read_at("/docs/normal.txt", 0, 64).await.unwrap(),
        b"safe"
    );

    // Path traversal via `..` must fail
    for evil_path in [
        "/docs/../outside/secret.txt",
        "/../../etc/passwd",
        "/docs/sub/../../outside/secret.txt",
        "/docs/..\\outside\\secret.txt",
    ] {
        assert!(
            client.stat(evil_path).await.is_err(),
            "stat should reject traversal path {evil_path}"
        );
        assert!(
            client.read_at(evil_path, 0, 64).await.is_err(),
            "read_at should reject traversal path {evil_path}"
        );
    }

    // Escaping symlinks placed on host disk inside share must be blocked over SFTP
    #[cfg(unix)]
    {
        assert!(client.stat("/docs/escape_file_link").await.is_err());
        assert!(client.read_at("/docs/escape_file_link", 0, 64).await.is_err());
        assert!(client
            .write_at("/docs/escape_file_link", 0, b"pwned")
            .await
            .is_err());
        assert!(client.stat("/docs/escape_dir_link/secret.txt").await.is_err());
        assert!(client
            .read_at("/docs/escape_dir_link/secret.txt", 0, 64)
            .await
            .is_err());
        assert!(client
            .create("/docs/escape_dir_link/new.txt", 0o644, true)
            .await
            .is_err());
    }
    client.close().await;

    // Also test direct SFTP `symlink` and `readlink` protocol requests are denied by server
    let mut ssh = client::connect(
        Arc::new(client::Config::default()),
        peer_a.sftp_addr,
        RawSshAcceptAll,
    )
    .await
    .unwrap();
    let priv_key =
        crodef_protocol::russh_private_key_from_ed25519_seed(peer_b.identity.seed_bytes()).unwrap();
    let auth = ssh
        .authenticate_publickey("crodef", PrivateKeyWithHashAlg::new(Arc::new(priv_key), None))
        .await
        .unwrap();
    assert!(matches!(auth, AuthResult::Success));
    let ch = ssh.channel_open_session().await.unwrap();
    ch.request_subsystem(true, "sftp").await.unwrap();
    let raw_sftp = RawSftpSession::new(ch.into_stream());
    raw_sftp.init().await.unwrap();

    assert!(raw_sftp
        .symlink("/docs/normal.txt", "/docs/created_symlink")
        .await
        .is_err());
    assert!(raw_sftp.readlink("/docs/escape_file_link").await.is_err());
    let _ = raw_sftp.close_session();

    assert_eq!(std::fs::read(&outside_secret).unwrap(), b"TOP_SECRET_OUTSIDE");

    peer_a.shutdown();
    peer_b.shutdown();
}

#[tokio::test]
async fn e2e_revoked_device_terminated_and_rejected_on_new_connection() {
    let peer_a = TestPeer::spawn("PeerA", "docs", AccessLevel::ReadWrite).await;
    let peer_b = TestPeer::spawn("PeerB", "b", AccessLevel::ReadWrite).await;
    pair_peers_qr(&peer_a, &peer_b).await;

    std::fs::write(peer_a.share_dir.join("hello.txt"), b"hello").unwrap();

    let client = peer_b.connect_client_to(&peer_a).await.unwrap();
    assert_eq!(
        client.read_at("/docs/hello.txt", 0, 32).await.unwrap(),
        b"hello"
    );

    // Revoke Peer B on Peer A + kick active SSH session
    assert!(peer_a
        .trust_store
        .revoke_device(peer_b.identity.device_id())
        .await
        .unwrap());
    let kicked = peer_a
        .server
        .disconnect_device(peer_b.identity.device_id())
        .await;
    assert_eq!(kicked, 1);

    // Give disconnect packet a moment to close socket cleanly
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(client.ping().await.is_err());
    assert!(client.stat("/docs/hello.txt").await.is_err());
    client.close().await;

    // New connection from revoked Peer B must be immediately rejected at SSH auth
    let reconnect_err = peer_b.connect_client_to(&peer_a).await.unwrap_err();
    assert!(
        matches!(
            reconnect_err,
            CrodefError::PermissionDenied(_) | CrodefError::Disconnected(_)
        ),
        "expected auth rejection on revoked peer, got {reconnect_err:?}"
    );

    peer_a.shutdown();
    peer_b.shutdown();
}

#[tokio::test]
async fn e2e_wrong_host_key_rejected_with_host_key_mismatch() {
    let peer_a = TestPeer::spawn("PeerA", "docs", AccessLevel::ReadWrite).await;
    let peer_b = TestPeer::spawn("PeerB", "b", AccessLevel::ReadWrite).await;

    // Peer A trusts Peer B, so SSH handshake reaches check_server_key on Peer B
    peer_a
        .trust_store
        .upsert_device(trusted_record(&peer_b.identity, "PeerB"))
        .await
        .unwrap();

    // Peer B stores Peer A's DeviceId, but pinned to a DIFFERENT Ed25519 public key
    let impostor = DeviceIdentity::generate();
    let mut bad_pin = trusted_record(&peer_a.identity, "PeerA");
    bad_pin.ed25519_pubkey = impostor.public_key_bytes();
    bad_pin.fingerprint = impostor.fingerprint().to_string();
    peer_b.trust_store.upsert_device(bad_pin).await.unwrap();

    let err = peer_b.connect_client_to(&peer_a).await.unwrap_err();
    assert!(
        matches!(err, CrodefError::HostKeyMismatch { .. }),
        "expected HostKeyMismatch, got {err:?}"
    );

    peer_a.shutdown();
    peer_b.shutdown();
}

#[tokio::test]
async fn e2e_sas_pairing_match_approves_and_rejection_leaves_no_trust() {
    // Part 1: Matching 6-digit SAS + mutual approval -> SFTP works
    let peer_a = TestPeer::spawn("PeerA", "sas_share", AccessLevel::ReadWrite).await;
    let peer_b = TestPeer::spawn("PeerB", "b", AccessLevel::ReadWrite).await;
    std::fs::write(peer_a.share_dir.join("sas.txt"), b"sas ok").unwrap();

    let a_prompts: Arc<Mutex<Vec<SasPrompt>>> = Arc::new(Mutex::new(Vec::new()));
    let b_prompts: Arc<Mutex<Vec<SasPrompt>>> = Arc::new(Mutex::new(Vec::new()));

    let a_prompts_clone = a_prompts.clone();
    let a_approval = Arc::new(FnSasApprovalHandler(move |p: SasPrompt| {
        let store = a_prompts_clone.clone();
        async move {
            store.lock().await.push(p);
            true
        }
    }));

    let b_prompts_clone = b_prompts.clone();
    let b_approval = Arc::new(FnSasApprovalHandler(move |p: SasPrompt| {
        let store = b_prompts_clone.clone();
        async move {
            store.lock().await.push(p);
            true
        }
    }));

    let cfg = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let mut handle = PairingServer::open_sas(
        peer_a.pairing_identity(),
        peer_a.trust_store.clone(),
        cfg,
        a_approval,
    )
    .await
    .unwrap();
    let target = handle.local_addr();

    let (cli_res, srv_res) = tokio::join!(
        PairingClient::pair_sas(
            peer_b.pairing_identity(),
            peer_b.trust_store.clone(),
            target,
            b_approval
        ),
        handle.next_outcome()
    );
    cli_res.unwrap();
    srv_res.unwrap().unwrap();
    handle.cancel();

    let ap = a_prompts.lock().await;
    let bp = b_prompts.lock().await;
    assert_eq!(ap.len(), 1);
    assert_eq!(bp.len(), 1);
    assert_eq!(ap[0].sas_code, bp[0].sas_code);
    assert_eq!(ap[0].sas_code.len(), 7);
    assert_eq!(ap[0].sas_code.chars().nth(3), Some('-'));

    let client = peer_b.connect_client_to(&peer_a).await.unwrap();
    assert_eq!(
        client.read_at("/sas_share/sas.txt", 0, 64).await.unwrap(),
        b"sas ok"
    );
    client.close().await;
    peer_a.shutdown();
    peer_b.shutdown();

    // Part 2: Responder rejects SAS -> pairing fails and NO trust stored on either side
    let peer_c = TestPeer::spawn("PeerC", "c", AccessLevel::ReadOnly).await;
    let peer_d = TestPeer::spawn("PeerD", "d", AccessLevel::ReadOnly).await;
    let cfg_rej1 = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let mut h_rej1 = PairingServer::open_sas(
        peer_c.pairing_identity(),
        peer_c.trust_store.clone(),
        cfg_rej1,
        Arc::new(FnSasApprovalHandler(|_| async { false })),
    )
    .await
    .unwrap();
    let (c_res1, s_res1) = tokio::join!(
        PairingClient::pair_sas(
            peer_d.pairing_identity(),
            peer_d.trust_store.clone(),
            h_rej1.local_addr(),
            Arc::new(FnSasApprovalHandler(|_| async { true })),
        ),
        h_rej1.next_outcome()
    );
    assert!(c_res1.is_err());
    assert!(s_res1.unwrap().is_err());
    assert!(peer_c.trust_store.list_devices().await.unwrap().is_empty());
    assert!(peer_d.trust_store.list_devices().await.unwrap().is_empty());
    h_rej1.cancel();
    peer_c.shutdown();
    peer_d.shutdown();

    // Part 3: Initiator rejects SAS -> pairing fails and NO trust stored on either side
    let peer_e = TestPeer::spawn("PeerE", "e", AccessLevel::ReadOnly).await;
    let peer_f = TestPeer::spawn("PeerF", "f", AccessLevel::ReadOnly).await;
    let cfg_rej2 = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let mut h_rej2 = PairingServer::open_sas(
        peer_e.pairing_identity(),
        peer_e.trust_store.clone(),
        cfg_rej2,
        Arc::new(FnSasApprovalHandler(|_| async { true })),
    )
    .await
    .unwrap();
    let (c_res2, s_res2) = tokio::join!(
        PairingClient::pair_sas(
            peer_f.pairing_identity(),
            peer_f.trust_store.clone(),
            h_rej2.local_addr(),
            Arc::new(FnSasApprovalHandler(|_| async { false })),
        ),
        h_rej2.next_outcome()
    );
    assert!(c_res2.is_err());
    assert!(s_res2.unwrap().is_err());
    assert!(peer_e.trust_store.list_devices().await.unwrap().is_empty());
    assert!(peer_f.trust_store.list_devices().await.unwrap().is_empty());
    h_rej2.cancel();
    peer_e.shutdown();
    peer_f.shutdown();
}

#[tokio::test]
async fn cli_binary_and_subcommands_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_crodef-cli");
    let cli_dir = TempDir::new().unwrap();
    let share_src = TempDir::new().unwrap();
    std::fs::write(share_src.path().join("sample.txt"), b"cli sample").unwrap();

    // Run compiled binary: init -> share add -> status --json
    let out_init = StdCommand::new(bin)
        .args(["--config-dir"])
        .arg(cli_dir.path())
        .args(["init", "--name", "CliBox", "--sftp-port", "22440"])
        .output()
        .unwrap();
    assert!(
        out_init.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&out_init.stderr)
    );

    let out_share = StdCommand::new(bin)
        .args(["--config-dir"])
        .arg(cli_dir.path())
        .args(["share", "add", "docs"])
        .arg(share_src.path())
        .args(["--read-write"])
        .output()
        .unwrap();
    assert!(
        out_share.status.success(),
        "share add stderr: {}",
        String::from_utf8_lossy(&out_share.stderr)
    );

    let out_status = StdCommand::new(bin)
        .args(["--config-dir"])
        .arg(cli_dir.path())
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(out_status.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&out_status.stdout).expect("valid status JSON");
    assert_eq!(status_json["settings"]["device_name"], "CliBox");
    assert_eq!(status_json["shares"][0]["name"], "docs");

    // Wire CliBox to a live Peer A and run CLI file commands (`put`, `ls`, `cat`, `mkdir`, `rm`, `status --revoke`)
    let peer_a = TestPeer::spawn("PeerA", "remote", AccessLevel::ReadWrite).await;
    let cli_identity =
        DeviceIdentity::load_from_file(cli_dir.path().join("identity.key")).unwrap();
    let cli_trust =
        Arc::new(FileTrustStore::open(cli_dir.path().join("trusted_devices.json")).unwrap());
    cli_trust
        .upsert_device(trusted_record(&peer_a.identity, "PeerA"))
        .await
        .unwrap();
    peer_a
        .trust_store
        .upsert_device(trusted_record(&cli_identity, "CliBox"))
        .await
        .unwrap();

    let local_upload = cli_dir.path().join("upload.txt");
    std::fs::write(&local_upload, b"uploaded via cli").unwrap();

    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Put(PutArgs {
            peer: "PeerA".into(),
            local_path: local_upload,
            remote_path: "/remote/up.txt".into(),
            addr: Some(peer_a.sftp_addr),
        }),
    })
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(peer_a.share_dir.join("up.txt")).unwrap(),
        b"uploaded via cli"
    );

    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Mkdir(MkdirArgs {
            peer: "PeerA".into(),
            path: "/remote/dir1".into(),
            addr: Some(peer_a.sftp_addr),
        }),
    })
    .await
    .unwrap();
    assert!(peer_a.share_dir.join("dir1").is_dir());

    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Ls(LsArgs {
            peer: "PeerA".into(),
            path: "/remote".into(),
            addr: Some(peer_a.sftp_addr),
        }),
    })
    .await
    .unwrap();

    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Cat(CatArgs {
            peer: "PeerA".into(),
            path: "/remote/up.txt".into(),
            offset: 0,
            len: None,
            addr: Some(peer_a.sftp_addr),
        }),
    })
    .await
    .unwrap();

    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Rm(RmArgs {
            peer: "PeerA".into(),
            path: "/remote/dir1".into(),
            recursive: true,
            addr: Some(peer_a.sftp_addr),
        }),
    })
    .await
    .unwrap();
    assert!(!peer_a.share_dir.join("dir1").exists());

    // Revoke via CLI status --revoke
    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Status(StatusArgs {
            json: false,
            revoke: Some("PeerA".into()),
        }),
    })
    .await
    .unwrap();
    let updated_trust =
        FileTrustStore::open(cli_dir.path().join("trusted_devices.json")).unwrap();
    assert!(
        updated_trust
            .get_device(peer_a.identity.device_id())
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // unused InitArgs check via explicit quick sanity re-init
    run_cli(Cli {
        config_dir: Some(cli_dir.path().to_path_buf()),
        command: Command::Init(InitArgs {
            name: Some("CliBoxRenamed".into()),
            sftp_port: None,
            pair_port: None,
            bind_ip: None,
        }),
    })
    .await
    .unwrap();

    peer_a.shutdown();
}
