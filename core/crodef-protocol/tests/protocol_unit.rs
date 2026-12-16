use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use crodef_protocol::{
    build_instance_name, build_service_info, derive_device_id, ed25519_pubkey_from_seed,
    format_fingerprint, normalize_virtual_path, preferred_ssh_algorithms, read_control_message,
    russh_private_key_from_ed25519_seed, write_control_message, CrodefServer, CrodefServerConfig,
    FnSasApprovalHandler, LocalServiceAnnouncement, MdnsDiscoveryService, PairingClient,
    PairingIdentity, PairingServer, PairingWindowConfig, PeerRegistry, SasPrompt,
};
use crodef_types::{
    AccessLevel, ControlMessage, CrodefError, DeviceId, DiscoveredPeer, OsType, PairingQrPayload,
    RemoteShareInfo, Result, ShareId, TrustStoreBackend, TrustedDevice, VfsDirEntry, VfsMetadata,
    VfsRouter, CTRL_CHANNEL_NAME, PROTOCOL_VERSION,
};
use russh::client::{self, AuthResult, Handler as ClientHandler};
use russh::keys::PrivateKeyWithHashAlg;
use russh_sftp::client::SftpSession;
use tokio::io::BufReader;
use tokio::sync::{Mutex, RwLock};

#[derive(Default)]
struct InMemoryTrustStore {
    devices: RwLock<BTreeMap<DeviceId, TrustedDevice>>,
}

#[async_trait]
impl TrustStoreBackend for InMemoryTrustStore {
    async fn get_device(&self, id: &DeviceId) -> Result<Option<TrustedDevice>> {
        Ok(self.devices.read().await.get(id).cloned())
    }
    async fn list_devices(&self) -> Result<Vec<TrustedDevice>> {
        Ok(self.devices.read().await.values().cloned().collect())
    }
    async fn upsert_device(&self, device: TrustedDevice) -> Result<()> {
        self.devices.write().await.insert(device.id.clone(), device);
        Ok(())
    }
    async fn revoke_device(&self, id: &DeviceId) -> Result<bool> {
        let mut guard = self.devices.write().await;
        if let Some(dev) = guard.get_mut(id) {
            dev.revoked = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    async fn update_last_seen(&self, id: &DeviceId, timestamp_unix: u64) -> Result<()> {
        if let Some(dev) = self.devices.write().await.get_mut(id) {
            dev.last_seen_unix = Some(timestamp_unix);
        }
        Ok(())
    }
}

struct MockVfs {
    shares: RwLock<Vec<(String, AccessLevel, Vec<u8>)>>,
}

impl MockVfs {
    fn new() -> Self {
        Self {
            shares: RwLock::new(vec![(
                "Docs".to_string(),
                AccessLevel::ReadWrite,
                b"hello crodef".to_vec(),
            )]),
        }
    }
}

#[async_trait]
impl VfsRouter for MockVfs {
    async fn list_shares(&self, _peer: &DeviceId) -> Result<Vec<RemoteShareInfo>> {
        let guard = self.shares.read().await;
        Ok(guard
            .iter()
            .filter(|(_, acc, _)| *acc != AccessLevel::None)
            .map(|(name, acc, _)| RemoteShareInfo {
                id: ShareId::new(name),
                name: name.clone(),
                access: *acc,
                total_bytes: Some(1_000_000),
                available_bytes: Some(500_000),
            })
            .collect())
    }
    async fn access_for(&self, _peer: &DeviceId, virtual_path: &str) -> Result<AccessLevel> {
        if virtual_path == "/" {
            return Ok(AccessLevel::ReadOnly);
        }
        let share = virtual_path.trim_start_matches('/').split('/').next().unwrap_or("");
        let guard = self.shares.read().await;
        Ok(guard
            .iter()
            .find(|(n, _, _)| n == share)
            .map(|(_, a, _)| *a)
            .unwrap_or(AccessLevel::None))
    }
    async fn stat(&self, _peer: &DeviceId, virtual_path: &str) -> Result<VfsMetadata> {
        if virtual_path == "/" {
            return Ok(VfsMetadata::directory(100));
        }
        if virtual_path == "/Docs" {
            return Ok(VfsMetadata::directory(100));
        }
        if virtual_path == "/Docs/hello.txt" {
            let guard = self.shares.read().await;
            return Ok(VfsMetadata::file(guard[0].2.len() as u64, 100));
        }
        Err(CrodefError::NotFound(virtual_path.into()))
    }
    async fn readdir(&self, _peer: &DeviceId, virtual_path: &str) -> Result<Vec<VfsDirEntry>> {
        if virtual_path == "/" {
            return Ok(vec![VfsDirEntry {
                name: "Docs".into(),
                metadata: VfsMetadata::directory(100),
            }]);
        }
        if virtual_path == "/Docs" {
            let guard = self.shares.read().await;
            return Ok(vec![VfsDirEntry {
                name: "hello.txt".into(),
                metadata: VfsMetadata::file(guard[0].2.len() as u64, 100),
            }]);
        }
        Err(CrodefError::NotFound(virtual_path.into()))
    }
    async fn read_at(
        &self,
        _peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>> {
        if virtual_path != "/Docs/hello.txt" {
            return Err(CrodefError::NotFound(virtual_path.into()));
        }
        let guard = self.shares.read().await;
        let data = &guard[0].2;
        if offset as usize >= data.len() {
            return Ok(Vec::new());
        }
        let end = (offset as usize + len as usize).min(data.len());
        Ok(data[offset as usize..end].to_vec())
    }
    async fn write_at(
        &self,
        _peer: &DeviceId,
        virtual_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u32> {
        if virtual_path != "/Docs/hello.txt" {
            return Err(CrodefError::PermissionDenied("read-only".into()));
        }
        let mut guard = self.shares.write().await;
        let buf = &mut guard[0].2;
        let end = offset as usize + data.len();
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[offset as usize..end].copy_from_slice(data);
        Ok(data.len() as u32)
    }
    async fn create_file(
        &self,
        _peer: &DeviceId,
        _virtual_path: &str,
        _permissions: u32,
        _truncate: bool,
    ) -> Result<()> {
        Err(CrodefError::PermissionDenied("mock".into()))
    }
    async fn mkdir(&self, _peer: &DeviceId, _virtual_path: &str, _permissions: u32) -> Result<()> {
        Err(CrodefError::PermissionDenied("mock".into()))
    }
    async fn remove_file(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<()> {
        Err(CrodefError::PermissionDenied("mock".into()))
    }
    async fn remove_dir(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<()> {
        Err(CrodefError::PermissionDenied("mock".into()))
    }
    async fn rename(
        &self,
        _peer: &DeviceId,
        _from_virtual_path: &str,
        _to_virtual_path: &str,
    ) -> Result<()> {
        Err(CrodefError::PermissionDenied("mock".into()))
    }
    async fn truncate(
        &self,
        _peer: &DeviceId,
        _virtual_path: &str,
        _new_size: u64,
    ) -> Result<()> {
        Err(CrodefError::PermissionDenied("mock".into()))
    }
}

struct TestSshClient;

impl ClientHandler for TestSshClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

#[test]
fn virtual_path_normalization_blocks_escapes() {
    assert_eq!(normalize_virtual_path("").unwrap(), "/");
    assert_eq!(normalize_virtual_path(".").unwrap(), "/");
    assert_eq!(normalize_virtual_path("/Docs/./sub/a.txt").unwrap(), "/Docs/sub/a.txt");
    assert!(normalize_virtual_path("/Docs/./sub/../a.txt").is_err());
    assert!(normalize_virtual_path("/../../etc/passwd").is_err());
    assert!(normalize_virtual_path("Docs\\evil").is_err());
    assert!(normalize_virtual_path("/Docs/bad\0name").is_err());
}

#[tokio::test]
async fn ctrl_channel_framing_roundtrip_and_limit() {
    let (mut client, mut server) = tokio::io::duplex(4096);
    let ping = ControlMessage::Ping { timestamp_ms: 42 };
    write_control_message(&mut client, &ping).await.unwrap();
    let mut reader = BufReader::new(&mut server);
    let decoded = read_control_message(&mut reader).await.unwrap().unwrap();
    assert_eq!(decoded, ping);

    // Oversized frame > 64 KiB must be rejected.
    let (mut tx, mut rx) = tokio::io::duplex(128 * 1024);
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let big = vec![b'a'; 70_000];
        let _ = tx.write_all(&big).await;
        let _ = tx.write_all(b"\n").await;
    });
    let mut big_reader = BufReader::new(&mut rx);
    assert!(read_control_message(&mut big_reader).await.is_err());
}

#[tokio::test]
async fn qr_pairing_roundtrip_and_single_use_and_wrong_fp_rejection() {
    let host_seed = [11u8; 32];
    let client_seed = [22u8; 32];
    let host_trust = Arc::new(InMemoryTrustStore::default());
    let client_trust = Arc::new(InMemoryTrustStore::default());

    let host_id = PairingIdentity::new("HostBox", OsType::Linux, host_seed, 22440);
    let client_id = PairingIdentity::new("Phone", OsType::Android, client_seed, 22440);

    let mut cfg = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.advertise_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let (mut window, qr) = PairingServer::open_qr(host_id.clone(), host_trust.clone(), cfg)
        .await
        .unwrap();

    // Wrong QR fingerprint must be rejected by client without persisting trust.
    let mut bad_qr = qr.clone();
    bad_qr.fingerprint = "0000-0000-0000-0000".to_string();
    let bad_res = PairingClient::pair_qr(client_id.clone(), client_trust.clone(), &bad_qr).await;
    assert!(matches!(bad_res, Err(CrodefError::HostKeyMismatch { .. })));
    assert!(client_trust.list_devices().await.unwrap().is_empty());
    assert!(window.next_outcome().await.unwrap().is_err());

    // Valid QR pairing succeeds mutually.
    let paired_host = PairingClient::pair_qr(client_id.clone(), client_trust.clone(), &qr)
        .await
        .unwrap();
    let paired_client = window.next_outcome().await.unwrap().unwrap();
    assert_eq!(paired_host.id, host_id.device_id());
    assert_eq!(paired_client.id, client_id.device_id());
    assert!(host_trust
        .get_device(&client_id.device_id())
        .await
        .unwrap()
        .is_some());
    assert!(client_trust
        .get_device(&host_id.device_id())
        .await
        .unwrap()
        .is_some());

    // Reusing the same QR payload after completion must fail (window closed + token burned).
    let replay = PairingClient::pair_qr(client_id, client_trust, &qr).await;
    assert!(replay.is_err());

    // Verify expired QR URI is rejected immediately.
    let expired_qr = PairingQrPayload {
        expires_at_unix: Some(1),
        ..qr
    };
    let exp_res = PairingClient::pair_qr(host_id, host_trust, &expired_qr).await;
    assert!(matches!(exp_res, Err(CrodefError::PairingExpired)));
}

#[tokio::test]
async fn sas_pairing_symmetry_and_rejection() {
    let host_seed = [33u8; 32];
    let client_seed = [44u8; 32];
    let host_trust = Arc::new(InMemoryTrustStore::default());
    let client_trust = Arc::new(InMemoryTrustStore::default());

    let host_id = PairingIdentity::new("Resp", OsType::Windows, host_seed, 22440);
    let client_id = PairingIdentity::new("Init", OsType::Linux, client_seed, 22440);

    let seen_codes = Arc::new(Mutex::new(Vec::<String>::new()));
    let codes_resp = seen_codes.clone();
    let codes_init = seen_codes.clone();

    let cfg = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let mut window = PairingServer::open_sas(
        host_id.clone(),
        host_trust.clone(),
        cfg,
        Arc::new(FnSasApprovalHandler(move |prompt: SasPrompt| {
            let codes = codes_resp.clone();
            async move {
                codes.lock().await.push(prompt.sas_code);
                true
            }
        })),
    )
    .await
    .unwrap();

    let target = window.local_addr();
    let paired = PairingClient::pair_sas(
        client_id.clone(),
        client_trust.clone(),
        target,
        Arc::new(FnSasApprovalHandler(move |prompt: SasPrompt| {
            let codes = codes_init.clone();
            async move {
                codes.lock().await.push(prompt.sas_code);
                true
            }
        })),
    )
    .await
    .unwrap();

    let host_outcome = window.next_outcome().await.unwrap().unwrap();
    assert_eq!(paired.id, host_id.device_id());
    assert_eq!(host_outcome.id, client_id.device_id());

    let codes = seen_codes.lock().await;
    assert_eq!(codes.len(), 2);
    assert_eq!(codes[0], codes[1]);
    assert_eq!(codes[0].len(), 7);
    assert_eq!(&codes[0][3..4], "-");

    // Now test rejection on responder leaves trust store untouched.
    let host_trust2 = Arc::new(InMemoryTrustStore::default());
    let client_trust2 = Arc::new(InMemoryTrustStore::default());
    let cfg2 = PairingWindowConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let mut window2 = PairingServer::open_sas(
        host_id,
        host_trust2.clone(),
        cfg2,
        Arc::new(FnSasApprovalHandler(|_| async { false })),
    )
    .await
    .unwrap();
    let rej_res = PairingClient::pair_sas(
        client_id,
        client_trust2.clone(),
        window2.local_addr(),
        Arc::new(FnSasApprovalHandler(|_| async { true })),
    )
    .await;
    let srv_out2 = window2.next_outcome().await;
    assert!(
        matches!(rej_res, Err(CrodefError::PairingRejected(_))),
        "rej_res={rej_res:?}, srv_out2={srv_out2:?}"
    );
    assert!(srv_out2.unwrap().is_err());
    assert!(host_trust2.list_devices().await.unwrap().is_empty());
    assert!(client_trust2.list_devices().await.unwrap().is_empty());
}

#[tokio::test]
async fn ssh_server_auth_invariants_sftp_and_ctrl() {
    let server_seed = [55u8; 32];
    let good_client_seed = [66u8; 32];
    let rogue_client_seed = [77u8; 32];

    let good_pub = ed25519_pubkey_from_seed(&good_client_seed);
    let good_id = derive_device_id(&good_pub);
    let trust_store = Arc::new(InMemoryTrustStore::default());
    trust_store
        .upsert_device(TrustedDevice {
            id: good_id.clone(),
            name: "TrustedClient".into(),
            os: OsType::Linux,
            ed25519_pubkey: good_pub,
            fingerprint: format_fingerprint(&good_pub),
            paired_at_unix: 100,
            last_seen_unix: None,
            last_addrs: Vec::new(),
            default_access: AccessLevel::ReadWrite,
            revoked: false,
        })
        .await
        .unwrap();

    let vfs = Arc::new(MockVfs::new());
    let cfg = CrodefServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "TestHost",
        OsType::Linux,
        server_seed,
        trust_store.clone(),
        vfs,
    );
    let server = CrodefServer::start(cfg).await.unwrap();
    let addr = server.local_addr();

    let client_cfg = Arc::new(russh::client::Config {
        preferred: preferred_ssh_algorithms(),
        ..Default::default()
    });

    // 1. Password auth MUST fail.
    let mut sess = client::connect(client_cfg.clone(), addr, TestSshClient)
        .await
        .unwrap();
    let pw_auth = sess.authenticate_password("user", "secret").await.unwrap();
    assert!(!pw_auth.success());

    // 2. Unknown Ed25519 public key MUST fail.
    let rogue_key = russh_private_key_from_ed25519_seed(&rogue_client_seed).unwrap();
    let rogue_auth = sess
        .authenticate_publickey("crodef", PrivateKeyWithHashAlg::new(Arc::new(rogue_key), None))
        .await
        .unwrap();
    assert!(!rogue_auth.success());

    // 3. Trusted Ed25519 public key succeeds and runs SFTP + crodef-ctrl.
    let good_key = russh_private_key_from_ed25519_seed(&good_client_seed).unwrap();
    let mut sess = client::connect(client_cfg.clone(), addr, TestSshClient)
        .await
        .unwrap();
    let ok_auth = sess
        .authenticate_publickey(
            "crodef",
            PrivateKeyWithHashAlg::new(Arc::new(good_key.clone()), None),
        )
        .await
        .unwrap();
    assert!(matches!(ok_auth, AuthResult::Success));

    let sftp_ch = sess.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let sftp = SftpSession::new(sftp_ch.into_stream()).await.unwrap();
    let contents = sftp.read("/Docs/hello.txt").await.unwrap();
    assert_eq!(contents, b"hello crodef");

    let ctrl_ch = sess.channel_open_session().await.unwrap();
    ctrl_ch
        .request_subsystem(true, CTRL_CHANNEL_NAME)
        .await
        .unwrap();
    let (rd, mut wr) = tokio::io::split(ctrl_ch.into_stream());
    let mut rd = BufReader::new(rd);
    write_control_message(&mut wr, &ControlMessage::Ping { timestamp_ms: 999 })
        .await
        .unwrap();
    let pong = read_control_message(&mut rd).await.unwrap().unwrap();
    assert_eq!(pong, ControlMessage::Pong { timestamp_ms: 999 });

    // 4. Revoking device disconnects active session and rejects subsequent auth.
    trust_store.revoke_device(&good_id).await.unwrap();
    let disconnected = server.disconnect_device(&good_id).await;
    assert_eq!(disconnected, 1);

    let mut sess2 = client::connect(client_cfg, addr, TestSshClient)
        .await
        .unwrap();
    let rev_auth = sess2
        .authenticate_publickey("crodef", PrivateKeyWithHashAlg::new(Arc::new(good_key), None))
        .await
        .unwrap();
    assert!(!rev_auth.success());

    server.shutdown();
}

#[test]
fn discovery_service_info_and_peer_registry_merging() {
    let dev_id = DeviceId::new("a3f90c21b84e7d1904c2e19a7712b80f");
    let instance = build_instance_name("My.Laptop.Test", &dev_id);
    assert!(instance.len() <= 63);
    assert!(instance.ends_with("-a3f90c21"));

    let mut ann = LocalServiceAnnouncement::new(dev_id.clone(), "Workstation", OsType::Linux, 22440);
    ann.pair_port = Some(22441);
    ann.explicit_addrs = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))];
    let info = build_service_info(&ann).unwrap();
    assert_eq!(info.get_property_val_str("id"), Some(dev_id.as_str()));
    assert_eq!(info.get_property_val_str("name"), Some("Workstation"));
    assert_eq!(info.get_property_val_str("os"), Some("linux"));
    assert_eq!(info.get_property_val_str("ver"), Some("1"));
    assert_eq!(info.get_property_val_str("sftp_port"), Some("22440"));
    assert_eq!(info.get_property_val_str("pair_port"), Some("22441"));

    let registry = PeerRegistry::new(Some(DeviceId::new("self-id")));
    let peer_id = DeviceId::new("peer-0001");
    registry.add_manual_addr(
        peer_id.clone(),
        "Phone",
        OsType::Android,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 22440),
        None,
    );
    registry.inject_external_peer(DiscoveredPeer {
        device_id: peer_id.clone(),
        name: "Phone Pro".into(),
        os: OsType::Android,
        protocol_version: PROTOCOL_VERSION,
        addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21))],
        sftp_port: 22440,
        pair_port: Some(22441),
        discovered_at_unix: 200,
    });

    let merged = registry.get_peer(&peer_id).unwrap();
    assert_eq!(merged.name, "Phone Pro");
    assert_eq!(merged.pair_port, Some(22441));
    assert_eq!(merged.addrs.len(), 2);

    // Registry-only mode works even in environments without multicast.
    let svc = MdnsDiscoveryService::start(ann, false).unwrap();
    svc.inject_external_peer(merged);
    assert_eq!(svc.registry().list_peers().len(), 1);
    svc.shutdown();
}
