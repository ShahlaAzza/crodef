use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crodef_client::{CrodefClientConfig, CrodefSftpClient};
use crodef_crypto::{DeviceIdentity, FileTrustStore};
use crodef_protocol::{CrodefServer, CrodefServerConfig, CrodefServerHandle};
use crodef_sync::{
    clear_mirror_local_dir, manifest_path_for, sync_mirror, validate_safe_mirror_dir,
    MirrorConfig, MirrorMode,
};
use crodef_types::{
    AccessLevel, OsType, ShareBackend, ShareId, SharedFolder, TrustStoreBackend, TrustedDevice,
};
use crodef_vfs::{ShareRegistry, VirtualFs};
use tempfile::TempDir;

fn trusted_from_identity(id: &DeviceIdentity, name: &str, os: OsType) -> TrustedDevice {
    TrustedDevice {
        id: id.device_id().clone(),
        name: name.to_string(),
        os,
        ed25519_pubkey: id.public_key_bytes(),
        fingerprint: id.fingerprint().to_string(),
        paired_at_unix: 1_000,
        last_seen_unix: Some(1_000),
        last_addrs: vec![],
        default_access: AccessLevel::ReadWrite,
        revoked: false,
    }
}

struct LiveSyncRig {
    _root_dir: TempDir,
    rw_dir: PathBuf,
    ro_dir: PathBuf,
    extra_dir: PathBuf,
    local_dir: PathBuf,
    manifest_dir: PathBuf,
    device_id: String,
    _server: CrodefServerHandle,
    client: Arc<CrodefSftpClient>,
}

async fn setup_live_rig() -> LiveSyncRig {
    let root_dir = TempDir::new().unwrap();
    let rw_dir = root_dir.path().join("share_rw");
    let ro_dir = root_dir.path().join("share_ro");
    let extra_dir = root_dir.path().join("share_extra");
    let hidden_dir = root_dir.path().join("share_hidden");
    let local_dir = root_dir.path().join("mirror_local");
    let manifest_dir = root_dir.path().join("mirror_manifests");

    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();
    fs::create_dir_all(&hidden_dir).unwrap();
    fs::create_dir_all(&manifest_dir).unwrap();

    let server_id = DeviceIdentity::generate();
    let client_id = DeviceIdentity::generate();

    let server_trust =
        Arc::new(FileTrustStore::open(root_dir.path().join("server_trust.json")).unwrap());
    let client_trust =
        Arc::new(FileTrustStore::open(root_dir.path().join("client_trust.json")).unwrap());

    server_trust
        .upsert_device(trusted_from_identity(
            &client_id,
            "PhoneClient",
            OsType::Android,
        ))
        .await
        .unwrap();
    client_trust
        .upsert_device(trusted_from_identity(
            &server_id,
            "DesktopHost",
            OsType::Linux,
        ))
        .await
        .unwrap();

    let registry = Arc::new(ShareRegistry::in_memory());
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-rw"),
            name: "rw".to_string(),
            backend: ShareBackend::PosixPath(rw_dir.clone()),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-ro"),
            name: "ro".to_string(),
            backend: ShareBackend::PosixPath(ro_dir.clone()),
            default_access: AccessLevel::ReadOnly,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-extra"),
            name: "extra".to_string(),
            backend: ShareBackend::PosixPath(extra_dir.clone()),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-hidden"),
            name: "hidden".to_string(),
            backend: ShareBackend::PosixPath(hidden_dir),
            default_access: AccessLevel::None,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();

    let vfs = Arc::new(VirtualFs::with_trust_store(
        registry,
        server_trust.clone(),
    ));
    let server_cfg = CrodefServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "DesktopHost",
        OsType::Linux,
        *server_id.seed_bytes(),
        server_trust,
        vfs,
    );
    let server = CrodefServer::start(server_cfg).await.unwrap();
    let addr = server.local_addr();

    let client_cfg = CrodefClientConfig::from_identity(
        server_id.device_id().clone(),
        vec![addr],
        &client_id,
        client_trust,
    );
    let client = Arc::new(CrodefSftpClient::connect(client_cfg).await.unwrap());

    LiveSyncRig {
        _root_dir: root_dir,
        rw_dir,
        ro_dir,
        extra_dir,
        local_dir,
        manifest_dir,
        device_id: server_id.device_id().as_str().to_string(),
        _server: server,
        client,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_pull_only_selected_shares_oversized_and_remote_delete() {
    let rig = setup_live_rig().await;

    fs::write(rig.rw_dir.join("small.txt"), b"hello pull only").unwrap();
    fs::create_dir_all(rig.rw_dir.join("sub/deep")).unwrap();
    let large_payload: Vec<u8> = (0..(700 * 1024))
        .map(|i| ((i * 31 + (i >> 8)) & 0xFF) as u8)
        .collect();
    fs::write(rig.rw_dir.join("sub/deep/large.bin"), &large_payload).unwrap();
    fs::write(rig.rw_dir.join("to_delete.txt"), b"ephemeral remote file").unwrap();

    // Exceeds 1 MiB limit cleanly.
    let oversized_payload = vec![0xABu8; 1024 * 1024 + 128];
    fs::write(rig.rw_dir.join("oversized.bin"), &oversized_payload).unwrap();

    // Escaping symlink must never be mirrored.
    #[cfg(unix)]
    {
        let secret = rig._root_dir.path().join("outside_secret.txt");
        fs::write(&secret, b"OUTSIDE_SECRET").unwrap();
        std::os::unix::fs::symlink(&secret, rig.rw_dir.join("escape_link.txt")).unwrap();
    }

    // Populate other shares that are NOT in `remote_shares`.
    fs::write(rig.ro_dir.join("ro_file.txt"), b"not selected ro").unwrap();
    fs::write(rig.extra_dir.join("extra_file.txt"), b"not selected extra").unwrap();

    let cfg = MirrorConfig {
        device_id: rig.device_id.clone(),
        local_dir: rig.local_dir.clone(),
        remote_shares: vec!["rw".to_string()],
        mode: MirrorMode::PullOnly,
        max_file_size_mb: 1,
        enabled: true,
        auto_sync_interval_secs: 30,
    };

    let report1 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(report1.files_synced, 3);
    assert_eq!(report1.skipped_oversized, 1);
    assert_eq!(report1.conflicts, 0);
    assert_eq!(
        fs::read(rig.local_dir.join("rw/small.txt")).unwrap(),
        b"hello pull only"
    );
    assert_eq!(
        fs::read(rig.local_dir.join("rw/sub/deep/large.bin")).unwrap(),
        large_payload
    );
    assert_eq!(
        fs::read(rig.local_dir.join("rw/to_delete.txt")).unwrap(),
        b"ephemeral remote file"
    );
    assert!(!rig.local_dir.join("rw/oversized.bin").exists());
    assert!(!rig.local_dir.join("rw/escape_link.txt").exists());
    assert!(!rig.local_dir.join("ro").exists());
    assert!(!rig.local_dir.join("extra").exists());

    // Manifest is stored privately in `manifest_dir`, never inside `local_dir`.
    let manifest_file = manifest_path_for(&rig.manifest_dir, &rig.device_id);
    assert!(manifest_file.is_file());
    assert!(!rig
        .local_dir
        .join(manifest_file.file_name().unwrap())
        .exists());

    // Add an untracked local file (PullOnly must not delete files it never tracked).
    fs::write(rig.local_dir.join("rw/local_keep.txt"), b"keep me").unwrap();

    // Delete files and nested dir on remote.
    fs::remove_file(rig.rw_dir.join("to_delete.txt")).unwrap();
    fs::remove_dir_all(rig.rw_dir.join("sub")).unwrap();
    rig.client.invalidate_caches().await;

    let report2 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(report2.skipped_oversized, 1);
    assert!(!rig.local_dir.join("rw/to_delete.txt").exists());
    assert!(!rig.local_dir.join("rw/sub/deep/large.bin").exists());
    assert!(!rig.local_dir.join("rw/sub").exists());
    assert_eq!(
        fs::read(rig.local_dir.join("rw/local_keep.txt")).unwrap(),
        b"keep me"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_two_way_pushes_new_and_edited_and_pulls_remote_edits() {
    let rig = setup_live_rig().await;
    fs::write(rig.rw_dir.join("from_desktop.txt"), b"desktop v1").unwrap();

    let cfg = MirrorConfig {
        device_id: rig.device_id.clone(),
        local_dir: rig.local_dir.clone(),
        remote_shares: vec!["rw".to_string()],
        mode: MirrorMode::TwoWay,
        max_file_size_mb: 0,
        enabled: true,
        auto_sync_interval_secs: 30,
    };

    let rep1 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep1.files_synced, 1);
    assert_eq!(
        fs::read(rig.local_dir.join("rw/from_desktop.txt")).unwrap(),
        b"desktop v1"
    );

    // Local creates a nested multi-chunk file, a new note, and edits the pulled file.
    fs::create_dir_all(rig.local_dir.join("rw/extracted")).unwrap();
    let multi_chunk: Vec<u8> = (0..(620 * 1024))
        .map(|i| ((i * 19 + 3) & 0xFF) as u8)
        .collect();
    fs::write(
        rig.local_dir.join("rw/extracted/archive_item.bin"),
        &multi_chunk,
    )
    .unwrap();
    fs::write(rig.local_dir.join("rw/phone_note.txt"), b"created on phone").unwrap();
    fs::write(
        rig.local_dir.join("rw/from_desktop.txt"),
        b"edited on phone - extended version",
    )
    .unwrap();

    // Local symlink must be skipped safely during TwoWay walk.
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        rig.local_dir.join("rw/phone_note.txt"),
        rig.local_dir.join("rw/local_symlink.txt"),
    )
    .unwrap();

    let rep2 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep2.files_synced, 3);
    assert_eq!(rep2.conflicts, 0);
    assert!(!rig.rw_dir.join("local_symlink.txt").exists());
    assert_eq!(
        fs::read(rig.rw_dir.join("extracted/archive_item.bin")).unwrap(),
        multi_chunk
    );
    assert_eq!(
        fs::read(rig.rw_dir.join("phone_note.txt")).unwrap(),
        b"created on phone"
    );
    assert_eq!(
        fs::read(rig.rw_dir.join("from_desktop.txt")).unwrap(),
        b"edited on phone - extended version"
    );

    // Now desktop edits `phone_note.txt` and creates `desktop_reply.txt`.
    fs::write(
        rig.rw_dir.join("phone_note.txt"),
        b"created on phone -> updated on desktop",
    )
    .unwrap();
    fs::write(rig.rw_dir.join("desktop_reply.txt"), b"reply from pc").unwrap();
    rig.client.invalidate_caches().await;

    let rep3 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep3.files_synced, 2);
    assert_eq!(rep3.conflicts, 0);
    assert_eq!(
        fs::read(rig.local_dir.join("rw/phone_note.txt")).unwrap(),
        b"created on phone -> updated on desktop"
    );
    assert_eq!(
        fs::read(rig.local_dir.join("rw/desktop_reply.txt")).unwrap(),
        b"reply from pc"
    );

    // Propagate local deletion to remote and remote deletion to local.
    fs::remove_file(rig.local_dir.join("rw/phone_note.txt")).unwrap();
    fs::remove_file(rig.rw_dir.join("desktop_reply.txt")).unwrap();
    rig.client.invalidate_caches().await;

    let rep4 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep4.conflicts, 0);
    assert!(!rig.rw_dir.join("phone_note.txt").exists());
    assert!(!rig.local_dir.join("rw/desktop_reply.txt").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_two_way_on_readonly_share_increments_skipped_readonly() {
    let rig = setup_live_rig().await;
    fs::write(rig.ro_dir.join("readme.txt"), b"immutable host file").unwrap();

    let cfg = MirrorConfig {
        device_id: rig.device_id.clone(),
        local_dir: rig.local_dir.clone(),
        remote_shares: vec!["ro".to_string()],
        mode: MirrorMode::TwoWay,
        max_file_size_mb: 100,
        enabled: true,
        auto_sync_interval_secs: 30,
    };

    let rep1 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep1.files_synced, 1);
    assert_eq!(rep1.skipped_readonly, 0);

    // Create local new files (including inside a new subdir) and edit the RO baseline file locally.
    fs::write(rig.local_dir.join("ro/new_local.txt"), b"should not upload").unwrap();
    fs::create_dir_all(rig.local_dir.join("ro/new_subdir")).unwrap();
    fs::write(
        rig.local_dir.join("ro/new_subdir/nested.txt"),
        b"should not upload nested",
    )
    .unwrap();
    fs::write(rig.local_dir.join("ro/readme.txt"), b"local edit blocked").unwrap();

    let rep2 = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep2.skipped_readonly, 3);
    assert!(!rig.ro_dir.join("new_local.txt").exists());
    assert!(!rig.ro_dir.join("new_subdir").exists());
    assert_eq!(
        fs::read(rig.ro_dir.join("readme.txt")).unwrap(),
        b"immutable host file"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_two_way_dual_edit_conflict_preserves_local_copy() {
    let rig = setup_live_rig().await;
    fs::write(rig.rw_dir.join("shared.txt"), b"baseline v1").unwrap();

    let cfg = MirrorConfig {
        device_id: rig.device_id.clone(),
        local_dir: rig.local_dir.clone(),
        remote_shares: vec!["rw".to_string()],
        mode: MirrorMode::TwoWay,
        max_file_size_mb: 100,
        enabled: true,
        auto_sync_interval_secs: 30,
    };

    sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();

    // Edit both sides independently.
    fs::write(
        rig.local_dir.join("rw/shared.txt"),
        b"local phone edit preserved",
    )
    .unwrap();
    fs::write(
        rig.rw_dir.join("shared.txt"),
        b"remote desktop authoritative edit (longer)",
    )
    .unwrap();
    rig.client.invalidate_caches().await;

    let rep = sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    assert_eq!(rep.conflicts, 1);
    assert_eq!(rep.files_synced, 1);
    assert_eq!(
        fs::read(rig.local_dir.join("rw/shared.txt")).unwrap(),
        b"remote desktop authoritative edit (longer)"
    );

    // Find `<stem>.conflict-<unix>.<ext>` in `local_dir/rw`.
    let conflict_files: Vec<PathBuf> = fs::read_dir(rig.local_dir.join("rw"))
        .unwrap()
        .filter_map(|e| e.ok().map(|item| item.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("shared.conflict-") && n.ends_with(".txt"))
        })
        .collect();
    assert_eq!(conflict_files.len(), 1);
    assert_eq!(
        fs::read(&conflict_files[0]).unwrap(),
        b"local phone edit preserved"
    );
    assert!(rep.touched_local_paths.contains(&conflict_files[0]));
    assert!(rep
        .touched_local_paths
        .contains(&rig.local_dir.join("rw/shared.txt")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_validate_and_clear_mirror_local_dir() {
    let rig = setup_live_rig().await;
    fs::write(rig.rw_dir.join("doc.txt"), b"clean me").unwrap();

    let cfg = MirrorConfig {
        device_id: rig.device_id.clone(),
        local_dir: rig.local_dir.clone(),
        remote_shares: vec!["rw".to_string()],
        mode: MirrorMode::PullOnly,
        max_file_size_mb: 100,
        enabled: true,
        auto_sync_interval_secs: 30,
    };

    sync_mirror(rig.client.clone(), &cfg, &rig.manifest_dir)
        .await
        .unwrap();
    let manifest_path = manifest_path_for(&rig.manifest_dir, &rig.device_id);
    assert!(rig.local_dir.join("rw/doc.txt").is_file());
    assert!(manifest_path.is_file());

    // Refuse dangerous/relative/traversal roots.
    for bad in [
        "/",
        "/storage/emulated/0",
        "relative_dir",
        "/tmp/../etc",
        r"C:\",
        r"C:\Users",
    ] {
        assert!(validate_safe_mirror_dir(Path::new(bad)).is_err());
        assert!(clear_mirror_local_dir(Path::new(bad), &manifest_path).is_err());
    }
    assert!(manifest_path.is_file(), "manifest must remain untouched on refused clear");

    // Cleanly clear safe mirror directory and manifest.
    clear_mirror_local_dir(&rig.local_dir, &manifest_path).unwrap();
    assert!(!rig.local_dir.exists());
    assert!(!manifest_path.exists());

    // Idempotent when already removed.
    clear_mirror_local_dir(&rig.local_dir, &manifest_path).unwrap();
}
