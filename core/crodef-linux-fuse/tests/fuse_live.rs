#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crodef_client::{CrodefClientConfig, CrodefSftpClient};
use crodef_crypto::{DeviceIdentity, FileTrustStore};
use crodef_linux_fuse::{cleanup_stale_mount, is_mountpoint_active, mount_remote_fs};
use crodef_protocol::{CrodefServer, CrodefServerConfig, CrodefServerHandle};
use crodef_types::{
    AccessLevel, OsType, ShareBackend, ShareId, SharedFolder, TrustStoreBackend, TrustedDevice,
};
use crodef_vfs::{ShareRegistry, VirtualFs};
use tempfile::TempDir;

struct MountCleanupGuard {
    mountpoint: PathBuf,
}

impl Drop for MountCleanupGuard {
    fn drop(&mut self) {
        let _ = cleanup_stale_mount(&self.mountpoint);
    }
}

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

struct LiveTestRig {
    _root_dir: TempDir,
    rw_dir: PathBuf,
    mountpoint: PathBuf,
    _guard: MountCleanupGuard,
    server: CrodefServerHandle,
    client: Arc<CrodefSftpClient>,
}

async fn setup_live_rig() -> LiveTestRig {
    let root_dir = TempDir::new().unwrap();
    let rw_dir = root_dir.path().join("share_rw");
    let ro_dir = root_dir.path().join("share_ro");
    let hidden_dir = root_dir.path().join("share_hidden");
    let outside_dir = root_dir.path().join("outside_secret");
    let mount_parent = root_dir.path().join("mounts");
    let mountpoint = mount_parent.join("PeerNode");

    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(ro_dir.join("ro_sub")).unwrap();
    fs::create_dir_all(&hidden_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&mount_parent).unwrap();

    fs::write(rw_dir.join("existing.txt"), b"hello from server").unwrap();
    fs::write(rw_dir.join("overwrite.txt"), b"initial_longer_content").unwrap();
    fs::write(rw_dir.join("random.txt"), b"0123456789ABCDEF").unwrap();
    fs::write(rw_dir.join("trunc.txt"), b"abcdefghij").unwrap();

    fs::write(ro_dir.join("readme.txt"), b"read only content").unwrap();
    fs::write(hidden_dir.join("secret.txt"), b"hidden share secret").unwrap();

    let outside_secret = outside_dir.join("secret.txt");
    fs::write(&outside_secret, b"SECRET_OUTSIDE_DATA").unwrap();

    // Symlinks inside RW share pointing outside the share root.
    symlink(&outside_secret, rw_dir.join("escape_secret.txt")).unwrap();
    symlink(Path::new("/etc/hostname"), rw_dir.join("escape_etc")).unwrap();

    let server_id = DeviceIdentity::generate();
    let client_id = DeviceIdentity::generate();

    let server_trust =
        Arc::new(FileTrustStore::open(root_dir.path().join("server_trust.json")).unwrap());
    let client_trust =
        Arc::new(FileTrustStore::open(root_dir.path().join("client_trust.json")).unwrap());

    server_trust
        .upsert_device(trusted_from_identity(&client_id, "ClientLinux", OsType::Linux))
        .await
        .unwrap();
    client_trust
        .upsert_device(trusted_from_identity(&server_id, "ServerLinux", OsType::Linux))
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
            backend: ShareBackend::PosixPath(ro_dir),
            default_access: AccessLevel::ReadOnly,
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
        "ServerLinux",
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

    let guard = MountCleanupGuard {
        mountpoint: mountpoint.clone(),
    };

    LiveTestRig {
        _root_dir: root_dir,
        rw_dir,
        mountpoint,
        _guard: guard,
        server,
        client,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_fuse3_mount_crud_acl_and_symlink_blocking() {
    let rig = setup_live_rig().await;
    let mount = mount_remote_fs(
        rig.client.clone(),
        rig.mountpoint.clone(),
        Some("crodef-live-test".to_string()),
    )
    .await
    .expect("mount_remote_fs should succeed");

    assert_eq!(mount.mountpoint(), rig.mountpoint.as_path());
    assert!(mount.is_mounted());
    assert!(is_mountpoint_active(&rig.mountpoint));

    let mp = rig.mountpoint.clone();
    let rw_backing = rig.rw_dir.clone();

    tokio::task::spawn_blocking(move || {
        // 1. read_dir at virtual root (`/`): sees rw + ro, hides None share.
        let root_names: BTreeSet<String> = fs::read_dir(&mp)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            root_names,
            BTreeSet::from(["ro".to_string(), "rw".to_string()])
        );

        // 2. read_to_string existing files in rw and ro.
        assert_eq!(
            fs::read_to_string(mp.join("rw/existing.txt")).unwrap(),
            "hello from server"
        );
        assert_eq!(
            fs::read_to_string(mp.join("ro/readme.txt")).unwrap(),
            "read only content"
        );

        // 3. write new file + read back.
        fs::write(mp.join("rw/new_file.txt"), b"fresh FUSE payload").unwrap();
        assert_eq!(
            fs::read_to_string(mp.join("rw/new_file.txt")).unwrap(),
            "fresh FUSE payload"
        );
        assert_eq!(
            fs::read_to_string(rw_backing.join("new_file.txt")).unwrap(),
            "fresh FUSE payload"
        );

        // 4. overwrite existing file with shorter content (O_TRUNC) + verify no trailing bytes.
        fs::write(mp.join("rw/overwrite.txt"), b"short").unwrap();
        assert_eq!(
            fs::read_to_string(mp.join("rw/overwrite.txt")).unwrap(),
            "short"
        );

        // 5. random-offset overwrite + verify.
        {
            let mut f = OpenOptions::new()
                .write(true)
                .open(mp.join("rw/random.txt"))
                .unwrap();
            f.seek(SeekFrom::Start(4)).unwrap();
            f.write_all(b"ZZZZ").unwrap();
            f.flush().unwrap();
        }
        assert_eq!(
            fs::read_to_string(mp.join("rw/random.txt")).unwrap(),
            "0123ZZZZ89ABCDEF"
        );

        // 6. truncate via set_len + verify.
        {
            let f = OpenOptions::new()
                .write(true)
                .open(mp.join("rw/trunc.txt"))
                .unwrap();
            f.set_len(4).unwrap();
        }
        assert_eq!(fs::read_to_string(mp.join("rw/trunc.txt")).unwrap(), "abcd");

        // 7. create_dir, write nested file, rename file, rename directory (inode subtree update),
        //    remove_file, remove_dir.
        fs::create_dir(mp.join("rw/sub_dir")).unwrap();
        fs::write(mp.join("rw/sub_dir/nested.txt"), b"nested data").unwrap();
        fs::rename(
            mp.join("rw/sub_dir/nested.txt"),
            mp.join("rw/sub_dir/moved.txt"),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(mp.join("rw/sub_dir/nested.txt"))
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            fs::read_to_string(mp.join("rw/sub_dir/moved.txt")).unwrap(),
            "nested data"
        );

        // Rename parent directory and verify cached child path stays accessible.
        fs::rename(mp.join("rw/sub_dir"), mp.join("rw/moved_dir")).unwrap();
        assert_eq!(
            fs::read_to_string(mp.join("rw/moved_dir/moved.txt")).unwrap(),
            "nested data"
        );
        fs::remove_file(mp.join("rw/moved_dir/moved.txt")).unwrap();
        fs::remove_dir(mp.join("rw/moved_dir")).unwrap();
        assert_eq!(
            fs::metadata(mp.join("rw/moved_dir")).unwrap_err().kind(),
            ErrorKind::NotFound
        );

        // 8. Mutations inside ReadOnly share fail cleanly with PermissionDenied.
        assert_eq!(
            fs::write(mp.join("ro/new.txt"), b"nope")
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::write(mp.join("ro/readme.txt"), b"nope")
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            OpenOptions::new()
                .write(true)
                .open(mp.join("ro/readme.txt"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::create_dir(mp.join("ro/forbidden"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::remove_file(mp.join("ro/readme.txt"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::remove_dir(mp.join("ro/ro_sub")).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::rename(mp.join("ro/readme.txt"), mp.join("ro/renamed.txt"))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );

        // Mutations at virtual root `/` fail with PermissionDenied.
        assert_eq!(
            fs::create_dir(mp.join("new_share")).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::write(mp.join("root_file.txt"), b"nope")
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );

        // 9. Escaping symlinks are omitted from readdir and blocked on open/read.
        let rw_names: BTreeSet<String> = fs::read_dir(mp.join("rw"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!rw_names.contains("escape_secret.txt"));
        assert!(!rw_names.contains("escape_etc"));

        let err_secret = fs::read_to_string(mp.join("rw/escape_secret.txt")).unwrap_err();
        assert_eq!(err_secret.kind(), ErrorKind::PermissionDenied);
        let err_etc = fs::File::open(mp.join("rw/escape_etc")).unwrap_err();
        assert_eq!(err_etc.kind(), ErrorKind::PermissionDenied);
    })
    .await
    .unwrap();

    // 10. Cleanly unmount and verify mountpoint is no longer mounted.
    mount.unmount().await.expect("unmount should succeed");
    assert!(!is_mountpoint_active(&rig.mountpoint));

    rig.client.close().await;
    rig.server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drop_unmounts_cleanly_without_explicit_unmount() {
    let rig = setup_live_rig().await;
    {
        let mount = mount_remote_fs(
            rig.client.clone(),
            rig.mountpoint.clone(),
            Some("crodef-drop-test".to_string()),
        )
        .await
        .unwrap();
        assert!(mount.is_mounted());

        let mp = rig.mountpoint.clone();
        tokio::task::spawn_blocking(move || {
            assert!(fs::read_dir(&mp).unwrap().next().is_some());
        })
        .await
        .unwrap();
        // `mount` drops here without calling `.unmount().await`.
    }

    assert!(!is_mountpoint_active(&rig.mountpoint));

    rig.client.close().await;
    rig.server.shutdown();
}
