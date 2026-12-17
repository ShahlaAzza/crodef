use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use crodef_ffi::saf::SafBridgeDispatcher;
use crodef_ffi::{
    crodef_add_share, crodef_approve_sas_pairing, crodef_client_create, crodef_client_delete,
    crodef_client_mkdir, crodef_client_read_at, crodef_client_readdir, crodef_client_rename,
    crodef_client_stat, crodef_client_write_at, crodef_configure_mirror, crodef_desktop_env_status,
    crodef_disconnect_peer, crodef_get_state_json, crodef_init, crodef_inject_discovered_peer,
    crodef_join_qr_pairing, crodef_list_discovered_peers, crodef_list_mirrors,
    crodef_list_trusted_devices, crodef_mount_device, crodef_remove_discovered_peer,
    crodef_remove_mirror, crodef_remove_share, crodef_revoke_device,
    crodef_rotate_webdav_password, crodef_set_device_name, crodef_set_share_access,
    crodef_shutdown, crodef_start_host, crodef_start_qr_pairing, crodef_start_sas_pairing,
    crodef_stop_host, crodef_string_free, crodef_sync_mirror_now, crodef_unmount_device,
    CrodefNode, InitConfig,
};
use crodef_types::{
    AccessLevel, CrodefError, HostStorageBackend, Result, ShareId, VfsDirEntry, VfsMetadata,
    VfsNodeKind,
};
use serde_json::Value;
use tempfile::TempDir;

static FFI_LOCK: Mutex<()> = Mutex::new(());

struct ShutdownGuard;
impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        let ptr = crodef_shutdown();
        unsafe { crodef_string_free(ptr) };
    }
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("valid CString")
}

unsafe fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned null string pointer");
    let raw = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
    unsafe { crodef_string_free(ptr) };
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON {raw}: {e}"))
}

fn assert_ok(v: &Value) -> &Value {
    assert_eq!(
        v["ok"],
        Value::Bool(true),
        "expected ok=true, got: {v}"
    );
    &v["data"]
}

fn assert_err(v: &Value) -> (&str, &str) {
    assert_eq!(
        v["ok"],
        Value::Bool(false),
        "expected ok=false, got: {v}"
    );
    (
        v["error"]["code"].as_str().unwrap_or(""),
        v["error"]["message"].as_str().unwrap_or(""),
    )
}

#[test]
fn ffi_null_pointer_and_uninitialized_safety() {
    let _lock = FFI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = ShutdownGuard;

    unsafe {
        // Freeing null must be a safe no-op.
        crodef_string_free(std::ptr::null_mut());

        // Null config pointer -> clean EINVAL JSON error, no panic/UB.
        let v = take_json(crodef_init(std::ptr::null()));
        let (code, _) = assert_err(&v);
        assert_eq!(code, "EINVAL");

        // Uninitialized call -> clean ENOENT error.
        let st = take_json(crodef_get_state_json());
        assert_err(&st);

        // Null pointers on read_at/write_at/add_share/etc.
        let mut out_n: usize = 999;
        let r_null_out = take_json(crodef_client_read_at(
            cstr("dev").as_ptr(),
            cstr("/").as_ptr(),
            0,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
        ));
        assert_err(&r_null_out);

        let r_null_buf = take_json(crodef_client_read_at(
            cstr("dev").as_ptr(),
            cstr("/a").as_ptr(),
            0,
            std::ptr::null_mut(),
            16,
            &mut out_n,
        ));
        assert_eq!(out_n, 0);
        assert_err(&r_null_buf);

        let w_null_buf = take_json(crodef_client_write_at(
            cstr("dev").as_ptr(),
            cstr("/a").as_ptr(),
            0,
            std::ptr::null(),
            16,
            &mut out_n,
        ));
        assert_eq!(out_n, 0);
        assert_err(&w_null_buf);

        // Desktop env status works even before init.
        let env = take_json(crodef_desktop_env_status());
        let data = assert_ok(&env);
        assert!(data["os"].as_str().is_some());

        // Null pointers on mirror FFI symbols return clean EINVAL errors.
        assert_eq!(assert_err(&take_json(crodef_configure_mirror(std::ptr::null()))).0, "EINVAL");
        assert_eq!(assert_err(&take_json(crodef_remove_mirror(std::ptr::null(), false))).0, "EINVAL");
        assert_eq!(assert_err(&take_json(crodef_sync_mirror_now(std::ptr::null()))).0, "EINVAL");
        assert_err(&take_json(crodef_list_mirrors()));
        assert_err(&take_json(crodef_rotate_webdav_password()));
    }
}

#[test]
fn ffi_smoke_lifecycle_pairing_sharing_client_fs_and_revocation() {
    let _lock = FFI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = ShutdownGuard;

    let node_a_dir = TempDir::new().unwrap();
    let share_rw = node_a_dir.path().join("rw_docs");
    let share_ro = node_a_dir.path().join("ro_pics");
    let outside_dir = node_a_dir.path().join("outside");
    std::fs::create_dir_all(&share_rw).unwrap();
    std::fs::create_dir_all(&share_ro).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::fs::write(share_rw.join("hello.txt"), b"hello-from-host").unwrap();
    std::fs::write(share_ro.join("photo.bin"), b"RO_DATA").unwrap();
    std::fs::write(outside_dir.join("secret.txt"), b"OUTSIDE_SECRET").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside_dir.join("secret.txt"), share_rw.join("escape_link"))
        .unwrap();

    unsafe {
        // 1. Initialize Node A via C ABI
        let init_cfg = serde_json::json!({
            "data_dir": node_a_dir.path().join("state"),
            "device_name": "SmokeNodeA",
            "bind_ip": "127.0.0.1",
            "advertise_ip": "127.0.0.1",
            "sftp_port": 0,
            "pair_port": 0,
            "enable_mdns": false
        });
        let init_res = take_json(crodef_init(cstr(&init_cfg.to_string()).as_ptr()));
        let init_data = assert_ok(&init_res);
        let node_a_id = init_data["device_id"].as_str().unwrap().to_string();
        assert_eq!(init_data["device_name"], "SmokeNodeA");

        // Idempotent re-attach + rename
        let renamed = take_json(crodef_set_device_name(cstr("NodeA-Renamed").as_ptr()));
        assert_eq!(assert_ok(&renamed)["device_name"], "NodeA-Renamed");

        // 2. Start Host & configure RW + RO shares
        let host_res = take_json(crodef_start_host());
        let host_data = assert_ok(&host_res);
        let host_port = host_data["port"].as_u64().unwrap() as u16;
        assert!(host_port > 0);

        let rw_res = take_json(crodef_add_share(
            cstr(
                &serde_json::json!({
                    "name": "Docs",
                    "path": share_rw,
                    "default_access": "none"
                })
                .to_string(),
            )
            .as_ptr(),
        ));
        let rw_share_id = assert_ok(&rw_res)["id"].as_str().unwrap().to_string();

        let ro_res = take_json(crodef_add_share(
            cstr(
                &serde_json::json!({
                    "name": "Pics",
                    "path": share_ro,
                    "default_access": "read_only"
                })
                .to_string(),
            )
            .as_ptr(),
        ));
        let ro_share_id = assert_ok(&ro_res)["id"].as_str().unwrap().to_string();

        // 3. Start QR pairing on Node A, then simulate Peer B joining over pairing TCP + SSH
        let qr_res = take_json(crodef_start_qr_pairing(0));
        let qr_uri = assert_ok(&qr_res)["qr_uri"].as_str().unwrap().to_string();
        assert!(qr_uri.starts_with("crodef://pair?"));

        // Spin up a peer identity/trust store in a separate directory to pair with Node A
        let peer_b_dir = TempDir::new().unwrap();
        let peer_b_id = crodef_crypto::DeviceIdentity::generate();
        let peer_b_trust = Arc::new(
            crodef_crypto::FileTrustStore::open(
                peer_b_dir.path().join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
            )
            .unwrap(),
        );
        let peer_b_pair_id = crodef_protocol::PairingIdentity::from_device_identity(
            &peer_b_id,
            "PeerB",
            crodef_types::OsType::Linux,
            22440,
        );
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let parsed_qr = crodef_crypto::parse_pairing_uri_checked(&qr_uri, now_secs).unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let paired_a = rt
            .block_on(crodef_protocol::PairingClient::pair_qr(
                peer_b_pair_id,
                peer_b_trust.clone(),
                &parsed_qr,
            ))
            .unwrap();
        assert_eq!(paired_a.id.as_str(), node_a_id);

        // Give Node A's pairing outcome task a moment to persist Peer B
        std::thread::sleep(std::time::Duration::from_millis(50));
        let trusted_res = take_json(crodef_list_trusted_devices());
        let trusted_arr = assert_ok(&trusted_res).as_array().unwrap();
        assert!(trusted_arr
            .iter()
            .any(|d| d["id"].as_str() == Some(peer_b_id.device_id().as_str())));

        // Also test Peer B's view via Node A's client FS by making Node A trust itself OR
        // shutting down Node A, starting Node B as global FFI node, and exercising full C ABI
        // client_readdir / read_at / write_at / create / mkdir / rename / delete against Node A?
        // Wait: Node B needs Node A's server running! So let's keep Node B as the global FFI node
        // while keeping Node A's server running? No, we can test the FULL C ABI client_fs right
        // against a second `CrodefServer` (Peer B acting as SFTP host) while Node A is global!
        // Let's also grant Peer B ReadWrite on Docs via crodef_set_share_access and verify Peer B
        // can read/write Docs over SFTP, AND verify Node A's C ABI client_* works against Peer B!
        let set_acl = take_json(crodef_set_share_access(
            cstr(&rw_share_id).as_ptr(),
            cstr(peer_b_id.device_id().as_str()).as_ptr(),
            cstr("read_write").as_ptr(),
        ));
        assert_ok(&set_acl);

        // Start Peer B's SFTP server with RW + RO shares so Node A calls ALL C ABI client_* APIs on Peer B!
        let peer_b_rw = peer_b_dir.path().join("b_rw");
        let peer_b_ro = peer_b_dir.path().join("b_ro");
        std::fs::create_dir_all(&peer_b_rw).unwrap();
        std::fs::create_dir_all(&peer_b_ro).unwrap();
        std::fs::write(peer_b_rw.join("seed.txt"), b"0123456789").unwrap();
        std::fs::write(peer_b_ro.join("locked.txt"), b"immutable").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside_dir.join("secret.txt"),
            peer_b_rw.join("escape_link"),
        )
        .unwrap();

        let peer_b_shares = Arc::new(
            crodef_vfs::ShareRegistry::open(
                peer_b_dir.path().join(crodef_vfs::DEFAULT_SHARES_FILENAME),
            )
            .unwrap(),
        );
        let peer_b_vfs = Arc::new(crodef_vfs::VirtualFs::with_trust_store(
            peer_b_shares.clone(),
            peer_b_trust.clone(),
        ));
        let peer_b_addr = rt.block_on(async {
            peer_b_shares
                .add_share(crodef_types::SharedFolder {
                    id: ShareId::new("b_rw"),
                    name: "Work".into(),
                    backend: crodef_types::ShareBackend::PosixPath(peer_b_rw.clone()),
                    default_access: AccessLevel::ReadWrite,
                    per_device_access: BTreeMap::new(),
                    enabled: true,
                })
                .await
                .unwrap();
            peer_b_shares
                .add_share(crodef_types::SharedFolder {
                    id: ShareId::new("b_ro"),
                    name: "Archive".into(),
                    backend: crodef_types::ShareBackend::PosixPath(peer_b_ro.clone()),
                    default_access: AccessLevel::ReadOnly,
                    per_device_access: BTreeMap::new(),
                    enabled: true,
                })
                .await
                .unwrap();
            let srv = crodef_protocol::CrodefServer::start(crodef_protocol::CrodefServerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                "PeerB",
                crodef_types::OsType::Linux,
                *peer_b_id.seed_bytes(),
                peer_b_trust.clone(),
                peer_b_vfs,
            ))
            .await
            .unwrap();
            let addr = srv.local_addr();
            // Keep server alive until test ends by leaking handle in test scope? Better: store handle!
            (srv, addr)
        });
        let (peer_b_server, peer_b_sftp_addr) = peer_b_addr;
        let peer_b_dev_str = peer_b_id.device_id().as_str().to_string();

        // Inject Peer B's discovered SFTP port into Node A via C ABI
        let inject_res = take_json(crodef_inject_discovered_peer(
            cstr(
                &serde_json::json!({
                    "device_id": peer_b_dev_str,
                    "name": "PeerB",
                    "os": "linux",
                    "ip": "127.0.0.1",
                    "sftp_port": peer_b_sftp_addr.port()
                })
                .to_string(),
            )
            .as_ptr(),
        ));
        assert_ok(&inject_res);

        let disc_list = take_json(crodef_list_discovered_peers());
        assert_eq!(assert_ok(&disc_list).as_array().unwrap().len(), 1);

        // 4. Exercise ALL C ABI Client FS operations from Node A -> Peer B
        let root_ls = take_json(crodef_client_readdir(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/").as_ptr(),
        ));
        let root_entries = assert_ok(&root_ls).as_array().unwrap();
        let names: Vec<&str> = root_entries
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["Archive", "Work"]);

        let stat_res = take_json(crodef_client_stat(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/seed.txt").as_ptr(),
        ));
        assert_eq!(assert_ok(&stat_res)["size"], 10);

        let mut read_buf = vec![0u8; 64];
        let mut out_read: usize = 0;
        let read_res = take_json(crodef_client_read_at(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/seed.txt").as_ptr(),
            4,
            read_buf.as_mut_ptr(),
            read_buf.len(),
            &mut out_read,
        ));
        assert_ok(&read_res);
        assert_eq!(out_read, 6);
        assert_eq!(&read_buf[..out_read], b"456789");

        // Create file, write at offset, read back, mkdir, rename, delete
        assert_ok(&take_json(crodef_client_mkdir(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/sub").as_ptr(),
        )));
        assert_ok(&take_json(crodef_client_create(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/sub/note.txt").as_ptr(),
            false,
        )));

        let payload = b"crodef-ffi-write";
        let mut out_written: usize = 0;
        let write_res = take_json(crodef_client_write_at(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/sub/note.txt").as_ptr(),
            0,
            payload.as_ptr(),
            payload.len(),
            &mut out_written,
        ));
        assert_ok(&write_res);
        assert_eq!(out_written, payload.len());

        let mut verify_buf = vec![0u8; 64];
        let mut verify_read: usize = 0;
        assert_ok(&take_json(crodef_client_read_at(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/sub/note.txt").as_ptr(),
            7,
            verify_buf.as_mut_ptr(),
            verify_buf.len(),
            &mut verify_read,
        )));
        assert_eq!(&verify_buf[..verify_read], b"ffi-write");

        assert_ok(&take_json(crodef_client_rename(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/sub/note.txt").as_ptr(),
            cstr("/Work/sub/renamed.txt").as_ptr(),
        )));
        assert_ok(&take_json(crodef_client_delete(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Work/sub").as_ptr(),
            true,
        )));
        assert!(!peer_b_rw.join("sub").exists());

        // ReadOnly share denies writes
        let ro_write = take_json(crodef_client_write_at(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/Archive/locked.txt").as_ptr(),
            0,
            b"bad".as_ptr(),
            3,
            &mut out_written,
        ));
        assert_err(&ro_write);

        // Symlink escape blocked
        #[cfg(unix)]
        {
            let sym_read = take_json(crodef_client_read_at(
                cstr(&peer_b_dev_str).as_ptr(),
                cstr("/Work/escape_link").as_ptr(),
                0,
                verify_buf.as_mut_ptr(),
                verify_buf.len(),
                &mut verify_read,
            ));
            assert_err(&sym_read);
        }

        // 5. Exercise desktop mount/unmount via C ABI when FUSE3 is available
        let env_status = take_json(crodef_desktop_env_status());
        let env_data = assert_ok(&env_status);
        if env_data["fuse_supported"] == true
            && env_data["dev_fuse_available"] == true
            && env_data["fusermount3_available"] == true
        {
            let mnt_dir = node_a_dir.path().join("fuse_mnt");
            let opts = serde_json::json!({ "mountpoint": mnt_dir }).to_string();
            let mnt_res = take_json(crodef_mount_device(
                cstr(&peer_b_dev_str).as_ptr(),
                cstr(&opts).as_ptr(),
            ));
            let mnt_data = assert_ok(&mnt_res);
            assert_eq!(mnt_data["mounted"], true);
            assert_eq!(
                std::fs::read_to_string(mnt_dir.join("Work").join("seed.txt")).unwrap(),
                "0123456789"
            );
            let unmnt_res = take_json(crodef_unmount_device(cstr(&peer_b_dev_str).as_ptr()));
            assert_eq!(assert_ok(&unmnt_res)["unmounted"], true);
        }

        // Also test crodef_join_qr_pairing directly against an ephemeral PairingServer on Peer C
        let peer_c_dir = TempDir::new().unwrap();
        let peer_c_id = crodef_crypto::DeviceIdentity::generate();
        let peer_c_trust = Arc::new(
            crodef_crypto::FileTrustStore::open(
                peer_c_dir.path().join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
            )
            .unwrap(),
        );
        let peer_c_pair_id = crodef_protocol::PairingIdentity::from_device_identity(
            &peer_c_id,
            "PeerC",
            crodef_types::OsType::Windows,
            22440,
        );
        let (mut c_handle, c_qr) = rt
            .block_on(async {
                let mut p_cfg = crodef_protocol::PairingWindowConfig::new(
                    "127.0.0.1:0".parse().unwrap(),
                );
                p_cfg.advertise_ip = Some("127.0.0.1".parse().unwrap());
                crodef_protocol::PairingServer::open_qr(peer_c_pair_id, peer_c_trust.clone(), p_cfg)
                    .await
            })
            .unwrap();
        let join_res = take_json(crodef_join_qr_pairing(cstr(&c_qr.to_uri()).as_ptr()));
        assert_eq!(
            assert_ok(&join_res)["id"].as_str(),
            Some(peer_c_id.device_id().as_str())
        );
        let c_outcome = rt.block_on(c_handle.next_outcome()).unwrap().unwrap();
        assert_eq!(c_outcome.id.as_str(), node_a_id);
        c_handle.cancel();

        // 6. Remove discovered peer, remove shares, revoke peer B, stop host, shutdown
        assert_eq!(
            assert_ok(&take_json(crodef_remove_discovered_peer(
                cstr(&peer_b_dev_str).as_ptr(),
            )))["removed"],
            Value::Bool(true)
        );
        assert_ok(&take_json(crodef_remove_share(cstr(&ro_share_id).as_ptr())));
        assert_ok(&take_json(crodef_remove_share(cstr(&rw_share_id).as_ptr())));

        assert_eq!(
            assert_ok(&take_json(crodef_revoke_device(
                cstr(&peer_b_dev_str).as_ptr(),
            )))["revoked"],
            Value::Bool(true)
        );

        // Revoked peer cannot be queried anymore
        let post_revoke = take_json(crodef_client_stat(
            cstr(&peer_b_dev_str).as_ptr(),
            cstr("/").as_ptr(),
        ));
        assert_err(&post_revoke);

        assert_eq!(assert_ok(&take_json(crodef_stop_host()))["stopped"], true);
        peer_b_server.shutdown();

        let state_after = take_json(crodef_get_state_json());
        assert_eq!(assert_ok(&state_after)["host_running"], false);
        assert_eq!(
            assert_ok(&state_after)["active_sessions"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        let shutdown_res = take_json(crodef_shutdown());
        assert_eq!(assert_ok(&shutdown_res)["shutdown"], true);
    }
}

#[test]
fn ffi_sas_pairing_and_custom_saf_backend_hook() {
    let _lock = FFI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = ShutdownGuard;

    let node_dir = TempDir::new().unwrap();
    let peer_dir = TempDir::new().unwrap();

    unsafe {
        let init_cfg = serde_json::json!({
            "data_dir": node_dir.path(),
            "device_name": "SasHost",
            "bind_ip": "127.0.0.1",
            "advertise_ip": "127.0.0.1",
            "sftp_port": 0,
            "pair_port": 0,
            "enable_mdns": false
        });
        assert_ok(&take_json(crodef_init(
            cstr(&init_cfg.to_string()).as_ptr(),
        )));

        // Register a mock SafBridgeDispatcher + AndroidSaf share to prove HostStorageBackend hook
        // works end-to-end through VirtualFs + CrodefServer.
        struct MockSafDispatcher;
        #[async_trait]
        impl SafBridgeDispatcher for MockSafDispatcher {
            async fn stat(&self, _tree_uri: &str, rel_path: &Path) -> Result<VfsMetadata> {
                if rel_path.as_os_str().is_empty() {
                    Ok(VfsMetadata::directory(100))
                } else if rel_path == Path::new("saf_hello.txt") {
                    Ok(VfsMetadata::file(7, 100))
                } else {
                    Err(CrodefError::NotFound("not found".into()))
                }
            }
            async fn readdir(&self, _tree_uri: &str, _rel_path: &Path) -> Result<Vec<VfsDirEntry>> {
                Ok(vec![VfsDirEntry {
                    name: "saf_hello.txt".into(),
                    metadata: VfsMetadata::file(7, 100),
                }])
            }
            async fn read_at(
                &self,
                _tree_uri: &str,
                rel_path: &Path,
                offset: u64,
                len: u32,
            ) -> Result<Vec<u8>> {
                if rel_path == Path::new("saf_hello.txt") {
                    let data = b"SAF_OK!";
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len as usize).min(data.len());
                    Ok(data[start..end].to_vec())
                } else {
                    Err(CrodefError::NotFound("not found".into()))
                }
            }
            async fn write_at(&self, _: &str, _: &Path, _: u64, _: &[u8]) -> Result<u32> {
                Err(CrodefError::Unsupported("ro".into()))
            }
            async fn create_file(&self, _: &str, _: &Path, _: u32, _: bool) -> Result<()> {
                Err(CrodefError::Unsupported("ro".into()))
            }
            async fn mkdir(&self, _: &str, _: &Path, _: u32) -> Result<()> {
                Err(CrodefError::Unsupported("ro".into()))
            }
            async fn remove_file(&self, _: &str, _: &Path) -> Result<()> {
                Err(CrodefError::Unsupported("ro".into()))
            }
            async fn remove_dir(&self, _: &str, _: &Path) -> Result<()> {
                Err(CrodefError::Unsupported("ro".into()))
            }
            async fn rename(&self, _: &str, _: &Path, _: &Path) -> Result<()> {
                Err(CrodefError::Unsupported("ro".into()))
            }
            async fn truncate(&self, _: &str, _: &Path, _: u64) -> Result<()> {
                Err(CrodefError::Unsupported("ro".into()))
            }
        }

        let node = CrodefNode::global().unwrap();
        node.register_saf_dispatcher(Arc::new(MockSafDispatcher))
            .unwrap();

        assert_ok(&take_json(crodef_add_share(
            cstr(
                &serde_json::json!({
                    "name": "AndroidDCIM",
                    "tree_uri": "content://com.android.externalstorage.documents/tree/primary%3ADCIM",
                    "default_access": "read_only"
                })
                .to_string(),
            )
            .as_ptr(),
        )));

        let host_data = take_json(crodef_start_host());
        let host_port = assert_ok(&host_data)["port"].as_u64().unwrap() as u16;
        let host_id = assert_ok(&host_data)["device_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Start SAS listener on global node
        let sas_listen = take_json(crodef_start_sas_pairing(
            cstr(r#"{"mode":"listen","port":0}"#).as_ptr(),
        ));
        let sas_data = assert_ok(&sas_listen);
        let session_id = sas_data["session_id"].as_str().unwrap().to_string();
        let pair_port = sas_data["port"].as_u64().unwrap() as u16;

        // Connect Peer B as SAS initiator
        let peer_id = crodef_crypto::DeviceIdentity::generate();
        let peer_trust = Arc::new(
            crodef_crypto::FileTrustStore::open(
                peer_dir.path().join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
            )
            .unwrap(),
        );
        let peer_pair_id = crodef_protocol::PairingIdentity::from_device_identity(
            &peer_id,
            "SasPeerB",
            crodef_types::OsType::Android,
            22440,
        );

        let (code_tx, code_rx) = std::sync::mpsc::channel::<String>();
        let handler = Arc::new(crodef_protocol::FnSasApprovalHandler(
            move |prompt: crodef_protocol::SasPrompt| {
                let tx = code_tx.clone();
                async move {
                    let _ = tx.send(prompt.sas_code);
                    true
                }
            },
        ));

        let target: std::net::SocketAddr = format!("127.0.0.1:{pair_port}").parse().unwrap();
        let join_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(crodef_protocol::PairingClient::pair_sas(
                peer_pair_id,
                peer_trust,
                target,
                handler,
            ))
        });

        let peer_sas_code = code_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();

        // Wait briefly for host pending_sas to populate
        let mut host_sas_code = String::new();
        for _ in 0..50 {
            let st = take_json(crodef_get_state_json());
            if let Some(arr) = assert_ok(&st)["pending_sas"].as_array() {
                if let Some(first) = arr.first() {
                    host_sas_code = first["sas_code"].as_str().unwrap().to_string();
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(host_sas_code, peer_sas_code);

        // Approve on host via C ABI
        assert_ok(&take_json(crodef_approve_sas_pairing(
            cstr(&session_id).as_ptr(),
            true,
        )));

        let paired_host = join_handle.join().unwrap().unwrap();
        assert_eq!(paired_host.id.as_str(), host_id);

        // Now Peer B connects over real SSH2/SFTP and reads `/AndroidDCIM/saf_hello.txt` served
        // by our MockSafDispatcher through VirtualFs!
        let peer_trust_reloaded = Arc::new(
            crodef_crypto::FileTrustStore::open(
                peer_dir.path().join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (client, saf_bytes) = rt.block_on(async {
            let mut cfg = crodef_client::CrodefClientConfig::from_identity(
                crodef_types::DeviceId::new(host_id),
                vec![format!("127.0.0.1:{host_port}").parse().unwrap()],
                &peer_id,
                peer_trust_reloaded,
            );
            cfg.auto_reconnect = false;
            let client = crodef_client::CrodefSftpClient::connect(cfg).await.unwrap();
            use crodef_types::RemoteFsClient;
            let data = client.read_at("/AndroidDCIM/saf_hello.txt", 0, 32).await.unwrap();
            (client, data)
        });
        assert_eq!(saf_bytes, b"SAF_OK!");

        // Verify active_sessions observability & crodef_disconnect_peer via C ABI.
        let active_st = take_json(crodef_get_state_json());
        let active_sessions = assert_ok(&active_st)["active_sessions"].as_array().unwrap();
        assert_eq!(active_sessions.len(), 1);
        assert_eq!(
            active_sessions[0]["device_id"].as_str(),
            Some(peer_id.device_id().as_str())
        );
        assert_eq!(active_sessions[0]["device_name"].as_str(), Some("SasPeerB"));
        assert!(active_sessions[0]["remote_addr"].as_str().is_some());
        assert!(active_sessions[0]["connected_at_unix"].as_u64().unwrap() > 0);
        assert!(active_sessions[0]["bytes_read"].as_u64().unwrap() >= 7);
        assert_eq!(active_sessions[0]["bytes_written"].as_u64().unwrap(), 0);

        let disc_res = take_json(crodef_disconnect_peer(
            cstr(peer_id.device_id().as_str()).as_ptr(),
        ));
        assert_eq!(assert_ok(&disc_res)["disconnected"].as_u64().unwrap(), 1);

        let after_disc = take_json(crodef_get_state_json());
        assert!(assert_ok(&after_disc)["active_sessions"]
            .as_array()
            .unwrap()
            .is_empty());

        rt.block_on(client.close());

        // Also test HostStorageBackend custom registration API directly
        struct DummyBackend;
        #[async_trait]
        impl HostStorageBackend for DummyBackend {
            async fn stat(&self, _: &Path) -> Result<VfsMetadata> {
                Ok(VfsMetadata::directory(0))
            }
            async fn readdir(&self, _: &Path) -> Result<Vec<VfsDirEntry>> {
                Ok(Vec::new())
            }
            async fn read_at(&self, _: &Path, _: u64, _: u32) -> Result<Vec<u8>> {
                Ok(Vec::new())
            }
            async fn write_at(&self, _: &Path, _: u64, _: &[u8]) -> Result<u32> {
                Ok(0)
            }
            async fn create_file(&self, _: &Path, _: u32, _: bool) -> Result<()> {
                Ok(())
            }
            async fn mkdir(&self, _: &Path, _: u32) -> Result<()> {
                Ok(())
            }
            async fn remove_file(&self, _: &Path) -> Result<()> {
                Ok(())
            }
            async fn remove_dir(&self, _: &Path) -> Result<()> {
                Ok(())
            }
            async fn rename(&self, _: &Path, _: &Path) -> Result<()> {
                Ok(())
            }
            async fn truncate(&self, _: &Path, _: u64) -> Result<()> {
                Ok(())
            }
        }
        node.register_host_storage_backend(ShareId::new("custom"), Arc::new(DummyBackend));
        let _ = PathBuf::from(".");
        let _ = VfsNodeKind::File;
        let _ = InitConfig::default();

        assert_ok(&take_json(crodef_shutdown()));
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn send_loopback_http(port: u16, req: &str) -> std::io::Result<String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    Ok(buf)
}

#[test]
fn ffi_webdav_mount_info_serialization_and_options_input() {
    let empty_opts: crodef_ffi::mounts::MountOptionsInput =
        serde_json::from_str("{}").unwrap();
    assert_eq!(empty_opts.webdav_port, None);
    assert_eq!(empty_opts.webdav_auth_required, None);

    let custom_opts: crodef_ffi::mounts::MountOptionsInput =
        serde_json::from_str(r#"{"webdav_port":18080,"webdav_auth_required":false}"#).unwrap();
    assert_eq!(custom_opts.webdav_port, Some(18080));
    assert_eq!(custom_opts.webdav_auth_required, Some(false));

    let desktop_info = crodef_ffi::mounts::MountInfo {
        device_id: "dev-linux".into(),
        device_name: "Workstation".into(),
        location: "/home/user/Crodef/Workstation".into(),
        mounted: true,
        drive_letter: None,
        mount_kind: Some("fuse3".into()),
        webdav_url: None,
        webdav_username: None,
        webdav_password: None,
    };
    let desktop_json = serde_json::to_value(&desktop_info).unwrap();
    assert_eq!(desktop_json["mount_kind"], "fuse3");
    assert!(desktop_json.get("webdav_url").is_none());
    assert!(desktop_json.get("webdav_username").is_none());
    assert!(desktop_json.get("webdav_password").is_none());
    assert!(desktop_json.get("drive_letter").is_none());

    let webdav_info = crodef_ffi::mounts::MountInfo {
        device_id: "dev-android".into(),
        device_name: "Pixel".into(),
        location: "http://127.0.0.1:28440/".into(),
        mounted: true,
        drive_letter: None,
        mount_kind: Some("android_webdav".into()),
        webdav_url: Some("http://127.0.0.1:28440/".into()),
        webdav_username: Some("crodef".into()),
        webdav_password: Some("AbCdEfGhIjKlMnOp".into()),
    };
    let webdav_json = serde_json::to_value(&webdav_info).unwrap();
    assert_eq!(webdav_json["mount_kind"], "android_webdav");
    assert_eq!(webdav_json["webdav_url"], "http://127.0.0.1:28440/");
    assert_eq!(webdav_json["webdav_username"], "crodef");
    assert_eq!(webdav_json["webdav_password"], "AbCdEfGhIjKlMnOp");
}

#[test]
fn ffi_mount_peer_webdav_live_and_unmount_all() {
    let _lock = FFI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = ShutdownGuard;

    let node_dir = TempDir::new().unwrap();
    let peer_dir = TempDir::new().unwrap();
    let peer_share = peer_dir.path().join("docs");
    std::fs::create_dir_all(&peer_share).unwrap();
    std::fs::write(peer_share.join("readme.txt"), b"webdav-ffi-ok").unwrap();

    // Start local node via C ABI and verify unmount_all() on empty mount table returns 0.
    let init_cfg = serde_json::json!({
        "data_dir": node_dir.path().join("state"),
        "device_name": "WebDavTestNode",
        "bind_ip": "127.0.0.1",
        "advertise_ip": "127.0.0.1",
        "sftp_port": 0,
        "pair_port": 0,
        "enable_mdns": false
    });
    unsafe {
        assert_ok(&take_json(crodef_init(
            cstr(&init_cfg.to_string()).as_ptr(),
        )));
    }
    let node = CrodefNode::global().unwrap();
    assert_eq!(node.unmount_all().unwrap(), 0);

    // Pair node with Peer B's CrodefServer and exercise mount_peer_webdav live.
    let peer_id = crodef_crypto::DeviceIdentity::generate();
    let peer_trust = Arc::new(
        crodef_crypto::FileTrustStore::open(
            peer_dir.path().join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
        )
        .unwrap(),
    );
    let peer_pair_id = crodef_protocol::PairingIdentity::from_device_identity(
        &peer_id,
        "WebDavPeer",
        crodef_types::OsType::Linux,
        22440,
    );

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (mut pair_handle, pair_qr) = rt
        .block_on(async {
            let mut p_cfg =
                crodef_protocol::PairingWindowConfig::new("127.0.0.1:0".parse().unwrap());
            p_cfg.advertise_ip = Some("127.0.0.1".parse().unwrap());
            crodef_protocol::PairingServer::open_qr(peer_pair_id, peer_trust.clone(), p_cfg).await
        })
        .unwrap();
    unsafe {
        assert_ok(&take_json(crodef_join_qr_pairing(
            cstr(&pair_qr.to_uri()).as_ptr(),
        )));
    }
    let _paired_node = rt.block_on(pair_handle.next_outcome()).unwrap().unwrap();
    pair_handle.cancel();

    let (peer_server, client, peer_dev_str) = rt.block_on(async {
        let node_pub = crodef_crypto::DeviceIdentity::load_from_file(
            node_dir
                .path()
                .join("state")
                .join(crodef_crypto::DEFAULT_IDENTITY_FILENAME),
        )
        .unwrap();
        let node_trust = Arc::new(
            crodef_crypto::FileTrustStore::open(
                node_dir
                    .path()
                    .join("state")
                    .join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
            )
            .unwrap(),
        );

        let peer_shares = Arc::new(
            crodef_vfs::ShareRegistry::open(
                peer_dir.path().join(crodef_vfs::DEFAULT_SHARES_FILENAME),
            )
            .unwrap(),
        );
        peer_shares
            .add_share(crodef_types::SharedFolder {
                id: ShareId::new("dav_docs"),
                name: "Docs".into(),
                backend: crodef_types::ShareBackend::PosixPath(peer_share.clone()),
                default_access: AccessLevel::ReadWrite,
                per_device_access: BTreeMap::new(),
                enabled: true,
            })
            .await
            .unwrap();
        let peer_vfs = Arc::new(crodef_vfs::VirtualFs::with_trust_store(
            peer_shares,
            peer_trust.clone(),
        ));
        let srv = crodef_protocol::CrodefServer::start(crodef_protocol::CrodefServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "WebDavPeer",
            crodef_types::OsType::Linux,
            *peer_id.seed_bytes(),
            peer_trust.clone(),
            peer_vfs,
        ))
        .await
        .unwrap();
        let sftp_addr = srv.local_addr();

        let mut cfg = crodef_client::CrodefClientConfig::from_identity(
            peer_id.device_id().clone(),
            vec![sftp_addr],
            &node_pub,
            node_trust,
        );
        cfg.auto_reconnect = false;
        let client: Arc<dyn crodef_types::RemoteFsClient> =
            Arc::new(crodef_client::CrodefSftpClient::connect(cfg).await.unwrap());
        (srv, client, peer_id.device_id().as_str().to_string())
    });

    // 1. Authenticated WebDAV mount via mount_peer_webdav helper.
    let handle = rt
        .block_on(crodef_ffi::mounts::mount_peer_webdav(
            client.clone(),
            "WebDavPeer",
            crodef_ffi::mounts::MountOptionsInput {
                webdav_port: Some(0),
                webdav_auth_required: Some(true),
                ..Default::default()
            },
        ))
        .unwrap();
    let info = crodef_ffi::mounts::webdav_mount_info(&peer_dev_str, "WebDavPeer", &handle);
    assert!(info.mounted);
    assert_eq!(info.mount_kind.as_deref(), Some("android_webdav"));
    assert_eq!(info.location, handle.url());
    assert!(info.location.starts_with("http://127.0.0.1:"));
    let user = info.webdav_username.as_deref().unwrap();
    let pass = info.webdav_password.as_deref().unwrap();
    assert_eq!(user, "crodef");
    assert_eq!(pass.len(), 16);

    let unauth_resp = send_loopback_http(
        handle.port(),
        "OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(unauth_resp.starts_with("HTTP/1.1 401 "), "{unauth_resp}");

    let auth_header = encode_base64(format!("{user}:{pass}").as_bytes());
    let auth_resp = send_loopback_http(
        handle.port(),
        &format!(
            "GET /Docs/readme.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth_header}\r\nConnection: close\r\n\r\n"
        ),
    )
    .unwrap();
    assert!(auth_resp.starts_with("HTTP/1.1 200 "), "{auth_resp}");
    assert!(auth_resp.ends_with("webdav-ffi-ok"), "{auth_resp}");

    let closed_port = handle.port();
    rt.block_on(handle.unmount()).unwrap();
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", closed_port)).is_err(),
        "WebDAV listener port {closed_port} should close after unmount"
    );

    // 2. Unauthenticated WebDAV mount omits credentials and responds to PROPFIND.
    let noauth_handle = rt
        .block_on(crodef_ffi::mounts::mount_peer_webdav(
            client,
            "WebDavPeer",
            crodef_ffi::mounts::MountOptionsInput {
                webdav_port: Some(0),
                webdav_auth_required: Some(false),
                ..Default::default()
            },
        ))
        .unwrap();
    let noauth_info =
        crodef_ffi::mounts::webdav_mount_info(&peer_dev_str, "WebDavPeer", &noauth_handle);
    assert_eq!(noauth_info.webdav_username, None);
    assert_eq!(noauth_info.webdav_password, None);
    let prop_resp = send_loopback_http(
        noauth_handle.port(),
        "PROPFIND / HTTP/1.1\r\nHost: 127.0.0.1\r\nDepth: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert!(prop_resp.starts_with("HTTP/1.1 207 "), "{prop_resp}");
    assert!(prop_resp.contains("Docs"), "{prop_resp}");
    rt.block_on(noauth_handle.unmount()).unwrap();

    // 3. Test CrodefNode::unmount_all() with an active node mount when FUSE3 is available.
    let env = crodef_ffi::mounts::query_desktop_env_status();
    if env.fuse_supported && env.dev_fuse_available && env.fusermount3_available {
        node.inject_discovered_peer(
            &serde_json::json!({
                "device_id": peer_dev_str,
                "name": "WebDavPeer",
                "os": "linux",
                "ip": "127.0.0.1",
                "sftp_port": peer_server.local_addr().port()
            })
            .to_string(),
        )
        .unwrap();
        let mnt_dir = node_dir.path().join("fuse_unmount_all");
        let opts_json = serde_json::json!({ "mountpoint": mnt_dir }).to_string();
        let mounted_info = node.mount_device(&peer_dev_str, Some(&opts_json)).unwrap();
        assert!(mounted_info.mounted);
        assert_eq!(mounted_info.mount_kind.as_deref(), Some("fuse3"));
        assert_eq!(node.get_state_snapshot().unwrap().mounts.len(), 1);
        assert_eq!(node.unmount_all().unwrap(), 1);
        assert!(node.get_state_snapshot().unwrap().mounts.is_empty());
        assert_eq!(node.unmount_all().unwrap(), 0);
    }

    peer_server.shutdown();
    unsafe {
        assert_ok(&take_json(crodef_shutdown()));
    }
}

#[test]
fn ffi_mirrors_and_webdav_password_rotation_end_to_end() {
    let _lock = FFI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = ShutdownGuard;

    let node_dir = TempDir::new().unwrap();
    let peer_dir = TempDir::new().unwrap();
    let rw_share = peer_dir.path().join("rw_work");
    let ro_share = peer_dir.path().join("ro_archive");
    std::fs::create_dir_all(&rw_share).unwrap();
    std::fs::create_dir_all(&ro_share).unwrap();
    std::fs::write(rw_share.join("hello.txt"), b"from-desktop").unwrap();
    std::fs::write(rw_share.join("oversized.bin"), vec![0xABu8; 2 * 1024 * 1024]).unwrap();
    std::fs::write(ro_share.join("locked.txt"), b"immutable-ro").unwrap();

    let state_dir = node_dir.path().join("state");
    let init_cfg = serde_json::json!({
        "data_dir": state_dir,
        "device_name": "MirrorNode",
        "bind_ip": "127.0.0.1",
        "advertise_ip": "127.0.0.1",
        "sftp_port": 0,
        "pair_port": 0,
        "enable_mdns": false
    });

    unsafe {
        assert_ok(&take_json(crodef_init(
            cstr(&init_cfg.to_string()).as_ptr(),
        )));

        // 1. WebDAV password is generated once & persisted in settings.json; rotation updates it.
        let settings_path = state_dir.join("settings.json");
        let settings_1: Value =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        let initial_pw = settings_1["webdav_password"].as_str().unwrap().to_string();
        assert_eq!(initial_pw.len(), 16);
        assert_eq!(settings_1["webdav_hub_port"], 22448);
        assert_eq!(settings_1["webdav_auth_required"], true);

        let rot_1 = take_json(crodef_rotate_webdav_password());
        let rot_1_data = assert_ok(&rot_1);
        assert_eq!(rot_1_data["port"], 22448);
        assert_eq!(rot_1_data["url"], "http://127.0.0.1:22448/");
        assert_eq!(rot_1_data["auth_required"], true);
        assert_eq!(rot_1_data["username"], "crodef");
        let pw_1 = rot_1_data["password"].as_str().unwrap().to_string();
        assert_eq!(pw_1.len(), 16);
        assert_ne!(pw_1, initial_pw);

        let rot_2 = take_json(crodef_rotate_webdav_password());
        let pw_2 = assert_ok(&rot_2)["password"].as_str().unwrap().to_string();
        assert_eq!(pw_2.len(), 16);
        assert_ne!(pw_2, pw_1);

        // Persisted across shutdown + re-init.
        assert_ok(&take_json(crodef_shutdown()));
        assert_ok(&take_json(crodef_init(
            cstr(&init_cfg.to_string()).as_ptr(),
        )));
        let settings_2: Value =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(settings_2["webdav_password"].as_str(), Some(pw_2.as_str()));

        // 2. Pair with Peer B and start Peer B's SFTP server.
        let peer_id = crodef_crypto::DeviceIdentity::generate();
        let peer_trust = Arc::new(
            crodef_crypto::FileTrustStore::open(
                peer_dir.path().join(crodef_crypto::DEFAULT_TRUST_STORE_FILENAME),
            )
            .unwrap(),
        );
        let peer_pair_id = crodef_protocol::PairingIdentity::from_device_identity(
            &peer_id,
            "MirrorPeer",
            crodef_types::OsType::Linux,
            22440,
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut pair_handle, pair_qr) = rt
            .block_on(async {
                let mut p_cfg =
                    crodef_protocol::PairingWindowConfig::new("127.0.0.1:0".parse().unwrap());
                p_cfg.advertise_ip = Some("127.0.0.1".parse().unwrap());
                crodef_protocol::PairingServer::open_qr(peer_pair_id, peer_trust.clone(), p_cfg)
                    .await
            })
            .unwrap();
        assert_ok(&take_json(crodef_join_qr_pairing(
            cstr(&pair_qr.to_uri()).as_ptr(),
        )));
        let _ = rt.block_on(pair_handle.next_outcome()).unwrap().unwrap();
        pair_handle.cancel();

        let (peer_server, peer_sftp_addr) = rt.block_on(async {
            let peer_shares = Arc::new(
                crodef_vfs::ShareRegistry::open(
                    peer_dir.path().join(crodef_vfs::DEFAULT_SHARES_FILENAME),
                )
                .unwrap(),
            );
            peer_shares
                .add_share(crodef_types::SharedFolder {
                    id: ShareId::new("rw_work"),
                    name: "Work".into(),
                    backend: crodef_types::ShareBackend::PosixPath(rw_share.clone()),
                    default_access: AccessLevel::ReadWrite,
                    per_device_access: BTreeMap::new(),
                    enabled: true,
                })
                .await
                .unwrap();
            peer_shares
                .add_share(crodef_types::SharedFolder {
                    id: ShareId::new("ro_arch"),
                    name: "Archive".into(),
                    backend: crodef_types::ShareBackend::PosixPath(ro_share.clone()),
                    default_access: AccessLevel::ReadOnly,
                    per_device_access: BTreeMap::new(),
                    enabled: true,
                })
                .await
                .unwrap();
            let peer_vfs = Arc::new(crodef_vfs::VirtualFs::with_trust_store(
                peer_shares,
                peer_trust.clone(),
            ));
            let srv = crodef_protocol::CrodefServer::start(crodef_protocol::CrodefServerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                "MirrorPeer",
                crodef_types::OsType::Linux,
                *peer_id.seed_bytes(),
                peer_trust.clone(),
                peer_vfs,
            ))
            .await
            .unwrap();
            let addr = srv.local_addr();
            (srv, addr)
        });
        let peer_dev_str = peer_id.device_id().as_str().to_string();
        assert_ok(&take_json(crodef_inject_discovered_peer(
            cstr(
                &serde_json::json!({
                    "device_id": peer_dev_str,
                    "name": "MirrorPeer",
                    "os": "linux",
                    "ip": "127.0.0.1",
                    "sftp_port": peer_sftp_addr.port()
                })
                .to_string(),
            )
            .as_ptr(),
        )));

        // 3. Reject unsafe mirror paths.
        for bad_dir in ["/storage/emulated/0", "/", "/tmp/../escape"] {
            let bad_cfg = serde_json::json!({
                "device_id": peer_dev_str,
                "local_dir": bad_dir,
                "mode": "pull_only",
                "max_file_size_mb": 1,
                "enabled": true
            });
            assert_err(&take_json(crodef_configure_mirror(
                cstr(&bad_cfg.to_string()).as_ptr(),
            )));
        }

        // 4. Configure TwoWay mirror with 1 MiB cap and sync via C ABI.
        let mirror_dir = node_dir.path().join("Crodef").join("MirrorPeer");
        let cfg_json = serde_json::json!({
            "device_id": peer_dev_str,
            "local_dir": mirror_dir,
            "remote_shares": [],
            "mode": "two_way",
            "max_file_size_mb": 1,
            "enabled": true,
            "auto_sync_interval_secs": 30
        });
        let cfg_res = take_json(crodef_configure_mirror(cstr(&cfg_json.to_string()).as_ptr()));
        let cfg_data = assert_ok(&cfg_res);
        assert_eq!(cfg_data["device_id"], peer_dev_str);
        assert_eq!(cfg_data["device_name"], "MirrorPeer");
        assert_eq!(cfg_data["mode"], "two_way");
        assert_eq!(cfg_data["max_file_size_mb"], 1);
        assert_eq!(cfg_data["enabled"], true);
        assert_eq!(cfg_data["auto_sync_interval_secs"], 30);

        let list_res = take_json(crodef_list_mirrors());
        let list_arr = assert_ok(&list_res).as_array().unwrap();
        assert_eq!(list_arr.len(), 1);

        let state_res = take_json(crodef_get_state_json());
        assert_eq!(
            assert_ok(&state_res)["mirrors"].as_array().unwrap().len(),
            1
        );

        // First sync: pulls hello.txt and locked.txt, skips 2 MiB oversized.bin.
        let sync1 = take_json(crodef_sync_mirror_now(cstr(&peer_dev_str).as_ptr()));
        let sync1_data = assert_ok(&sync1);
        assert_eq!(sync1_data["skipped_oversized"], 1);
        assert!(sync1_data["files_synced"].as_u64().unwrap() >= 2);
        assert!(sync1_data["last_sync_unix"].as_u64().unwrap() > 0);
        assert!(!sync1_data["touched_local_paths"].as_array().unwrap().is_empty());
        assert_eq!(
            std::fs::read(mirror_dir.join("Work").join("hello.txt")).unwrap(),
            b"from-desktop"
        );
        assert_eq!(
            std::fs::read(mirror_dir.join("Archive").join("locked.txt")).unwrap(),
            b"immutable-ro"
        );
        assert!(!mirror_dir.join("Work").join("oversized.bin").exists());

        // Second sync: push local file to RW share and verify RO push skips gracefully.
        std::fs::write(mirror_dir.join("Work").join("from_phone.txt"), b"phone-upload").unwrap();
        std::fs::write(mirror_dir.join("Archive").join("nope.txt"), b"ro-skip").unwrap();
        let sync2 = take_json(crodef_sync_mirror_now(cstr(&peer_dev_str).as_ptr()));
        let sync2_data = assert_ok(&sync2);
        assert!(sync2_data["skipped_readonly"].as_u64().unwrap() >= 1);
        assert_eq!(
            std::fs::read(rw_share.join("from_phone.txt")).unwrap(),
            b"phone-upload"
        );
        assert!(!ro_share.join("nope.txt").exists());

        // 5. remove_mirror(..., false) removes config while keeping local files.
        let rm_keep = take_json(crodef_remove_mirror(cstr(&peer_dev_str).as_ptr(), false));
        assert_eq!(assert_ok(&rm_keep)["removed"], true);
        assert!(assert_ok(&take_json(crodef_list_mirrors()))
            .as_array()
            .unwrap()
            .is_empty());
        assert!(mirror_dir.join("Work").join("hello.txt").exists());

        // 6. remove_mirror(..., true) deletes local mirrored directory cleanly.
        assert_ok(&take_json(crodef_configure_mirror(
            cstr(&cfg_json.to_string()).as_ptr(),
        )));
        let rm_del = take_json(crodef_remove_mirror(cstr(&peer_dev_str).as_ptr(), true));
        assert_eq!(assert_ok(&rm_del)["removed"], true);
        assert!(!mirror_dir.exists());

        // 7. revoke_device removes any active mirror while preserving local files.
        assert_ok(&take_json(crodef_configure_mirror(
            cstr(&cfg_json.to_string()).as_ptr(),
        )));
        assert_ok(&take_json(crodef_sync_mirror_now(cstr(&peer_dev_str).as_ptr())));
        assert!(mirror_dir.join("Work").join("hello.txt").exists());
        assert_eq!(
            assert_ok(&take_json(crodef_revoke_device(
                cstr(&peer_dev_str).as_ptr(),
            )))["revoked"],
            true
        );
        assert!(assert_ok(&take_json(crodef_list_mirrors()))
            .as_array()
            .unwrap()
            .is_empty());
        assert!(mirror_dir.join("Work").join("hello.txt").exists());

        peer_server.shutdown();
        assert_ok(&take_json(crodef_shutdown()));
    }
}
