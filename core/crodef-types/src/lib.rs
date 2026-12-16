//! Shared Crodef domain models, error types, protocol constants, and async trait contracts.

pub mod error;
pub mod traits;
pub mod types;

pub use error::{CrodefError, Result};
pub use traits::{HostStorageBackend, RemoteFsClient, TrustStoreBackend, VfsRouter};
pub use types::{
    AccessLevel, ActiveSessionInfo, ControlMessage, DeviceId, DiscoveredPeer, OsType,
    PairingQrPayload, RemoteShareInfo, ShareBackend, ShareId, SharedFolder, TrustedDevice,
    VfsDirEntry, VfsMetadata, VfsNodeKind, VfsStatFs,
};

/// Canonical Crodef application identifier.
pub const APP_ID: &str = "dev.crodef.app";

/// mDNS service type advertised on the local area network.
pub const MDNS_SERVICE_TYPE: &str = "_crodef._tcp.local.";

/// Default SSH2/SFTP + `crodef-ctrl` listener port.
pub const DEFAULT_SFTP_PORT: u16 = 22440;

/// Default ephemeral pairing TCP port (active only during pairing window).
pub const DEFAULT_PAIRING_PORT: u16 = 22441;

/// Default pairing window lifetime in seconds.
pub const PAIRING_TTL_SECS: u64 = 120;

/// Current Crodef protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// SSH subsystem/channel identifier for Crodef JSON-RPC control traffic.
pub const CTRL_CHANNEL_NAME: &str = "crodef-ctrl";

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;

    #[test]
    fn access_level_precedence_and_helpers() {
        assert!(AccessLevel::None < AccessLevel::ReadOnly);
        assert!(AccessLevel::ReadOnly < AccessLevel::ReadWrite);

        assert!(!AccessLevel::None.can_read());
        assert!(!AccessLevel::None.can_write());
        assert!(AccessLevel::ReadOnly.can_read());
        assert!(!AccessLevel::ReadOnly.can_write());
        assert!(AccessLevel::ReadWrite.can_read());
        assert!(AccessLevel::ReadWrite.can_write());

        assert!(AccessLevel::ReadWrite.allows(AccessLevel::ReadOnly));
        assert!(AccessLevel::ReadOnly.allows(AccessLevel::ReadOnly));
        assert!(!AccessLevel::ReadOnly.allows(AccessLevel::ReadWrite));
        assert!(!AccessLevel::None.allows(AccessLevel::ReadOnly));

        assert_eq!(
            AccessLevel::ReadWrite.intersect(AccessLevel::ReadOnly),
            AccessLevel::ReadOnly
        );
        assert_eq!(
            AccessLevel::ReadOnly.intersect(AccessLevel::None),
            AccessLevel::None
        );
        assert_eq!(
            AccessLevel::None.max_grant(AccessLevel::ReadWrite),
            AccessLevel::ReadWrite
        );

        assert_eq!(
            AccessLevel::resolve(Some(AccessLevel::ReadOnly), AccessLevel::ReadWrite),
            AccessLevel::ReadOnly
        );
        assert_eq!(
            AccessLevel::resolve(None, AccessLevel::ReadWrite),
            AccessLevel::ReadWrite
        );
    }

    #[test]
    fn shared_folder_effective_access_precedence() {
        let alice = DeviceId::new("ALICE-0001");
        let bob = DeviceId::new("BOB00-0002");
        let carol = DeviceId::new("CAROL-0003");

        let mut per_device_access = BTreeMap::new();
        per_device_access.insert(alice.clone(), AccessLevel::ReadWrite);
        per_device_access.insert(bob.clone(), AccessLevel::None);

        let folder = SharedFolder {
            id: ShareId::new("share-docs"),
            name: "Documents".into(),
            backend: ShareBackend::PosixPath(PathBuf::from("/home/user/Documents")),
            default_access: AccessLevel::ReadOnly,
            per_device_access,
            enabled: true,
        };

        assert_eq!(folder.effective_access(&alice), AccessLevel::ReadWrite);
        assert_eq!(folder.effective_access(&bob), AccessLevel::None);
        assert_eq!(folder.effective_access(&carol), AccessLevel::ReadOnly);

        let alice_dev = TrustedDevice {
            id: alice.clone(),
            name: "Alice Phone".into(),
            os: OsType::Android,
            ed25519_pubkey: [7u8; 32],
            fingerprint: "AAAA-BBBB-CCCC-DDDD".into(),
            paired_at_unix: 1_700_000_000,
            last_seen_unix: Some(1_700_000_100),
            last_addrs: Vec::new(),
            default_access: AccessLevel::ReadOnly,
            revoked: false,
        };
        // Explicit per-share override grants ReadWrite even though device default is ReadOnly.
        assert_eq!(
            folder.effective_access_for_device(&alice_dev),
            AccessLevel::ReadWrite
        );

        // Revoked device always gets None regardless of override.
        let mut revoked_alice = alice_dev.clone();
        revoked_alice.revoked = true;
        assert_eq!(
            folder.effective_access_for_device(&revoked_alice),
            AccessLevel::None
        );

        // Unlisted device falls back to min(share.default_access, device.default_access).
        let carol_restricted = TrustedDevice {
            id: carol.clone(),
            name: "Carol Win".into(),
            os: OsType::Windows,
            ed25519_pubkey: [9u8; 32],
            fingerprint: "1111-2222-3333-4444".into(),
            paired_at_unix: 1_700_000_000,
            last_seen_unix: None,
            last_addrs: Vec::new(),
            default_access: AccessLevel::None,
            revoked: false,
        };
        assert_eq!(
            folder.effective_access_for_device(&carol_restricted),
            AccessLevel::None
        );

        // Disabled folder always returns None.
        let mut disabled = folder.clone();
        disabled.enabled = false;
        assert_eq!(disabled.effective_access(&alice), AccessLevel::None);
        assert_eq!(
            disabled.effective_access_for_device(&alice_dev),
            AccessLevel::None
        );
    }

    #[test]
    fn serde_roundtrips_all_domain_types() {
        let device = TrustedDevice {
            id: DeviceId::new("ABCD-1234-EFGH-5678"),
            name: "Pixel 9 Pro".into(),
            os: OsType::Android,
            ed25519_pubkey: [42u8; 32],
            fingerprint: "ABCD-1234-EFGH-5678".into(),
            paired_at_unix: 1_730_000_000,
            last_seen_unix: Some(1_730_001_000),
            last_addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88))],
            default_access: AccessLevel::ReadOnly,
            revoked: false,
        };
        let dev_json = serde_json::to_string(&device).unwrap();
        let dev_back: TrustedDevice = serde_json::from_str(&dev_json).unwrap();
        assert_eq!(device, dev_back);

        // Forward-compatible unknown OS variant deserialization.
        let unknown_os: OsType = serde_json::from_str("\"plan9\"").unwrap();
        assert_eq!(unknown_os, OsType::Unknown);

        let mut acl = BTreeMap::new();
        acl.insert(DeviceId::new("PEER-1"), AccessLevel::ReadWrite);
        let posix_share = SharedFolder {
            id: ShareId::new("s1"),
            name: "Photos".into(),
            backend: ShareBackend::PosixPath(PathBuf::from("/mnt/photos")),
            default_access: AccessLevel::ReadOnly,
            per_device_access: acl.clone(),
            enabled: true,
        };
        let saf_share = SharedFolder {
            id: ShareId::new("s2"),
            name: "DCIM".into(),
            backend: ShareBackend::AndroidSaf {
                tree_uri: "content://com.android.externalstorage.documents/tree/primary%3ADCIM"
                    .into(),
            },
            default_access: AccessLevel::None,
            per_device_access: acl,
            enabled: true,
        };
        for share in [posix_share, saf_share] {
            let j = serde_json::to_string(&share).unwrap();
            let back: SharedFolder = serde_json::from_str(&j).unwrap();
            assert_eq!(share, back);
        }

        let entry = VfsDirEntry {
            name: "notes.txt".into(),
            metadata: VfsMetadata {
                kind: VfsNodeKind::File,
                size: 4096,
                permissions: 0o640,
                modified_unix: 1_730_000_123,
                accessed_unix: Some(1_730_000_200),
                created_unix: Some(1_730_000_000),
                readonly: false,
            },
        };
        let entry_json = serde_json::to_string(&entry).unwrap();
        assert_eq!(
            serde_json::from_str::<VfsDirEntry>(&entry_json).unwrap(),
            entry
        );

        let statfs = VfsStatFs {
            total_bytes: 1_000_000_000,
            free_bytes: 500_000_000,
            available_bytes: 450_000_000,
            block_size: 4096,
            max_name_len: 255,
        };
        let statfs_json = serde_json::to_string(&statfs).unwrap();
        assert_eq!(
            serde_json::from_str::<VfsStatFs>(&statfs_json).unwrap(),
            statfs
        );

        let peer = DiscoveredPeer {
            device_id: DeviceId::new("1111-2222-3333-4444"),
            name: "ThinkPad X1".into(),
            os: OsType::Linux,
            protocol_version: PROTOCOL_VERSION,
            addrs: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            sftp_port: DEFAULT_SFTP_PORT,
            pair_port: Some(DEFAULT_PAIRING_PORT),
            discovered_at_unix: 1_730_000_500,
        };
        let peer_json = serde_json::to_string(&peer).unwrap();
        assert_eq!(
            serde_json::from_str::<DiscoveredPeer>(&peer_json).unwrap(),
            peer
        );

        let session = ActiveSessionInfo {
            device_id: DeviceId::new("1111-2222-3333-4444"),
            device_name: "ThinkPad X1".into(),
            remote_addr: "192.168.1.50:54321".into(),
            connected_at_unix: 1_730_000_600,
            bytes_read: 4096,
            bytes_written: 1024,
        };
        let session_json = serde_json::to_string(&session).unwrap();
        assert_eq!(
            serde_json::from_str::<ActiveSessionInfo>(&session_json).unwrap(),
            session
        );

        let msgs = vec![
            ControlMessage::Ping {
                timestamp_ms: 123456,
            },
            ControlMessage::Pong {
                timestamp_ms: 123456,
            },
            ControlMessage::DeviceInfoRequest,
            ControlMessage::DeviceInfo {
                device_id: DeviceId::new("DEV-1"),
                name: "Desktop".into(),
                os: OsType::Windows,
                protocol_version: 1,
            },
            ControlMessage::ListSharesRequest,
            ControlMessage::ListSharesResponse {
                shares: vec![RemoteShareInfo {
                    id: ShareId::new("share-1"),
                    name: "Public".into(),
                    access: AccessLevel::ReadOnly,
                    total_bytes: Some(1_000_000),
                    available_bytes: Some(500_000),
                }],
            },
            ControlMessage::SharesUpdated {
                shares: vec![RemoteShareInfo {
                    id: ShareId::new("share-2"),
                    name: "Work".into(),
                    access: AccessLevel::ReadWrite,
                    total_bytes: None,
                    available_bytes: None,
                }],
            },
            ControlMessage::Error {
                code: "EACCES".into(),
                message: "permission denied".into(),
            },
        ];
        for msg in msgs {
            let j = serde_json::to_string(&msg).unwrap();
            let back: ControlMessage = serde_json::from_str(&j).unwrap();
            assert_eq!(msg, back);
        }
    }

    #[test]
    fn pairing_qr_payload_uri_and_serde_roundtrip() {
        let payload = PairingQrPayload {
            version: 1,
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            port: DEFAULT_PAIRING_PORT,
            fingerprint: "ABCD-EF01-2345-6789".into(),
            token: "00112233445566778899aabbccddeeff".into(),
            device_name: "Matej's Laptop & Phone".into(),
            os: Some(OsType::Linux),
            expires_at_unix: Some(1_730_000_999),
        };

        let uri = payload.to_uri();
        assert!(uri.starts_with("crodef://pair?"));
        let parsed = PairingQrPayload::from_uri(&uri).unwrap();
        assert_eq!(payload, parsed);

        // Also verify bracketed IPv6 URI formatting & parsing.
        let v6_payload = PairingQrPayload {
            ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)),
            ..payload.clone()
        };
        let v6_uri = v6_payload.to_uri();
        assert!(v6_uri.contains("ip=[fe80::1:2:3:4]"));
        assert_eq!(PairingQrPayload::from_uri(&v6_uri).unwrap(), v6_payload);

        let json = serde_json::to_string(&payload).unwrap();
        assert_eq!(serde_json::from_str::<PairingQrPayload>(&json).unwrap(), payload);

        assert!(PairingQrPayload::from_uri("https://example.com").is_err());
        assert!(PairingQrPayload::from_uri("crodef://pair?v=1&ip=bad").is_err());
    }

    #[test]
    fn error_conversions_and_mappings() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "missing file");
        let crodef_err: CrodefError = io_err.into();
        assert_eq!(crodef_err.io_error_kind(), io::ErrorKind::NotFound);
        assert_eq!(crodef_err.to_posix_errno(), 2);

        let classified = CrodefError::from_io_classified(
            io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            "/secret",
        );
        assert!(matches!(classified, CrodefError::PermissionDenied(_)));
        assert_eq!(classified.to_posix_errno(), 13);

        let serde_err = serde_json::from_str::<TrustedDevice>("not json").unwrap_err();
        let crodef_serde: CrodefError = serde_err.into();
        assert_eq!(crodef_serde.io_error_kind(), io::ErrorKind::InvalidInput);
        assert_eq!(crodef_serde.to_posix_errno(), 22);

        let symlink_err = CrodefError::SymlinkEscape("escaped root".into());
        let converted_io: io::Error = symlink_err.into();
        assert_eq!(converted_io.kind(), io::ErrorKind::PermissionDenied);

        let mismatch = CrodefError::HostKeyMismatch {
            expected: "AAAA".into(),
            actual: "BBBB".into(),
        };
        assert_eq!(mismatch.io_error_kind(), io::ErrorKind::PermissionDenied);
        assert!(mismatch.to_string().contains("AAAA"));
        assert!(mismatch.to_string().contains("BBBB"));
    }

    struct DummyTraits;

    #[async_trait::async_trait]
    impl TrustStoreBackend for DummyTraits {
        async fn get_device(&self, _id: &DeviceId) -> Result<Option<TrustedDevice>> {
            Ok(None)
        }
        async fn list_devices(&self) -> Result<Vec<TrustedDevice>> {
            Ok(Vec::new())
        }
        async fn upsert_device(&self, _device: TrustedDevice) -> Result<()> {
            Ok(())
        }
        async fn revoke_device(&self, _id: &DeviceId) -> Result<bool> {
            Ok(false)
        }
        async fn update_last_seen(&self, _id: &DeviceId, _timestamp_unix: u64) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl HostStorageBackend for DummyTraits {
        async fn stat(&self, _rel_path: &std::path::Path) -> Result<VfsMetadata> {
            Ok(VfsMetadata::directory(0))
        }
        async fn readdir(&self, _rel_path: &std::path::Path) -> Result<Vec<VfsDirEntry>> {
            Ok(Vec::new())
        }
        async fn read_at(
            &self,
            _rel_path: &std::path::Path,
            _offset: u64,
            _len: u32,
        ) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        async fn write_at(
            &self,
            _rel_path: &std::path::Path,
            _offset: u64,
            data: &[u8],
        ) -> Result<u32> {
            Ok(data.len() as u32)
        }
        async fn create_file(
            &self,
            _rel_path: &std::path::Path,
            _permissions: u32,
            _truncate: bool,
        ) -> Result<()> {
            Ok(())
        }
        async fn mkdir(&self, _rel_path: &std::path::Path, _permissions: u32) -> Result<()> {
            Ok(())
        }
        async fn remove_file(&self, _rel_path: &std::path::Path) -> Result<()> {
            Ok(())
        }
        async fn remove_dir(&self, _rel_path: &std::path::Path) -> Result<()> {
            Ok(())
        }
        async fn rename(
            &self,
            _from_rel_path: &std::path::Path,
            _to_rel_path: &std::path::Path,
        ) -> Result<()> {
            Ok(())
        }
        async fn truncate(&self, _rel_path: &std::path::Path, _new_size: u64) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl VfsRouter for DummyTraits {
        async fn list_shares(&self, _peer: &DeviceId) -> Result<Vec<RemoteShareInfo>> {
            Ok(Vec::new())
        }
        async fn access_for(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<AccessLevel> {
            Ok(AccessLevel::None)
        }
        async fn stat(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<VfsMetadata> {
            Ok(VfsMetadata::directory(0))
        }
        async fn readdir(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<Vec<VfsDirEntry>> {
            Ok(Vec::new())
        }
        async fn read_at(
            &self,
            _peer: &DeviceId,
            _virtual_path: &str,
            _offset: u64,
            _len: u32,
        ) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        async fn write_at(
            &self,
            _peer: &DeviceId,
            _virtual_path: &str,
            _offset: u64,
            data: &[u8],
        ) -> Result<u32> {
            Ok(data.len() as u32)
        }
        async fn create_file(
            &self,
            _peer: &DeviceId,
            _virtual_path: &str,
            _permissions: u32,
            _truncate: bool,
        ) -> Result<()> {
            Ok(())
        }
        async fn mkdir(
            &self,
            _peer: &DeviceId,
            _virtual_path: &str,
            _permissions: u32,
        ) -> Result<()> {
            Ok(())
        }
        async fn remove_file(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<()> {
            Ok(())
        }
        async fn remove_dir(&self, _peer: &DeviceId, _virtual_path: &str) -> Result<()> {
            Ok(())
        }
        async fn rename(
            &self,
            _peer: &DeviceId,
            _from_virtual_path: &str,
            _to_virtual_path: &str,
        ) -> Result<()> {
            Ok(())
        }
        async fn truncate(
            &self,
            _peer: &DeviceId,
            _virtual_path: &str,
            _new_size: u64,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl RemoteFsClient for DummyTraits {
        async fn stat(&self, _path: &str) -> Result<VfsMetadata> {
            Ok(VfsMetadata::directory(0))
        }
        async fn readdir(&self, _path: &str) -> Result<Vec<VfsDirEntry>> {
            Ok(Vec::new())
        }
        async fn read_at(&self, _path: &str, _offset: u64, _len: u32) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
        async fn write_at(&self, _path: &str, _offset: u64, data: &[u8]) -> Result<u32> {
            Ok(data.len() as u32)
        }
        async fn create(&self, _path: &str, _permissions: u32, _truncate: bool) -> Result<()> {
            Ok(())
        }
        async fn mkdir(&self, _path: &str, _permissions: u32) -> Result<()> {
            Ok(())
        }
        async fn unlink(&self, _path: &str) -> Result<()> {
            Ok(())
        }
        async fn rmdir(&self, _path: &str) -> Result<()> {
            Ok(())
        }
        async fn rename(&self, _from: &str, _to: &str) -> Result<()> {
            Ok(())
        }
        async fn truncate(&self, _path: &str, _new_size: u64) -> Result<()> {
            Ok(())
        }
        async fn statfs(&self, _path: &str) -> Result<VfsStatFs> {
            Ok(VfsStatFs {
                total_bytes: 0,
                free_bytes: 0,
                available_bytes: 0,
                block_size: 4096,
                max_name_len: 255,
            })
        }
    }

    #[tokio::test]
    async fn async_traits_are_object_safe() {
        let dummy = std::sync::Arc::new(DummyTraits);
        let trust: std::sync::Arc<dyn TrustStoreBackend> = dummy.clone();
        let host: std::sync::Arc<dyn HostStorageBackend> = dummy.clone();
        let router: std::sync::Arc<dyn VfsRouter> = dummy.clone();
        let client: std::sync::Arc<dyn RemoteFsClient> = dummy;

        assert!(trust.list_devices().await.unwrap().is_empty());
        assert_eq!(host.stat(std::path::Path::new(".")).await.unwrap().kind, VfsNodeKind::Directory);
        assert_eq!(
            router.access_for(&DeviceId::new("d1"), "/").await.unwrap(),
            AccessLevel::None
        );
        assert_eq!(client.statfs("/").await.unwrap().block_size, 4096);
    }
}
