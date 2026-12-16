use async_trait::async_trait;
use crodef_types::{
    CrodefError, RemoteFsClient, Result, VfsDirEntry, VfsMetadata, VfsStatFs,
};
use crodef_vfs::is_valid_windows_component;
use crodef_win_winfsp::{
    DEFAULT_PAIRING_PORT, DEFAULT_SFTP_PORT, MAX_WINFSP_PREFIX_UTF16, WinFspMountOptions,
    align_up_allocation_size, check_windows_environment, crodef_error_to_ntstatus,
    crodef_error_to_win32, escape_windows_component, file_attrs, is_protected_vfs_path,
    mount_network_drive, ntstatus, private_firewall_rule_powershell,
    private_firewall_rules_powershell, unescape_windows_component, unix_to_windows_filetime,
    validate_drive_letter, vfs_metadata_to_win_attributes, vfs_to_windows_path, win32,
    windows_to_vfs_path,
};
use std::io;
use std::sync::Arc;

struct StubRemoteFsClient;

#[async_trait]
impl RemoteFsClient for StubRemoteFsClient {
    async fn stat(&self, _path: &str) -> Result<VfsMetadata> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn readdir(&self, _path: &str) -> Result<Vec<VfsDirEntry>> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn read_at(&self, _path: &str, _offset: u64, _len: u32) -> Result<Vec<u8>> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn write_at(&self, _path: &str, _offset: u64, _data: &[u8]) -> Result<u32> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn create(&self, _path: &str, _permissions: u32, _truncate: bool) -> Result<()> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn mkdir(&self, _path: &str, _permissions: u32) -> Result<()> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn unlink(&self, _path: &str) -> Result<()> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn rmdir(&self, _path: &str) -> Result<()> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn rename(&self, _from: &str, _to: &str) -> Result<()> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn truncate(&self, _path: &str, _new_size: u64) -> Result<()> {
        Err(CrodefError::Unsupported("stub".into()))
    }
    async fn statfs(&self, _path: &str) -> Result<VfsStatFs> {
        Err(CrodefError::Unsupported("stub".into()))
    }
}

#[test]
fn unc_prefix_and_device_name_sanitization() {
    let opts = WinFspMountOptions::for_device("Pixel 9 Pro");
    assert_eq!(opts.share_name, "Pixel 9 Pro");
    assert_eq!(opts.drive_letter, None);
    assert_eq!(opts.volume_prefix, r"\\crodef\Pixel 9 Pro");
    assert_eq!(opts.unc_path().unwrap(), r"\\crodef\Pixel 9 Pro");
    assert_eq!(opts.kernel_volume_prefix().unwrap(), r"\crodef\Pixel 9 Pro");
    assert!(opts.validate().is_ok());

    let dirty = WinFspMountOptions::for_device("My:Work*Laptop?");
    assert_eq!(dirty.share_name, "My_Work_Laptop_");
    assert_eq!(dirty.volume_prefix, r"\\crodef\My_Work_Laptop_");
    assert!(dirty.validate().is_ok());

    let reserved = WinFspMountOptions::for_device("CON");
    assert_eq!(reserved.share_name, "_CON");
    assert_eq!(reserved.volume_prefix, r"\\crodef\_CON");
    assert!(reserved.validate().is_ok());

    let reserved_ext = WinFspMountOptions::for_device("NUL.lab");
    assert_eq!(reserved_ext.share_name, "_NUL.lab");
    assert!(reserved_ext.validate().is_ok());

    let blank = WinFspMountOptions::for_device("   ");
    assert_eq!(blank.share_name, "device");
    assert_eq!(blank.volume_prefix, r"\\crodef\device");

    let dots = WinFspMountOptions::for_device("..");
    assert_eq!(dots.share_name, "device");

    let trailing = WinFspMountOptions::for_device("Alice. ");
    assert_eq!(trailing.share_name, "Alice");

    let long_name = "a".repeat(240);
    let long_opts = WinFspMountOptions::for_device(&long_name);
    assert!(long_opts.validate().is_ok());
    assert!(
        long_opts
            .kernel_volume_prefix()
            .unwrap()
            .encode_utf16()
            .count()
            <= MAX_WINFSP_PREFIX_UTF16
    );

    let custom = WinFspMountOptions::for_device("Ignored")
        .with_volume_prefix(r"\crodef\CustomShare")
        .unwrap();
    assert_eq!(custom.share_name, "CustomShare");
    assert_eq!(custom.volume_prefix, r"\\crodef\CustomShare");
    assert_eq!(custom.kernel_volume_prefix().unwrap(), r"\crodef\CustomShare");

    for bad_prefix in [
        "",
        "crodef\\Share",
        "/crodef/Share",
        r"\\onlyserver",
        r"\\crodef\Share\Extra",
        r"\\crodef\CON",
        "\\\\crodef\\bad\0share",
    ] {
        assert!(
            WinFspMountOptions::for_device("Ok")
                .with_volume_prefix(bad_prefix)
                .is_err(),
            "expected invalid prefix error for {bad_prefix:?}"
        );
    }
}

#[test]
fn drive_letter_validation_rules() {
    assert_eq!(validate_drive_letter('Z').unwrap(), 'Z');
    assert_eq!(validate_drive_letter('z').unwrap(), 'Z');
    assert_eq!(validate_drive_letter('a').unwrap(), 'A');

    for invalid in ['0', '9', ':', '/', '\\', ' ', 'é', '\0', '['] {
        assert!(
            validate_drive_letter(invalid).is_err(),
            "expected invalid drive letter rejection for {invalid:?}"
        );
        assert!(
            WinFspMountOptions::for_device("Phone")
                .with_drive_letter(invalid)
                .is_err()
        );
    }

    let opts = WinFspMountOptions::for_device("Phone")
        .with_drive_letter('z')
        .unwrap();
    assert_eq!(opts.drive_letter, Some('Z'));
    assert!(opts.validate().is_ok());

    let cleared = opts.with_optional_drive_letter(None).unwrap();
    assert_eq!(cleared.drive_letter, None);

    let manual_bad = WinFspMountOptions {
        share_name: "Phone".into(),
        drive_letter: Some('1'),
        volume_prefix: r"\\crodef\Phone".into(),
    };
    assert!(matches!(
        manual_bad.validate(),
        Err(CrodefError::InvalidInput(_))
    ));
}

#[test]
fn bidirectional_path_mapping_and_collision_free_escaping() {
    assert_eq!(vfs_to_windows_path("/").unwrap(), "\\");
    assert_eq!(windows_to_vfs_path("\\").unwrap(), "/");
    assert_eq!(windows_to_vfs_path("").unwrap(), "/");

    assert_eq!(
        vfs_to_windows_path("/Share/dir/file.txt").unwrap(),
        r"\Share\dir\file.txt"
    );
    assert_eq!(
        windows_to_vfs_path(r"\Share\dir\file.txt").unwrap(),
        "/Share/dir/file.txt"
    );
    assert_eq!(
        windows_to_vfs_path(r"\Share\dir\").unwrap(),
        "/Share/dir"
    );

    assert!(is_protected_vfs_path("/"));
    assert!(is_protected_vfs_path("/Share"));
    assert!(!is_protected_vfs_path("/Share/file.txt"));

    // Forbidden Windows chars, control bytes, trailing dots/spaces, and reserved DOS names.
    let edge_names = [
        "normal.txt",
        "50% off.pdf",
        "a:b",
        "a*b",
        "a?b",
        "a\"b",
        "a<b",
        "a>b",
        "a|b",
        "ctrl\x07bell",
        "trail.",
        "trail ",
        "CON",
        "con",
        "CON.txt",
        "NUL.tar.gz",
        "PRN",
        "AUX",
        "COM1",
        "LPT9.log",
        "~cr~CON",
        "~cr~a~3ab",
        "a~3ab",
        "_CON",
        "résumé café.txt",
    ];

    let mut seen_win_paths = std::collections::HashSet::new();
    for name in edge_names {
        let escaped = escape_windows_component(name).unwrap();
        assert!(
            is_valid_windows_component(&escaped),
            "escaped '{escaped}' from '{name}' must be valid Windows component"
        );
        let decoded = unescape_windows_component(&escaped).unwrap();
        assert_eq!(decoded, name);

        let vfs = format!("/Docs/{name}");
        let win = vfs_to_windows_path(&vfs).unwrap();
        assert!(
            seen_win_paths.insert(win.clone()),
            "collision detected: '{vfs}' produced duplicate Windows path '{win}'"
        );
        let back = windows_to_vfs_path(&win).unwrap();
        assert_eq!(back, vfs);

        let nested_vfs = format!("/Docs/sub/{name}");
        let nested_win = vfs_to_windows_path(&nested_vfs).unwrap();
        assert_eq!(windows_to_vfs_path(&nested_win).unwrap(), nested_vfs);
    }

    // Traversal, NUL, dot segments, raw forbidden chars, and non-canonical fake escapes must fail.
    for bad_win in [
        r"\Docs\..\secret",
        r"\..\etc\passwd",
        r"\Docs\.",
        "\\Docs\\bad\0file",
        r"\Docs\CON",
        r"\Docs\a:b",
        r"\Docs\file/slash",
        r"\Docs\~cr~normal.txt",
        r"\Docs\~cr~bad~zz",
        r"\Docs\~cr~bad~1",
    ] {
        assert!(
            windows_to_vfs_path(bad_win).is_err(),
            "expected error for Windows path {bad_win:?}"
        );
    }

    assert!(matches!(
        windows_to_vfs_path(r"\Docs\..\secret"),
        Err(CrodefError::PathTraversal(_))
    ));
    assert!(matches!(
        vfs_to_windows_path("/Docs/../secret"),
        Err(CrodefError::PathTraversal(_))
    ));
}

#[test]
fn crodef_error_to_ntstatus_and_win32_table() {
    let cases: Vec<(CrodefError, i32, u32)> = vec![
        (
            CrodefError::NotFound("missing".into()),
            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
            win32::ERROR_FILE_NOT_FOUND,
        ),
        (
            CrodefError::PermissionDenied("ro".into()),
            ntstatus::STATUS_ACCESS_DENIED,
            win32::ERROR_ACCESS_DENIED,
        ),
        (
            CrodefError::PathTraversal("..".into()),
            ntstatus::STATUS_ACCESS_DENIED,
            win32::ERROR_ACCESS_DENIED,
        ),
        (
            CrodefError::SymlinkEscape("sym".into()),
            ntstatus::STATUS_ACCESS_DENIED,
            win32::ERROR_ACCESS_DENIED,
        ),
        (
            CrodefError::UntrustedPeer("peer".into()),
            ntstatus::STATUS_ACCESS_DENIED,
            win32::ERROR_ACCESS_DENIED,
        ),
        (
            CrodefError::HostKeyMismatch {
                expected: "a".into(),
                actual: "b".into(),
            },
            ntstatus::STATUS_ACCESS_DENIED,
            win32::ERROR_ACCESS_DENIED,
        ),
        (
            CrodefError::PairingRejected("user".into()),
            ntstatus::STATUS_ACCESS_DENIED,
            win32::ERROR_ACCESS_DENIED,
        ),
        (
            CrodefError::AlreadyExists("dup".into()),
            ntstatus::STATUS_OBJECT_NAME_COLLISION,
            win32::ERROR_ALREADY_EXISTS,
        ),
        (
            CrodefError::NotADirectory("file".into()),
            ntstatus::STATUS_NOT_A_DIRECTORY,
            win32::ERROR_DIRECTORY,
        ),
        (
            CrodefError::IsADirectory("dir".into()),
            ntstatus::STATUS_FILE_IS_A_DIRECTORY,
            win32::ERROR_DIRECTORY_NOT_SUPPORTED,
        ),
        (
            CrodefError::DirectoryNotEmpty("dir".into()),
            ntstatus::STATUS_DIRECTORY_NOT_EMPTY,
            win32::ERROR_DIR_NOT_EMPTY,
        ),
        (
            CrodefError::InvalidInput("bad".into()),
            ntstatus::STATUS_INVALID_PARAMETER,
            win32::ERROR_INVALID_PARAMETER,
        ),
        (
            CrodefError::Serialization(serde_json::from_str::<u32>("nope").unwrap_err()),
            ntstatus::STATUS_INVALID_PARAMETER,
            win32::ERROR_INVALID_PARAMETER,
        ),
        (
            CrodefError::Timeout("slow".into()),
            ntstatus::STATUS_IO_TIMEOUT,
            win32::ERROR_SEM_TIMEOUT,
        ),
        (
            CrodefError::PairingExpired,
            ntstatus::STATUS_IO_TIMEOUT,
            win32::ERROR_SEM_TIMEOUT,
        ),
        (
            CrodefError::Disconnected("eof".into()),
            ntstatus::STATUS_CONNECTION_RESET,
            win32::ERROR_NETNAME_DELETED,
        ),
        (
            CrodefError::Network("unreachable".into()),
            ntstatus::STATUS_UNEXPECTED_NETWORK_ERROR,
            win32::ERROR_UNEXP_NET_ERR,
        ),
        (
            CrodefError::Unsupported("winfsp".into()),
            ntstatus::STATUS_NOT_SUPPORTED,
            win32::ERROR_NOT_SUPPORTED,
        ),
        (
            CrodefError::Crypto("sig".into()),
            ntstatus::STATUS_UNEXPECTED_IO_ERROR,
            win32::ERROR_IO_DEVICE,
        ),
        (
            CrodefError::Protocol("frame".into()),
            ntstatus::STATUS_UNEXPECTED_IO_ERROR,
            win32::ERROR_IO_DEVICE,
        ),
        (
            CrodefError::Backend("disk".into()),
            ntstatus::STATUS_UNEXPECTED_IO_ERROR,
            win32::ERROR_IO_DEVICE,
        ),
        (
            CrodefError::Io(io::Error::new(io::ErrorKind::NotFound, "nf")),
            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
            win32::ERROR_FILE_NOT_FOUND,
        ),
        (
            CrodefError::Io(io::Error::new(io::ErrorKind::InvalidFilename, "badname")),
            ntstatus::STATUS_OBJECT_NAME_INVALID,
            win32::ERROR_INVALID_NAME,
        ),
        (
            CrodefError::Io(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "rofs")),
            ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            win32::ERROR_WRITE_PROTECT,
        ),
        (
            CrodefError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            ntstatus::STATUS_END_OF_FILE,
            win32::ERROR_HANDLE_EOF,
        ),
    ];

    for (err, expected_nt, expected_w32) in cases {
        assert_eq!(
            crodef_error_to_ntstatus(&err),
            expected_nt,
            "NTSTATUS mismatch for {err:?}"
        );
        assert_eq!(
            crodef_error_to_win32(&err),
            expected_w32,
            "Win32 mismatch for {err:?}"
        );
    }
}

#[test]
fn private_profile_firewall_powershell_and_env_check() {
    let sftp_cmd = private_firewall_rule_powershell(DEFAULT_SFTP_PORT);
    assert!(sftp_cmd.contains("New-NetFirewallRule"));
    assert!(sftp_cmd.contains("-Direction Inbound"));
    assert!(sftp_cmd.contains("-Action Allow"));
    assert!(sftp_cmd.contains("-Protocol TCP"));
    assert!(sftp_cmd.contains("-LocalPort 22440"));
    assert!(sftp_cmd.contains("-Profile Private"));
    assert!(!sftp_cmd.contains("Public"));
    assert!(!sftp_cmd.contains("-Profile Any"));

    let pair_cmd = private_firewall_rule_powershell(DEFAULT_PAIRING_PORT);
    assert!(pair_cmd.contains("-LocalPort 22441"));
    assert!(pair_cmd.contains("-Profile Private"));

    let multi_cmd = private_firewall_rules_powershell(&[DEFAULT_SFTP_PORT, DEFAULT_PAIRING_PORT]);
    assert!(multi_cmd.contains("-LocalPort 22440,22441"));
    assert!(multi_cmd.contains("-Profile Private"));

    let status = check_windows_environment();
    assert_eq!(status.firewall_rule_command, sftp_cmd);
    #[cfg(not(windows))]
    {
        assert!(!status.winfsp_installed);
        assert!(status.winfsp_version.is_none());
    }

    let status_json = serde_json::to_string(&status).unwrap();
    let status_back: crodef_win_winfsp::WindowsEnvironmentStatus =
        serde_json::from_str(&status_json).unwrap();
    assert_eq!(status_back, status);

    let opts = WinFspMountOptions::for_device("Pixel 9")
        .with_drive_letter('Z')
        .unwrap();
    let opts_json = serde_json::to_string(&opts).unwrap();
    let opts_back: WinFspMountOptions = serde_json::from_str(&opts_json).unwrap();
    assert_eq!(opts_back, opts);
}

#[tokio::test]
async fn non_windows_mount_stub_and_option_validation() {
    let client: Arc<dyn RemoteFsClient> = Arc::new(StubRemoteFsClient);

    let invalid_opts = WinFspMountOptions {
        share_name: "Phone".into(),
        drive_letter: Some('1'),
        volume_prefix: r"\\crodef\Phone".into(),
    };
    let err = mount_network_drive(client.clone(), invalid_opts)
        .await
        .unwrap_err();
    assert!(matches!(err, CrodefError::InvalidInput(_)));

    let valid_opts = WinFspMountOptions::for_device("TestPhone")
        .with_drive_letter('Z')
        .unwrap();
    #[cfg(not(windows))]
    {
        let err = mount_network_drive(client, valid_opts).await.unwrap_err();
        assert!(
            matches!(err, CrodefError::Unsupported(_)),
            "expected Unsupported on non-Windows, got {err:?}"
        );
    }
}

#[test]
fn filetime_allocation_and_attribute_helpers() {
    assert_eq!(unix_to_windows_filetime(0), 116_444_736_000_000_000);
    assert_eq!(
        unix_to_windows_filetime(1_700_000_000),
        133_444_736_000_000_000
    );

    assert_eq!(align_up_allocation_size(0), 0);
    assert_eq!(align_up_allocation_size(1), 4096);
    assert_eq!(align_up_allocation_size(4096), 4096);
    assert_eq!(align_up_allocation_size(4097), 8192);

    let dir_meta = VfsMetadata::directory(100);
    assert_eq!(
        vfs_metadata_to_win_attributes(&dir_meta),
        file_attrs::FILE_ATTRIBUTE_DIRECTORY
    );

    let rw_file = VfsMetadata::file(123, 100);
    assert_eq!(
        vfs_metadata_to_win_attributes(&rw_file),
        file_attrs::FILE_ATTRIBUTE_ARCHIVE
    );

    let mut ro_file = VfsMetadata::file(123, 100);
    ro_file.readonly = true;
    assert_eq!(
        vfs_metadata_to_win_attributes(&ro_file),
        file_attrs::FILE_ATTRIBUTE_ARCHIVE | file_attrs::FILE_ATTRIBUTE_READONLY
    );
}
