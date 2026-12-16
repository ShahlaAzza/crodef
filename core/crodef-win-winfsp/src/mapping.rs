//! Cross-platform Windows ↔ Crodef VFS path translation, collision-free escaping,
//! and `CrodefError` → NTSTATUS / Win32 error mapping.

use crodef_types::{CrodefError, Result, VfsMetadata, VfsNodeKind};
use crodef_vfs::{
    WINDOWS_FORBIDDEN_CHARS, VirtualPath, is_valid_windows_component, normalize_virtual_path,
    validate_windows_component,
};
use std::fmt::Write as _;
use std::io;

/// Canonical prefix identifying a collision-free Crodef-escaped Windows filename component.
pub const ESCAPE_PREFIX: &str = "~cr~";

/// Windows FILETIME epoch (`1601-01-01T00:00:00Z`) offset from Unix epoch (`1970-01-01T00:00:00Z`)
/// in 100-nanosecond intervals.
pub const WINDOWS_EPOCH_OFFSET_100NS: u64 = 116_444_736_000_000_000;

/// Allocation unit granularity (4 KiB) reported to Windows for file allocation alignment.
pub const WINFSP_ALLOCATION_UNIT: u64 = 4096;

/// Canonical Windows NTSTATUS codes (`i32`) returned to WinFsp.
pub mod ntstatus {
    pub const STATUS_SUCCESS: i32 = 0x0000_0000;
    pub const STATUS_REPARSE: i32 = 0x0000_0104;
    pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
    pub const STATUS_NO_SUCH_FILE: i32 = 0xC000_000F_u32 as i32;
    pub const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
    pub const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
    pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    pub const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
    pub const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
    pub const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
    pub const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
    pub const STATUS_OBJECT_PATH_SYNTAX_BAD: i32 = 0xC000_003B_u32 as i32;
    pub const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
    pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
    pub const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2_u32 as i32;
    pub const STATUS_IO_TIMEOUT: i32 = 0xC000_00B5_u32 as i32;
    pub const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
    pub const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;
    pub const STATUS_BAD_NETWORK_PATH: i32 = 0xC000_00BE_u32 as i32;
    pub const STATUS_UNEXPECTED_NETWORK_ERROR: i32 = 0xC000_00C4_u32 as i32;
    pub const STATUS_UNEXPECTED_IO_ERROR: i32 = 0xC000_00E9_u32 as i32;
    pub const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101_u32 as i32;
    pub const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
    pub const STATUS_CANNOT_DELETE: i32 = 0xC000_0121_u32 as i32;
    pub const STATUS_CONNECTION_RESET: i32 = 0xC000_020D_u32 as i32;
}

/// Canonical Win32 error codes (`u32`) corresponding to `CrodefError` variants.
pub mod win32 {
    pub const ERROR_SUCCESS: u32 = 0;
    pub const ERROR_INVALID_FUNCTION: u32 = 1;
    pub const ERROR_FILE_NOT_FOUND: u32 = 2;
    pub const ERROR_PATH_NOT_FOUND: u32 = 3;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_WRITE_PROTECT: u32 = 19;
    pub const ERROR_HANDLE_EOF: u32 = 38;
    pub const ERROR_NOT_SUPPORTED: u32 = 50;
    pub const ERROR_BAD_NETPATH: u32 = 53;
    pub const ERROR_UNEXP_NET_ERR: u32 = 59;
    pub const ERROR_NETNAME_DELETED: u32 = 64;
    pub const ERROR_INVALID_PARAMETER: u32 = 87;
    pub const ERROR_SEM_TIMEOUT: u32 = 121;
    pub const ERROR_INVALID_NAME: u32 = 123;
    pub const ERROR_DIR_NOT_EMPTY: u32 = 145;
    pub const ERROR_ALREADY_EXISTS: u32 = 183;
    pub const ERROR_DIRECTORY: u32 = 267;
    pub const ERROR_DIRECTORY_NOT_SUPPORTED: u32 = 336;
    pub const ERROR_IO_DEVICE: u32 = 1117;
}

/// Windows file attribute constants (`FILE_ATTRIBUTE_*`).
pub mod file_attrs {
    pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
    pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
    pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
}

/// Windows `NtCreateFile` create options flags relevant to WinFsp callbacks.
pub mod create_opts {
    pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
    pub const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
}

/// Maps a [`CrodefError`] to the corresponding Windows `NTSTATUS` (`i32`) code.
pub fn crodef_error_to_ntstatus(err: &CrodefError) -> i32 {
    match err {
        CrodefError::Io(io_err) => io_kind_to_ntstatus(io_err.kind()),
        CrodefError::Serialization(_) | CrodefError::InvalidInput(_) => {
            ntstatus::STATUS_INVALID_PARAMETER
        }
        CrodefError::PermissionDenied(_)
        | CrodefError::PathTraversal(_)
        | CrodefError::SymlinkEscape(_)
        | CrodefError::UntrustedPeer(_)
        | CrodefError::HostKeyMismatch { .. }
        | CrodefError::PairingRejected(_) => ntstatus::STATUS_ACCESS_DENIED,
        CrodefError::NotFound(_) => ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        CrodefError::AlreadyExists(_) => ntstatus::STATUS_OBJECT_NAME_COLLISION,
        CrodefError::NotADirectory(_) => ntstatus::STATUS_NOT_A_DIRECTORY,
        CrodefError::IsADirectory(_) => ntstatus::STATUS_FILE_IS_A_DIRECTORY,
        CrodefError::DirectoryNotEmpty(_) => ntstatus::STATUS_DIRECTORY_NOT_EMPTY,
        CrodefError::Timeout(_) | CrodefError::PairingExpired => ntstatus::STATUS_IO_TIMEOUT,
        CrodefError::Disconnected(_) => ntstatus::STATUS_CONNECTION_RESET,
        CrodefError::Network(_) => ntstatus::STATUS_UNEXPECTED_NETWORK_ERROR,
        CrodefError::Unsupported(_) => ntstatus::STATUS_NOT_SUPPORTED,
        CrodefError::Crypto(_) | CrodefError::Protocol(_) | CrodefError::Backend(_) => {
            ntstatus::STATUS_UNEXPECTED_IO_ERROR
        }
    }
}

/// Maps a [`CrodefError`] to the corresponding Win32 error code (`u32`).
pub fn crodef_error_to_win32(err: &CrodefError) -> u32 {
    match err {
        CrodefError::Io(io_err) => io_kind_to_win32(io_err.kind()),
        CrodefError::Serialization(_) | CrodefError::InvalidInput(_) => {
            win32::ERROR_INVALID_PARAMETER
        }
        CrodefError::PermissionDenied(_)
        | CrodefError::PathTraversal(_)
        | CrodefError::SymlinkEscape(_)
        | CrodefError::UntrustedPeer(_)
        | CrodefError::HostKeyMismatch { .. }
        | CrodefError::PairingRejected(_) => win32::ERROR_ACCESS_DENIED,
        CrodefError::NotFound(_) => win32::ERROR_FILE_NOT_FOUND,
        CrodefError::AlreadyExists(_) => win32::ERROR_ALREADY_EXISTS,
        CrodefError::NotADirectory(_) => win32::ERROR_DIRECTORY,
        CrodefError::IsADirectory(_) => win32::ERROR_DIRECTORY_NOT_SUPPORTED,
        CrodefError::DirectoryNotEmpty(_) => win32::ERROR_DIR_NOT_EMPTY,
        CrodefError::Timeout(_) | CrodefError::PairingExpired => win32::ERROR_SEM_TIMEOUT,
        CrodefError::Disconnected(_) => win32::ERROR_NETNAME_DELETED,
        CrodefError::Network(_) => win32::ERROR_UNEXP_NET_ERR,
        CrodefError::Unsupported(_) => win32::ERROR_NOT_SUPPORTED,
        CrodefError::Crypto(_) | CrodefError::Protocol(_) | CrodefError::Backend(_) => {
            win32::ERROR_IO_DEVICE
        }
    }
}

fn io_kind_to_ntstatus(kind: io::ErrorKind) -> i32 {
    match kind {
        io::ErrorKind::NotFound => ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        io::ErrorKind::PermissionDenied => ntstatus::STATUS_ACCESS_DENIED,
        io::ErrorKind::AlreadyExists => ntstatus::STATUS_OBJECT_NAME_COLLISION,
        io::ErrorKind::NotADirectory => ntstatus::STATUS_NOT_A_DIRECTORY,
        io::ErrorKind::IsADirectory => ntstatus::STATUS_FILE_IS_A_DIRECTORY,
        io::ErrorKind::DirectoryNotEmpty => ntstatus::STATUS_DIRECTORY_NOT_EMPTY,
        io::ErrorKind::InvalidInput => ntstatus::STATUS_INVALID_PARAMETER,
        io::ErrorKind::InvalidFilename => ntstatus::STATUS_OBJECT_NAME_INVALID,
        io::ErrorKind::TimedOut => ntstatus::STATUS_IO_TIMEOUT,
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => ntstatus::STATUS_CONNECTION_RESET,
        io::ErrorKind::Unsupported => ntstatus::STATUS_NOT_SUPPORTED,
        io::ErrorKind::ReadOnlyFilesystem => ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
        io::ErrorKind::UnexpectedEof => ntstatus::STATUS_END_OF_FILE,
        _ => ntstatus::STATUS_UNEXPECTED_IO_ERROR,
    }
}

fn io_kind_to_win32(kind: io::ErrorKind) -> u32 {
    match kind {
        io::ErrorKind::NotFound => win32::ERROR_FILE_NOT_FOUND,
        io::ErrorKind::PermissionDenied => win32::ERROR_ACCESS_DENIED,
        io::ErrorKind::AlreadyExists => win32::ERROR_ALREADY_EXISTS,
        io::ErrorKind::NotADirectory => win32::ERROR_DIRECTORY,
        io::ErrorKind::IsADirectory => win32::ERROR_DIRECTORY_NOT_SUPPORTED,
        io::ErrorKind::DirectoryNotEmpty => win32::ERROR_DIR_NOT_EMPTY,
        io::ErrorKind::InvalidInput => win32::ERROR_INVALID_PARAMETER,
        io::ErrorKind::InvalidFilename => win32::ERROR_INVALID_NAME,
        io::ErrorKind::TimedOut => win32::ERROR_SEM_TIMEOUT,
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => win32::ERROR_NETNAME_DELETED,
        io::ErrorKind::Unsupported => win32::ERROR_NOT_SUPPORTED,
        io::ErrorKind::ReadOnlyFilesystem => win32::ERROR_WRITE_PROTECT,
        io::ErrorKind::UnexpectedEof => win32::ERROR_HANDLE_EOF,
        _ => win32::ERROR_IO_DEVICE,
    }
}

/// Encodes a single VFS filename or share component into a collision-free, valid Windows filename.
///
/// Valid Windows components (per `crodef_vfs::is_valid_windows_component`) that do not start with
/// [`ESCAPE_PREFIX`] (`~cr~`) are passed through untouched. Components containing Windows-forbidden
/// characters (`< > : " / \ | ? *`), ASCII control bytes (`0x00..=0x1F`), trailing spaces/dots,
/// Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`, `LPT1..9`), or a literal
/// [`ESCAPE_PREFIX`] prefix are bijectively escaped with `~cr~` + `~XX` hex escapes.
pub fn escape_windows_component(raw: &str) -> Result<String> {
    if raw.is_empty() || raw == "." || raw == ".." {
        return Err(CrodefError::InvalidInput(format!(
            "cannot map empty or dot VFS component '{raw}' to Windows"
        )));
    }
    if raw.contains('\0') || raw.contains('/') {
        return Err(CrodefError::InvalidInput(format!(
            "VFS component '{raw}' contains NUL or '/'"
        )));
    }

    if !raw.starts_with(ESCAPE_PREFIX) && is_valid_windows_component(raw) {
        return Ok(raw.to_owned());
    }

    let mut out = String::with_capacity(ESCAPE_PREFIX.len() + raw.len() + 6);
    out.push_str(ESCAPE_PREFIX);
    for (idx, ch) in raw.char_indices() {
        let is_last = idx + ch.len_utf8() == raw.len();
        let must_escape = ch == '~'
            || (ch as u32) <= 0x1F
            || WINDOWS_FORBIDDEN_CHARS.contains(&ch)
            || (is_last && (ch == ' ' || ch == '.'));
        if must_escape {
            let _ = write!(&mut out, "~{:02x}", ch as u32);
        } else {
            out.push(ch);
        }
    }

    validate_windows_component(&out)?;
    Ok(out)
}

/// Decodes a Windows filename component back into its original Crodef VFS component.
///
/// Validates the input with `crodef_vfs::validate_windows_component` and verifies canonical
/// roundtrip invariants so no two distinct Windows names can ever alias to the same VFS path.
pub fn unescape_windows_component(win_name: &str) -> Result<String> {
    validate_windows_component(win_name)?;

    if !win_name.starts_with(ESCAPE_PREFIX) {
        return Ok(win_name.to_owned());
    }

    let body = &win_name[ESCAPE_PREFIX.len()..];
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut idx = 0usize;

    while idx < bytes.len() {
        if bytes[idx] == b'~' {
            if idx + 2 >= bytes.len() {
                return Err(CrodefError::InvalidInput(format!(
                    "truncated '~' escape sequence in Windows filename '{win_name}'"
                )));
            }
            let hi = decode_lower_hex(bytes[idx + 1], win_name)?;
            let lo = decode_lower_hex(bytes[idx + 2], win_name)?;
            let byte = (hi << 4) | lo;
            if byte > 0x7F {
                return Err(CrodefError::InvalidInput(format!(
                    "non-ASCII escape byte 0x{byte:02x} in Windows filename '{win_name}'"
                )));
            }
            if byte == 0 {
                return Err(CrodefError::InvalidInput(
                    "escaped NUL byte is not allowed in VFS filenames".into(),
                ));
            }
            let ch = byte as char;
            if ch == '/' {
                return Err(CrodefError::InvalidInput(
                    "escaped '/' is not allowed inside a single VFS filename component".into(),
                ));
            }
            out.push(ch);
            idx += 3;
        } else {
            // Decode next UTF-8 char from `&body[idx..]`.
            let rest = &body[idx..];
            let ch = rest.chars().next().ok_or_else(|| {
                CrodefError::InvalidInput(format!(
                    "invalid UTF-8 sequence in Windows filename '{win_name}'"
                ))
            })?;
            out.push(ch);
            idx += ch.len_utf8();
        }
    }

    // Enforce strict bijection: re-escaping must produce the exact same Windows component.
    let reescaped = escape_windows_component(&out)?;
    if reescaped != win_name {
        return Err(CrodefError::InvalidInput(format!(
            "non-canonical escaped Windows filename '{win_name}'"
        )));
    }

    Ok(out)
}

fn decode_lower_hex(b: u8, full_name: &str) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(CrodefError::InvalidInput(format!(
            "invalid hex escape in Windows filename '{full_name}'"
        ))),
    }
}

/// Converts a Windows WinFsp path (e.g. `\` or `\Share\dir\file.txt`) into a canonical Crodef VFS
/// POSIX path (`/`, `/Share/dir/file.txt`).
///
/// Rejects NUL bytes, `..` path traversal, `.` components, `/` inside segments, and invalid
/// unescaped Windows filename components.
pub fn windows_to_vfs_path(win_path: &str) -> Result<String> {
    if win_path.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "Windows path must not contain NUL bytes".into(),
        ));
    }

    let mut segments = Vec::new();
    for seg in win_path.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err(CrodefError::PathTraversal(format!(
                "path traversal ('..') blocked in Windows path: {win_path}"
            )));
        }
        if seg == "." {
            return Err(CrodefError::InvalidInput(format!(
                "'.' segment is not permitted in Windows path: {win_path}"
            )));
        }
        let decoded = unescape_windows_component(seg)?;
        segments.push(decoded);
    }

    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Converts a Crodef VFS POSIX path (`/`, `/Share/dir/file.txt`) into a Windows WinFsp path
/// (`\`, `\Share\dir\file.txt`), applying collision-free escaping where needed.
pub fn vfs_to_windows_path(vfs_path: &str) -> Result<String> {
    match normalize_virtual_path(vfs_path)? {
        VirtualPath::Root => Ok("\\".to_owned()),
        VirtualPath::Share {
            share_name,
            rel_path,
        } => {
            let mut parts = Vec::new();
            parts.push(escape_windows_component(&share_name)?);
            if !rel_path.as_os_str().is_empty() {
                // Split on `/` rather than `Path::components()` so Windows does not
                // misinterpret a POSIX filename containing `:` (e.g. `a:b`) as a drive prefix.
                let rel_str = rel_path.to_str().ok_or_else(|| {
                    CrodefError::InvalidInput("VFS path component must be valid UTF-8".into())
                })?;
                for seg in rel_str.split('/').filter(|s| !s.is_empty()) {
                    parts.push(escape_windows_component(seg)?);
                }
            }
            Ok(format!("\\{}", parts.join("\\")))
        }
    }
}

/// Returns `true` when `vfs_path` refers to the synthesized root `/` or a top-level share root
/// `/<Share>`, which cannot be created, deleted, or renamed by remote clients.
pub fn is_protected_vfs_path(vfs_path: &str) -> bool {
    match normalize_virtual_path(vfs_path) {
        Ok(VirtualPath::Root) => true,
        Ok(VirtualPath::Share { rel_path, .. }) => rel_path.as_os_str().is_empty(),
        Err(_) => true,
    }
}

/// Converts a Unix epoch timestamp in seconds to a Windows FILETIME (`u64` 100ns ticks since 1601).
pub const fn unix_to_windows_filetime(unix_secs: u64) -> u64 {
    unix_secs
        .saturating_mul(10_000_000)
        .saturating_add(WINDOWS_EPOCH_OFFSET_100NS)
}

/// Aligns a file size up to the nearest `WINFSP_ALLOCATION_UNIT` (4096 bytes) boundary.
pub const fn align_up_allocation_size(file_size: u64) -> u64 {
    if file_size == 0 {
        0
    } else {
        file_size
            .div_ceil(WINFSP_ALLOCATION_UNIT)
            .saturating_mul(WINFSP_ALLOCATION_UNIT)
    }
}

/// Converts [`VfsMetadata`] into Windows `FILE_ATTRIBUTE_*` flags.
pub const fn vfs_metadata_to_win_attributes(meta: &VfsMetadata) -> u32 {
    match meta.kind {
        VfsNodeKind::Directory => file_attrs::FILE_ATTRIBUTE_DIRECTORY,
        VfsNodeKind::File | VfsNodeKind::Symlink => {
            if meta.readonly {
                file_attrs::FILE_ATTRIBUTE_ARCHIVE | file_attrs::FILE_ATTRIBUTE_READONLY
            } else {
                file_attrs::FILE_ATTRIBUTE_ARCHIVE
            }
        }
    }
}
