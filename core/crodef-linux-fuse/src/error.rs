use crodef_types::CrodefError;
use fuse3::Errno;
use std::io::ErrorKind;

/// Converts a [`CrodefError`] into a Linux FUSE [`Errno`] value so standard POSIX tools,
/// `std::fs`, and Linux file managers receive natural kernel errors.
pub fn crodef_error_to_errno(err: &CrodefError) -> Errno {
    let code = match err {
        CrodefError::NotFound(_) => libc::ENOENT,
        CrodefError::PermissionDenied(_)
        | CrodefError::PathTraversal(_)
        | CrodefError::SymlinkEscape(_)
        | CrodefError::UntrustedPeer(_)
        | CrodefError::HostKeyMismatch { .. }
        | CrodefError::PairingRejected(_) => libc::EACCES,
        CrodefError::AlreadyExists(_) => libc::EEXIST,
        CrodefError::NotADirectory(_) => libc::ENOTDIR,
        CrodefError::IsADirectory(_) => libc::EISDIR,
        CrodefError::DirectoryNotEmpty(_) => libc::ENOTEMPTY,
        CrodefError::InvalidInput(_) | CrodefError::Serialization(_) => libc::EINVAL,
        CrodefError::Timeout(_) | CrodefError::PairingExpired => libc::ETIMEDOUT,
        CrodefError::Disconnected(_)
        | CrodefError::Network(_)
        | CrodefError::Protocol(_)
        | CrodefError::Crypto(_)
        | CrodefError::Backend(_) => libc::EIO,
        CrodefError::Unsupported(_) => libc::ENOSYS,
        CrodefError::Io(io_err) => io_error_to_errno(io_err),
    };
    Errno::from(code)
}

/// Converts a [`CrodefError`] encountered during `rename` / `rename2` into a Linux [`Errno`],
/// mapping cross-share `Unsupported` errors to `EXDEV` so file managers and `mv` fall back cleanly
/// to copy + remove.
pub fn rename_error_to_errno(err: &CrodefError) -> Errno {
    match err {
        CrodefError::Unsupported(_) => Errno::from(libc::EXDEV),
        other => crodef_error_to_errno(other),
    }
}

fn io_error_to_errno(io_err: &std::io::Error) -> i32 {
    if let Some(raw) = io_err.raw_os_error() {
        return raw;
    }
    match io_err.kind() {
        ErrorKind::NotFound => libc::ENOENT,
        ErrorKind::PermissionDenied => libc::EACCES,
        ErrorKind::AlreadyExists => libc::EEXIST,
        ErrorKind::NotADirectory => libc::ENOTDIR,
        ErrorKind::IsADirectory => libc::EISDIR,
        ErrorKind::DirectoryNotEmpty => libc::ENOTEMPTY,
        ErrorKind::InvalidInput => libc::EINVAL,
        ErrorKind::TimedOut => libc::ETIMEDOUT,
        ErrorKind::ReadOnlyFilesystem => libc::EROFS,
        ErrorKind::Unsupported => libc::ENOSYS,
        _ => libc::EIO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_crodef_errors_to_expected_posix_errnos() {
        assert_eq!(
            crodef_error_to_errno(&CrodefError::NotFound("missing".into())),
            Errno::from(libc::ENOENT)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::PermissionDenied("ro".into())),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::SymlinkEscape("escape".into())),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::PathTraversal("..".into())),
            Errno::from(libc::EACCES)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::AlreadyExists("dup".into())),
            Errno::from(libc::EEXIST)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::NotADirectory("file".into())),
            Errno::from(libc::ENOTDIR)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::IsADirectory("dir".into())),
            Errno::from(libc::EISDIR)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::DirectoryNotEmpty("dir".into())),
            Errno::from(libc::ENOTEMPTY)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::InvalidInput("bad".into())),
            Errno::from(libc::EINVAL)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Timeout("timed out".into())),
            Errno::from(libc::ETIMEDOUT)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Disconnected("dropped".into())),
            Errno::from(libc::EIO)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Network("net".into())),
            Errno::from(libc::EIO)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Protocol("proto".into())),
            Errno::from(libc::EIO)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Unsupported("nope".into())),
            Errno::from(libc::ENOSYS)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Io(std::io::Error::from_raw_os_error(
                libc::EROFS
            ))),
            Errno::from(libc::EROFS)
        );
        assert_eq!(
            crodef_error_to_errno(&CrodefError::Io(std::io::Error::new(
                ErrorKind::ReadOnlyFilesystem,
                "rofs"
            ))),
            Errno::from(libc::EROFS)
        );
        assert_eq!(
            rename_error_to_errno(&CrodefError::Unsupported("cross-share".into())),
            Errno::from(libc::EXDEV)
        );
        assert_eq!(
            rename_error_to_errno(&CrodefError::PermissionDenied("ro".into())),
            Errno::from(libc::EACCES)
        );
    }
}
