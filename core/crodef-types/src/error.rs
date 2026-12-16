use std::io;
use thiserror::Error;

/// Convenience result alias used across all Crodef crates.
pub type Result<T> = std::result::Result<T, CrodefError>;

/// Unified error type shared across storage, VFS, crypto, protocol, client, and OS adapters.
#[derive(Debug, Error)]
pub enum CrodefError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("not a directory: {0}")]
    NotADirectory(String),

    #[error("is a directory: {0}")]
    IsADirectory(String),

    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),

    #[error("path traversal blocked: {0}")]
    PathTraversal(String),

    #[error("symlink escape blocked: {0}")]
    SymlinkEscape(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("untrusted peer: {0}")]
    UntrustedPeer(String),

    #[error("host key mismatch: expected {expected}, actual {actual}")]
    HostKeyMismatch { expected: String, actual: String },

    #[error("pairing session expired")]
    PairingExpired,

    #[error("pairing rejected: {0}")]
    PairingRejected(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("peer disconnected: {0}")]
    Disconnected(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("storage backend error: {0}")]
    Backend(String),
}

impl CrodefError {
    /// Returns the most specific `std::io::ErrorKind` corresponding to this error.
    pub fn io_error_kind(&self) -> io::ErrorKind {
        match self {
            Self::Io(err) => err.kind(),
            Self::Serialization(_) | Self::InvalidInput(_) => io::ErrorKind::InvalidInput,
            Self::PermissionDenied(_)
            | Self::PathTraversal(_)
            | Self::SymlinkEscape(_)
            | Self::UntrustedPeer(_)
            | Self::HostKeyMismatch { .. }
            | Self::PairingRejected(_) => io::ErrorKind::PermissionDenied,
            Self::NotFound(_) => io::ErrorKind::NotFound,
            Self::AlreadyExists(_) => io::ErrorKind::AlreadyExists,
            Self::NotADirectory(_) => io::ErrorKind::NotADirectory,
            Self::IsADirectory(_) => io::ErrorKind::IsADirectory,
            Self::DirectoryNotEmpty(_) => io::ErrorKind::DirectoryNotEmpty,
            Self::Timeout(_) | Self::PairingExpired => io::ErrorKind::TimedOut,
            Self::Disconnected(_) => io::ErrorKind::ConnectionReset,
            Self::Unsupported(_) => io::ErrorKind::Unsupported,
            Self::Crypto(_) | Self::Network(_) | Self::Protocol(_) | Self::Backend(_) => {
                io::ErrorKind::Other
            }
        }
    }

    /// Classifies an `std::io::Error` into a semantic `CrodefError` variant when possible.
    pub fn from_io_classified(err: io::Error, context: impl Into<String>) -> Self {
        let ctx = context.into();
        match err.kind() {
            io::ErrorKind::NotFound => Self::NotFound(ctx),
            io::ErrorKind::PermissionDenied => Self::PermissionDenied(ctx),
            io::ErrorKind::AlreadyExists => Self::AlreadyExists(ctx),
            io::ErrorKind::NotADirectory => Self::NotADirectory(ctx),
            io::ErrorKind::IsADirectory => Self::IsADirectory(ctx),
            io::ErrorKind::DirectoryNotEmpty => Self::DirectoryNotEmpty(ctx),
            io::ErrorKind::TimedOut => Self::Timeout(ctx),
            io::ErrorKind::InvalidInput => Self::InvalidInput(ctx),
            io::ErrorKind::Unsupported => Self::Unsupported(ctx),
            _ => Self::Io(err),
        }
    }

    /// Maps this error to a standard POSIX errno integer (positive value, e.g. `ENOENT = 2`).
    pub fn to_posix_errno(&self) -> i32 {
        match self {
            Self::PermissionDenied(_)
            | Self::PathTraversal(_)
            | Self::SymlinkEscape(_)
            | Self::UntrustedPeer(_)
            | Self::HostKeyMismatch { .. }
            | Self::PairingRejected(_) => 13, // EACCES
            Self::NotFound(_) => 2,            // ENOENT
            Self::AlreadyExists(_) => 17,      // EEXIST
            Self::NotADirectory(_) => 20,      // ENOTDIR
            Self::IsADirectory(_) => 21,       // EISDIR
            Self::DirectoryNotEmpty(_) => 39,  // ENOTEMPTY
            Self::InvalidInput(_) | Self::Serialization(_) => 22, // EINVAL
            Self::Timeout(_) | Self::PairingExpired => 110, // ETIMEDOUT
            Self::Disconnected(_) => 104,      // ECONNRESET
            Self::Unsupported(_) => 38,        // ENOSYS
            Self::Io(err) => err
                .raw_os_error()
                .unwrap_or_else(|| io_kind_to_posix_errno(err.kind())),
            Self::Crypto(_) | Self::Network(_) | Self::Protocol(_) | Self::Backend(_) => 5, // EIO
        }
    }
}

fn io_kind_to_posix_errno(kind: io::ErrorKind) -> i32 {
    match kind {
        io::ErrorKind::NotFound => 2,          // ENOENT
        io::ErrorKind::PermissionDenied => 13, // EACCES
        io::ErrorKind::AlreadyExists => 17,    // EEXIST
        io::ErrorKind::NotADirectory => 20,    // ENOTDIR
        io::ErrorKind::IsADirectory => 21,     // EISDIR
        io::ErrorKind::DirectoryNotEmpty => 39, // ENOTEMPTY
        io::ErrorKind::InvalidInput => 22,     // EINVAL
        io::ErrorKind::TimedOut => 110,        // ETIMEDOUT
        io::ErrorKind::ConnectionReset => 104, // ECONNRESET
        io::ErrorKind::Unsupported => 38,      // ENOSYS
        _ => 5,                                // EIO
    }
}

impl From<CrodefError> for io::Error {
    fn from(err: CrodefError) -> Self {
        match err {
            CrodefError::Io(io_err) => io_err,
            other => {
                let kind = other.io_error_kind();
                io::Error::new(kind, other)
            }
        }
    }
}
