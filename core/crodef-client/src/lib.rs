//! Crodef remote SFTP client, reconnect supervisor, metadata cache, and 256 KiB read-ahead buffer.

pub use crodef_types;

pub mod cache;
pub mod client;
pub mod ctrl_client;
pub mod read_ahead;

pub use cache::{join_virtual_path, normalize_remote_path, parent_virtual_path, MetadataCache};
pub use client::{join_client_path, ClientEvent, ConnectionState, CrodefClientConfig, CrodefSftpClient};
pub use ctrl_client::{CtrlClient, RemoteDeviceInfo, MAX_CTRL_FRAME_BYTES};
pub use read_ahead::{
    ReadAheadBuffer, DEFAULT_MAX_FILE_CACHE_BYTES, DEFAULT_MAX_TOTAL_CACHE_BYTES,
    DEFAULT_READ_AHEAD_CHUNK_SIZE,
};
