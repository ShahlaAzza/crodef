//! Crodef SSH2/SFTP server, `crodef-ctrl` JSON-RPC subsystem, ephemeral pairing, and LAN discovery.

pub use crodef_types;

pub mod ctrl;
pub mod discovery;
pub mod identity;
pub mod pairing;
pub mod sftp;
pub mod ssh_server;

pub use ctrl::{read_control_message, write_control_message, HostControlInfo, MAX_CTRL_FRAME_BYTES};
pub use discovery::{
    build_instance_name, build_service_info, parse_resolved_service, DiscoveryEvent,
    LocalServiceAnnouncement, MdnsDiscoveryService, PeerRegistry,
};
pub use identity::{
    derive_device_id, ed25519_pubkey_from_seed, ensure_device_active, extract_ed25519_pubkey,
    format_fingerprint, lookup_trusted_device_by_pubkey, preferred_ssh_algorithms,
    russh_private_key_from_ed25519_seed,
};
pub use pairing::{
    FnSasApprovalHandler, PairingAcceptPolicy, PairingClient, PairingIdentity, PairingMode,
    PairingServer, PairingWindowConfig, PairingWindowHandle, SasApprovalHandler, SasPrompt,
    SasRole, DEFAULT_PAIR_IDLE_TIMEOUT, MAX_PAIR_FRAME_BYTES,
};
pub use sftp::{
    normalize_virtual_path, vfs_metadata_to_sftp_attrs, CrodefSftpHandler, SessionByteCounters,
};
pub use ssh_server::{CrodefServer, CrodefServerConfig, CrodefServerHandle};
