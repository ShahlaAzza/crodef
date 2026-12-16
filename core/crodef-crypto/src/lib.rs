//! Crodef cryptography, device identity, trust store, and pairing protocols.

pub mod identity;
pub mod pairing;
pub mod trust_store;

use base64::{Engine as _, engine::general_purpose::STANDARD};
pub use crodef_types;
pub use identity::{
    DEFAULT_IDENTITY_FILENAME, DeviceIdentity, FileIdentityKeystore, IdentityKeystore,
    MemoryIdentityKeystore, derive_device_id, derive_fingerprint, random_nonce_16,
    verify_ed25519_signature,
};
pub use pairing::{
    EphemeralX25519, IssuedPairingToken, PairingTokenManager, SAS_CONTEXT_V1, SasPeerInput,
    SasResult, compute_qr_tok_mac, compute_sas_confirm_mac, derive_sas, parse_pairing_uri,
    parse_pairing_uri_checked, qr_client_sig_digest, qr_transcript_bytes, qr_transcript_hash,
    sas_confirm_sig_payload, validate_fingerprint, validate_token_hex, verify_qr_tok_mac,
    verify_sas_confirm_mac, verify_sas_confirm_signature,
};
pub use trust_store::{DEFAULT_TRUST_STORE_FILENAME, FileTrustStore};

/// Encodes binary bytes as standard RFC 4648 base64 (used by pairing wire JSON payloads).
pub fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes a standard RFC 4648 base64 string into bytes.
pub fn decode_base64(encoded: &str) -> crodef_types::Result<Vec<u8>> {
    STANDARD.decode(encoded.trim()).map_err(|e| {
        crodef_types::CrodefError::InvalidInput(format!("invalid base64 payload: {e}"))
    })
}

/// Decodes a fixed-size `N`-byte base64 payload.
pub fn decode_base64_array<const N: usize>(encoded: &str) -> crodef_types::Result<[u8; N]> {
    let bytes = decode_base64(encoded)?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        crodef_types::CrodefError::InvalidInput(format!(
            "invalid decoded base64 length: expected {N}, got {}",
            v.len()
        ))
    })
}
