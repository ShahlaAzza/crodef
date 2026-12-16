use std::borrow::Cow;

use crodef_crypto::{DeviceIdentity, derive_device_id as crypto_derive_device_id, derive_fingerprint};
use crodef_types::{CrodefError, DeviceId, Result, TrustStoreBackend, TrustedDevice};
use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::{Preferred, cipher, kex};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Derives the canonical 32-char lowercase hex `DeviceId` from a 32-byte Ed25519 public key.
pub fn derive_device_id(pubkey: &[u8; 32]) -> DeviceId {
    crypto_derive_device_id(pubkey)
}

/// Formats the canonical `XXXX-XXXX-XXXX-XXXX` uppercase display fingerprint from a 32-byte Ed25519 public key.
pub fn format_fingerprint(pubkey: &[u8; 32]) -> String {
    derive_fingerprint(pubkey)
}

/// Builds a `russh::keys::PrivateKey` from a 32-byte Ed25519 private seed.
pub fn russh_private_key_from_ed25519_seed(seed: &[u8; 32]) -> Result<PrivateKey> {
    let mut seed_copy = *seed;
    let ed_priv = Ed25519PrivateKey::from_bytes(&seed_copy);
    seed_copy.zeroize();
    let keypair = Ed25519Keypair::from(ed_priv);
    Ok(PrivateKey::from(keypair))
}

/// Extracts the raw 32-byte Ed25519 public key from a `russh` `PublicKey`, rejecting all other key types.
pub fn extract_ed25519_pubkey(key: &PublicKey) -> Option<[u8; 32]> {
    match key.key_data() {
        KeyData::Ed25519(pk) => Some(pk.0),
        _ => None,
    }
}

/// Derives the 32-byte Ed25519 public key from a 32-byte private seed.
pub fn ed25519_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    DeviceIdentity::from_seed(seed).public_key_bytes()
}

/// Strict cryptographic algorithm preferences matching `docs/PROTOCOL.md` §6.
pub fn preferred_ssh_algorithms() -> Preferred {
    Preferred {
        kex: Cow::Borrowed(&[
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        host_key_certificates: Cow::Borrowed(&[]),
        key: Cow::Borrowed(&[Algorithm::Ed25519]),
        cipher: Cow::Borrowed(&[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]),
        mac: Preferred::DEFAULT.mac,
        compression: Preferred::DEFAULT.compression,
    }
}

/// Looks up a trusted device by its raw 32-byte Ed25519 public key using constant-time comparison.
///
/// Checks both canonical `DeviceId` derivation (`SHA-256(pk)[..16]`) and a full store scan so
/// custom test `DeviceId`s still resolve cleanly, while always verifying the exact 32-byte key.
pub async fn lookup_trusted_device_by_pubkey(
    trust_store: &dyn TrustStoreBackend,
    pubkey: &[u8; 32],
) -> Result<Option<TrustedDevice>> {
    let canonical_id = derive_device_id(pubkey);
    if let Some(dev) = trust_store.get_device(&canonical_id).await? {
        if bool::from(dev.ed25519_pubkey.ct_eq(pubkey)) {
            return Ok(Some(dev));
        }
    }

    for dev in trust_store.list_devices().await? {
        if bool::from(dev.ed25519_pubkey.ct_eq(pubkey)) {
            return Ok(Some(dev));
        }
    }

    Ok(None)
}

/// Helper to validate that a `TrustedDevice` is present and not revoked.
pub fn ensure_device_active(device: Option<TrustedDevice>, context: &str) -> Result<TrustedDevice> {
    match device {
        Some(dev) if !dev.revoked => Ok(dev),
        Some(dev) => Err(CrodefError::UntrustedPeer(format!(
            "device {} is revoked ({context})",
            dev.id
        ))),
        None => Err(CrodefError::UntrustedPeer(format!(
            "unknown device ({context})"
        ))),
    }
}
