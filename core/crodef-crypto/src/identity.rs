use crodef_types::{CrodefError, DeviceId, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rand_core::{TryRng, UnwrapErr};
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::sync::RwLock;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default filename for the persisted device Ed25519 identity key.
pub const DEFAULT_IDENTITY_FILENAME: &str = "identity.key";

/// Pluggable keystore hook for persisting the 32-byte Ed25519 seed
/// (e.g., file-backed on Linux/Windows, Android Keystore or app-private storage on Android).
#[async_trait::async_trait]
pub trait IdentityKeystore: Send + Sync {
    /// Loads the 32-byte Ed25519 seed if an identity has already been provisioned.
    async fn load_seed(&self) -> Result<Option<[u8; 32]>>;

    /// Persists the 32-byte Ed25519 seed securely.
    async fn store_seed(&self, seed: &[u8; 32]) -> Result<()>;

    /// Deletes any stored seed (used during identity reset).
    async fn delete_seed(&self) -> Result<()>;
}

/// Long-term Ed25519 identity of this Crodef device.
#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
    public_key: [u8; 32],
    device_id: DeviceId,
    fingerprint: String,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .field("fingerprint", &self.fingerprint)
            .field("public_key_hex", &hex::encode(self.public_key))
            .finish_non_exhaustive()
    }
}

impl Zeroize for DeviceIdentity {
    fn zeroize(&mut self) {
        // SigningKey implements ZeroizeOnDrop; overwrite public metadata fields too.
        self.public_key.zeroize();
    }
}

impl Drop for DeviceIdentity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DeviceIdentity {}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PersistedIdentity {
    version: u16,
    #[zeroize(skip)]
    device_id: String,
    #[zeroize(skip)]
    fingerprint: String,
    #[zeroize(skip)]
    public_key: String,
    seed: String,
}

impl DeviceIdentity {
    /// Generates a fresh Ed25519 identity using the OS CSPRNG (`SysRng`).
    pub fn generate() -> Self {
        let mut csprng = UnwrapErr(SysRng);
        let signing_key = SigningKey::generate(&mut csprng);
        Self::from_signing_key(signing_key)
    }

    /// Reconstructs a `DeviceIdentity` from a 32-byte Ed25519 private seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        Self::from_signing_key(signing_key)
    }

    /// Reconstructs a `DeviceIdentity` from an `ed25519_dalek::SigningKey`.
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let public_key = signing_key.verifying_key().to_bytes();
        let device_id = derive_device_id(&public_key);
        let fingerprint = derive_fingerprint(&public_key);
        Self {
            signing_key,
            public_key,
            device_id,
            fingerprint,
        }
    }

    /// Returns the canonical `DeviceId` (first 16 bytes of SHA-256(pubkey) as 32 lowercase hex chars).
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Returns the human-readable 64-bit SHA-256 fingerprint (`XXXX-XXXX-XXXX-XXXX`).
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    /// Returns the `ed25519_dalek::VerifyingKey`.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns a reference to the 32-byte Ed25519 private seed.
    pub fn seed_bytes(&self) -> &[u8; 32] {
        self.signing_key.as_bytes()
    }

    /// Returns the 64-byte Ed25519 keypair (`seed || public_key`) wrapped in `Zeroizing`.
    pub fn keypair_bytes(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.signing_key.to_keypair_bytes())
    }

    /// Returns a reference to the underlying `SigningKey`.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Signs `message` with this device's Ed25519 private key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Serializes the identity to JSON wrapped in `Zeroizing<String>`.
    pub fn to_json_zeroizing(&self) -> Result<Zeroizing<String>> {
        let payload = PersistedIdentity {
            version: 1,
            device_id: self.device_id.0.clone(),
            fingerprint: self.fingerprint.clone(),
            public_key: hex::encode(self.public_key),
            seed: hex::encode(self.signing_key.as_bytes()),
        };
        let json = serde_json::to_string_pretty(&payload)?;
        Ok(Zeroizing::new(json))
    }

    /// Parses and validates a serialized `DeviceIdentity` JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        let parsed: PersistedIdentity = serde_json::from_str(json)?;
        if parsed.version != 1 {
            return Err(CrodefError::Crypto(format!(
                "unsupported identity version: {}",
                parsed.version
            )));
        }

        let seed_vec = Zeroizing::new(
            hex::decode(parsed.seed.trim())
                .map_err(|e| CrodefError::Crypto(format!("invalid seed hex: {e}")))?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        if seed_vec.len() != 32 {
            return Err(CrodefError::Crypto(format!(
                "invalid Ed25519 seed length: expected 32, got {}",
                seed_vec.len()
            )));
        }
        seed.copy_from_slice(&seed_vec);

        let identity = Self::from_seed(&seed);

        let stored_pk = hex::decode(parsed.public_key.trim())
            .map_err(|e| CrodefError::Crypto(format!("invalid public_key hex: {e}")))?;
        if stored_pk.as_slice() != identity.public_key.as_slice() {
            return Err(CrodefError::Crypto(
                "identity public key does not match derived seed".into(),
            ));
        }
        if parsed.device_id != identity.device_id.as_str() {
            return Err(CrodefError::Crypto(
                "identity device_id does not match derived public key".into(),
            ));
        }
        if parsed.fingerprint != identity.fingerprint {
            return Err(CrodefError::Crypto(
                "identity fingerprint does not match derived public key".into(),
            ));
        }

        Ok(identity)
    }

    /// Persists this identity atomically to `path` with strict `0600` permissions on Unix.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let json = self.to_json_zeroizing()?;
        let mut temp = create_private_temp_file(parent, ".identity.", ".tmp")?;
        temp.as_file_mut().write_all(json.as_bytes())?;
        temp.as_file().sync_all()?;

        let persisted = temp
            .persist(path)
            .map_err(|e| CrodefError::Io(e.error))?;
        enforce_owner_rw_permissions(path, &persisted)?;
        Ok(())
    }

    /// Loads an existing identity from `path`.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path).map_err(|e| {
            CrodefError::from_io_classified(e, format!("read identity {}", path.display()))
        })?;
        let raw = Zeroizing::new(raw);
        Self::from_json(&raw)
    }

    /// Loads an existing identity from `path`, or generates and persists a new one if missing.
    pub fn load_or_generate(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        match Self::load_from_file(path) {
            Ok(id) => Ok(id),
            Err(CrodefError::NotFound(_)) => {
                let id = Self::generate();
                id.save_to_file(path)?;
                Ok(id)
            }
            Err(err) => Err(err),
        }
    }

    /// Loads an existing identity from a pluggable `IdentityKeystore`, or generates and stores one.
    pub async fn load_or_generate_with_keystore(keystore: &dyn IdentityKeystore) -> Result<Self> {
        if let Some(seed) = keystore.load_seed().await? {
            let mut seed = Zeroizing::new(seed);
            let id = Self::from_seed(&seed);
            seed.zeroize();
            return Ok(id);
        }
        let id = Self::generate();
        keystore.store_seed(id.seed_bytes()).await?;
        Ok(id)
    }
}

/// File-backed implementation of [`IdentityKeystore`] enforcing `0600` permissions on Unix.
#[derive(Debug, Clone)]
pub struct FileIdentityKeystore {
    path: PathBuf,
}

impl FileIdentityKeystore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[async_trait::async_trait]
impl IdentityKeystore for FileIdentityKeystore {
    async fn load_seed(&self) -> Result<Option<[u8; 32]>> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || match DeviceIdentity::load_from_file(&path) {
            Ok(id) => Ok(Some(*id.seed_bytes())),
            Err(CrodefError::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("keystore task join error: {e}")))?
    }

    async fn store_seed(&self, seed: &[u8; 32]) -> Result<()> {
        let path = self.path.clone();
        let seed_copy = Zeroizing::new(*seed);
        tokio::task::spawn_blocking(move || {
            let identity = DeviceIdentity::from_seed(&seed_copy);
            identity.save_to_file(&path)
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("keystore task join error: {e}")))?
    }

    async fn delete_seed(&self) -> Result<()> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CrodefError::from_io_classified(
                e,
                format!("delete identity {}", path.display()),
            )),
        })
        .await
        .map_err(|e| CrodefError::Backend(format!("keystore task join error: {e}")))?
    }
}

/// In-memory [`IdentityKeystore`] useful for tests or custom platform hooks.
#[derive(Default)]
pub struct MemoryIdentityKeystore {
    seed: RwLock<Option<Zeroizing<[u8; 32]>>>,
}

impl MemoryIdentityKeystore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
impl IdentityKeystore for MemoryIdentityKeystore {
    async fn load_seed(&self) -> Result<Option<[u8; 32]>> {
        let guard = self.seed.read().await;
        Ok(guard.as_ref().map(|s| **s))
    }

    async fn store_seed(&self, seed: &[u8; 32]) -> Result<()> {
        let mut guard = self.seed.write().await;
        *guard = Some(Zeroizing::new(*seed));
        Ok(())
    }

    async fn delete_seed(&self) -> Result<()> {
        let mut guard = self.seed.write().await;
        *guard = None;
        Ok(())
    }
}

/// Derives the canonical 32-char lowercase hex [`DeviceId`] from a 32-byte Ed25519 public key.
///
/// `DeviceId = hex_lower(SHA-256(ed25519_pubkey)[0..16])`
pub fn derive_device_id(ed25519_pubkey: &[u8; 32]) -> DeviceId {
    let digest = Sha256::digest(ed25519_pubkey);
    DeviceId::new(hex::encode(&digest[..16]))
}

/// Derives the deterministic 64-bit display fingerprint (`XXXX-XXXX-XXXX-XXXX`) from a
/// 32-byte Ed25519 public key.
///
/// `Fingerprint = format_upper(SHA-256(ed25519_pubkey)[0..8])`
pub fn derive_fingerprint(ed25519_pubkey: &[u8; 32]) -> String {
    let digest = Sha256::digest(ed25519_pubkey);
    format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    )
}

/// Verifies an Ed25519 signature against a raw 32-byte public key.
pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    let vk = VerifyingKey::from_bytes(public_key)
        .map_err(|e| CrodefError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
    let sig = Signature::from_bytes(signature);
    vk.verify(message, &sig)
        .map_err(|e| CrodefError::Crypto(format!("Ed25519 signature verification failed: {e}")))
}

/// Generates 16 cryptographically random bytes using the OS CSPRNG (`SysRng`).
pub fn random_nonce_16() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    let mut csprng = UnwrapErr(SysRng);
    csprng
        .try_fill_bytes(&mut nonce)
        .expect("OS CSPRNG failure");
    nonce
}

fn create_private_temp_file(
    dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix).suffix(suffix);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }

    builder.tempfile_in(dir).map_err(CrodefError::Io)
}

fn enforce_owner_rw_permissions(path: &Path, file: &fs::File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        file.set_permissions(perms.clone())?;
        // Also ensure via path in case platform filesystem metadata requires it.
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, file);
    }
    Ok(())
}

/// Helper to create a `0600` file directly when needed without `NamedTempFile`.
#[allow(dead_code)]
fn open_private_write(path: &Path) -> Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_generate_save_load_roundtrip_and_0600_perms() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("sub").join(DEFAULT_IDENTITY_FILENAME);

        let id = DeviceIdentity::generate();
        assert_eq!(id.device_id().as_str().len(), 32);
        assert_eq!(id.fingerprint().len(), 19);
        assert_eq!(id.fingerprint().chars().filter(|&c| c == '-').count(), 3);
        assert_eq!(
            id.device_id(),
            &derive_device_id(&id.public_key_bytes())
        );
        assert_eq!(
            id.fingerprint(),
            derive_fingerprint(&id.public_key_bytes())
        );

        // Sign & verify roundtrip.
        let msg = b"crodef-test-message";
        let sig = id.sign(msg);
        verify_ed25519_signature(&id.public_key_bytes(), msg, &sig).unwrap();
        assert!(verify_ed25519_signature(&id.public_key_bytes(), b"tampered", &sig).is_err());

        // Save and check 0600 permissions on Unix.
        id.save_to_file(&key_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&key_path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        // Load roundtrip.
        let loaded = DeviceIdentity::load_from_file(&key_path).unwrap();
        assert_eq!(loaded.public_key_bytes(), id.public_key_bytes());
        assert_eq!(loaded.seed_bytes(), id.seed_bytes());
        assert_eq!(loaded.device_id(), id.device_id());
        assert_eq!(loaded.fingerprint(), id.fingerprint());

        // load_or_generate returns existing identity without overwriting.
        let again = DeviceIdentity::load_or_generate(&key_path).unwrap();
        assert_eq!(again.public_key_bytes(), id.public_key_bytes());

        // Deterministic fingerprint check with known seed.
        let fixed_a = DeviceIdentity::from_seed(&[42u8; 32]);
        let fixed_b = DeviceIdentity::from_seed(&[42u8; 32]);
        assert_eq!(fixed_a.fingerprint(), fixed_b.fingerprint());
        assert_eq!(fixed_a.device_id(), fixed_b.device_id());

        // Debug must not leak seed hex.
        let dbg = format!("{fixed_a:?}");
        let seed_hex = hex::encode(fixed_a.seed_bytes());
        assert!(!dbg.contains(&seed_hex));
    }

    #[tokio::test]
    async fn pluggable_keystore_roundtrip() {
        let mem = MemoryIdentityKeystore::new();
        let id1 = DeviceIdentity::load_or_generate_with_keystore(&mem)
            .await
            .unwrap();
        let id2 = DeviceIdentity::load_or_generate_with_keystore(&mem)
            .await
            .unwrap();
        assert_eq!(id1.public_key_bytes(), id2.public_key_bytes());

        let dir = tempfile::tempdir().unwrap();
        let file_ks = FileIdentityKeystore::new(dir.path().join("ks_identity.key"));
        let f1 = DeviceIdentity::load_or_generate_with_keystore(&file_ks)
            .await
            .unwrap();
        let f2 = DeviceIdentity::load_or_generate_with_keystore(&file_ks)
            .await
            .unwrap();
        assert_eq!(f1.public_key_bytes(), f2.public_key_bytes());
        file_ks.delete_seed().await.unwrap();
        assert!(file_ks.load_seed().await.unwrap().is_none());
    }

    #[test]
    fn identity_rejects_tampered_metadata() {
        let id = DeviceIdentity::generate();
        let tampered_json = id
            .to_json_zeroizing()
            .unwrap()
            .replace(id.fingerprint(), "0000-0000-0000-0000");
        assert!(DeviceIdentity::from_json(&tampered_json).is_err());

        let keypair = id.keypair_bytes();
        assert_eq!(&keypair[..32], id.seed_bytes());
        assert_eq!(&keypair[32..], &id.public_key_bytes());
    }
}
