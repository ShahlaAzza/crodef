use crate::identity::{DeviceIdentity, random_nonce_16, verify_ed25519_signature};
use crodef_types::{CrodefError, OsType, PAIRING_TTL_SECS, PROTOCOL_VERSION, PairingQrPayload, Result};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use url::Url;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Default SAS derivation context string.
pub const SAS_CONTEXT_V1: &str = "crodef-sas-v1";

/// Issued 128-bit single-use pairing token.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IssuedPairingToken {
    raw_bytes: [u8; 16],
    token_hex: String,
    #[zeroize(skip)]
    expires_at_unix: u64,
}

impl std::fmt::Debug for IssuedPairingToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedPairingToken")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

impl IssuedPairingToken {
    /// Returns the raw 16-byte (128-bit) token material.
    pub fn raw_bytes(&self) -> &[u8; 16] {
        &self.raw_bytes
    }

    /// Returns the 32 lowercase hex character representation for QR encoding.
    pub fn token_hex(&self) -> &str {
        &self.token_hex
    }

    /// Returns the Unix timestamp (seconds) when this token expires.
    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct StoredToken {
    raw_bytes: [u8; 16],
    token_hex: String,
    #[zeroize(skip)]
    expires_at: Instant,
}

/// Manages ephemeral 128-bit CSPRNG single-use pairing tokens with a strict TTL (default 120s).
pub struct PairingTokenManager {
    default_ttl: Duration,
    tokens: Mutex<HashMap<String, StoredToken>>,
}

impl Default for PairingTokenManager {
    fn default() -> Self {
        Self::new(Duration::from_secs(PAIRING_TTL_SECS))
    }
}

impl PairingTokenManager {
    /// Creates a token manager with the given default token lifetime.
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            default_ttl,
            tokens: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the configured default TTL.
    pub fn default_ttl(&self) -> Duration {
        self.default_ttl
    }

    /// Issues a fresh 128-bit CSPRNG single-use token using the default TTL (120s).
    pub fn issue(&self) -> IssuedPairingToken {
        self.issue_with_ttl(self.default_ttl)
    }

    /// Issues a fresh 128-bit CSPRNG single-use token with a custom TTL.
    pub fn issue_with_ttl(&self, ttl: Duration) -> IssuedPairingToken {
        let raw_bytes = random_nonce_16();
        let token_hex = hex::encode(raw_bytes);
        let now_instant = Instant::now();
        let expires_at = now_instant + ttl;
        let now_unix = current_unix_secs();
        let expires_at_unix = now_unix.saturating_add(ttl.as_secs());

        let mut guard = self.tokens.lock().expect("token mutex poisoned");
        purge_expired_locked(&mut guard, now_instant);
        guard.insert(
            token_hex.clone(),
            StoredToken {
                raw_bytes,
                token_hex: token_hex.clone(),
                expires_at,
            },
        );

        IssuedPairingToken {
            raw_bytes,
            token_hex,
            expires_at_unix,
        }
    }

    /// Builds a validated [`PairingQrPayload`] for an issued token.
    pub fn build_qr_payload(
        &self,
        ip: IpAddr,
        port: u16,
        identity: &DeviceIdentity,
        device_name: impl Into<String>,
        os: Option<OsType>,
        token: &IssuedPairingToken,
    ) -> Result<PairingQrPayload> {
        let name = device_name.into();
        validate_qr_fields(
            PROTOCOL_VERSION,
            port,
            identity.fingerprint(),
            token.token_hex(),
            &name,
        )?;
        Ok(PairingQrPayload {
            version: PROTOCOL_VERSION,
            ip,
            port,
            fingerprint: identity.fingerprint().to_owned(),
            token: token.token_hex().to_owned(),
            device_name: name,
            os,
            expires_at_unix: Some(token.expires_at_unix()),
        })
    }

    /// Builds a canonical `crodef://pair?v=1&ip=...&port=...&fp=...&tok=...&name=...` URI.
    pub fn build_qr_uri(
        &self,
        ip: IpAddr,
        port: u16,
        identity: &DeviceIdentity,
        device_name: impl Into<String>,
        os: Option<OsType>,
        token: &IssuedPairingToken,
    ) -> Result<String> {
        let payload = self.build_qr_payload(ip, port, identity, device_name, os, token)?;
        Ok(payload.to_uri())
    }

    /// Validates and single-use burns a hex pairing token in constant time.
    ///
    /// Returns the raw 16-byte token if valid and non-expired.
    pub fn verify_and_consume(&self, candidate_token_hex: &str) -> Result<[u8; 16]> {
        validate_token_hex(candidate_token_hex)?;
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("token mutex poisoned");

        // Constant-time scan over active entries so timing does not leak matching prefixes.
        let mut matched_key: Option<String> = None;
        let mut expired_match = false;
        let candidate_bytes = candidate_token_hex.as_bytes();

        for (key, stored) in guard.iter() {
            let eq = bool::from(stored.token_hex.as_bytes().ct_eq(candidate_bytes));
            if eq {
                matched_key = Some(key.clone());
                if now > stored.expires_at {
                    expired_match = true;
                }
            }
        }

        let Some(key) = matched_key else {
            purge_expired_locked(&mut guard, now);
            return Err(CrodefError::PairingRejected(
                "invalid or already consumed pairing token".into(),
            ));
        };

        let removed = guard.remove(&key).expect("matched key must exist");
        purge_expired_locked(&mut guard, now);

        if expired_match {
            return Err(CrodefError::PairingExpired);
        }

        Ok(removed.raw_bytes)
    }

    /// Verifies a `PairQrAuth` `tok_mac` (`HMAC-SHA256(raw_tok, shared_secret || transcript_hash)`)
    /// against active tokens, immediately consuming the token on success or failed guess per `PROTOCOL.md`.
    pub fn verify_and_consume_qr_mac(
        &self,
        shared_secret: &[u8; 32],
        transcript_hash: &[u8; 32],
        tok_mac: &[u8; 32],
    ) -> Result<()> {
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("token mutex poisoned");
        purge_expired_locked(&mut guard, now);

        if guard.is_empty() {
            return Err(CrodefError::PairingExpired);
        }

        let mut matched_key: Option<String> = None;
        for (key, stored) in guard.iter() {
            let expected = compute_qr_tok_mac(&stored.raw_bytes, shared_secret, transcript_hash);
            if bool::from(expected.ct_eq(tok_mac)) {
                matched_key = Some(key.clone());
            }
        }

        if let Some(key) = matched_key {
            guard.remove(&key);
            Ok(())
        } else {
            // Invalidate active tokens immediately upon rejection to prevent brute force/replay.
            guard.clear();
            Err(CrodefError::PairingRejected(
                "pairing token MAC verification failed".into(),
            ))
        }
    }

    /// Invalidates all currently active tokens (e.g., when closing a pairing window).
    pub fn invalidate_all(&self) {
        let mut guard = self.tokens.lock().expect("token mutex poisoned");
        guard.clear();
    }

    /// Returns the number of currently non-expired, unconsumed tokens.
    pub fn active_count(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.tokens.lock().expect("token mutex poisoned");
        purge_expired_locked(&mut guard, now);
        guard.len()
    }
}

fn purge_expired_locked(map: &mut HashMap<String, StoredToken>, now: Instant) {
    map.retain(|_, tok| now <= tok.expires_at);
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn percent_decode_simple(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CrodefError::InvalidInput(
                    "truncated percent escape in URI".into(),
                ));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| CrodefError::InvalidInput("invalid hex in URI".into()))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| CrodefError::InvalidInput("invalid hex in URI".into()))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| CrodefError::InvalidInput("invalid UTF-8 in URI".into()))
}

/// Strictly parses a `crodef://pair?v=1&ip=...&port=...&fp=...&tok=...&name=...` URI
/// according to `docs/PROTOCOL.md` §4.
///
/// Unrecognized query parameters are ignored for forward compatibility.
pub fn parse_pairing_uri(uri: &str) -> Result<PairingQrPayload> {
    if uri.contains('\0') {
        return Err(CrodefError::InvalidInput("URI contains NUL byte".into()));
    }
    if !uri.starts_with("crodef://pair?") {
        return Err(CrodefError::InvalidInput(
            "URI must start with crodef://pair?".into(),
        ));
    }

    // Validate structural URL syntax via `url` crate as well as strict param checks.
    let parsed_url = Url::parse(uri)
        .map_err(|e| CrodefError::InvalidInput(format!("malformed pairing URI: {e}")))?;
    if parsed_url.scheme() != "crodef" || parsed_url.host_str() != Some("pair") {
        return Err(CrodefError::InvalidInput(
            "URI scheme/host must be crodef://pair".into(),
        ));
    }
    if !parsed_url.path().is_empty() && parsed_url.path() != "/" {
        return Err(CrodefError::InvalidInput(
            "URI must not have a path component".into(),
        ));
    }
    if parsed_url.fragment().is_some() {
        return Err(CrodefError::InvalidInput(
            "URI must not contain a fragment".into(),
        ));
    }

    let query = uri
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or_else(|| CrodefError::InvalidInput("URI missing query parameters".into()))?;

    let mut seen_v = false;
    let mut seen_ip = false;
    let mut seen_port = false;
    let mut seen_fp = false;
    let mut seen_tok = false;
    let mut seen_name = false;

    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(CrodefError::InvalidInput("empty query segment in URI".into()));
        }
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| CrodefError::InvalidInput(format!("malformed query pair: {pair}")))?;
        if v.is_empty() && matches!(k, "v" | "ip" | "port" | "fp" | "tok" | "name") {
            return Err(CrodefError::InvalidInput(format!(
                "query parameter '{k}' must not be empty"
            )));
        }
        match k {
            "v" => {
                if seen_v {
                    return Err(CrodefError::InvalidInput("duplicate 'v' parameter".into()));
                }
                seen_v = true;
            }
            "ip" => {
                if seen_ip {
                    return Err(CrodefError::InvalidInput("duplicate 'ip' parameter".into()));
                }
                seen_ip = true;
                // If IPv6 literal is passed, PROTOCOL.md requires bracketed `[...]` format.
                let decoded_ip_raw = percent_decode_simple(v)?;
                if decoded_ip_raw.contains(':')
                    && !(decoded_ip_raw.starts_with('[') && decoded_ip_raw.ends_with(']'))
                {
                    return Err(CrodefError::InvalidInput(
                        "IPv6 address in pairing URI must be bracketed ([...])".into(),
                    ));
                }
            }
            "port" => {
                if seen_port {
                    return Err(CrodefError::InvalidInput("duplicate 'port' parameter".into()));
                }
                seen_port = true;
            }
            "fp" => {
                if seen_fp {
                    return Err(CrodefError::InvalidInput("duplicate 'fp' parameter".into()));
                }
                seen_fp = true;
            }
            "tok" => {
                if seen_tok {
                    return Err(CrodefError::InvalidInput("duplicate 'tok' parameter".into()));
                }
                seen_tok = true;
            }
            "name" => {
                if seen_name {
                    return Err(CrodefError::InvalidInput("duplicate 'name' parameter".into()));
                }
                seen_name = true;
            }
            _ => {}
        }
    }

    if !seen_v {
        return Err(CrodefError::InvalidInput("missing required 'v' parameter".into()));
    }

    let payload = PairingQrPayload::from_uri(uri)?;
    validate_qr_fields(
        payload.version,
        payload.port,
        &payload.fingerprint,
        &payload.token,
        &payload.device_name,
    )?;

    Ok(payload)
}

/// Strictly parses a pairing URI and rejects it with [`CrodefError::PairingExpired`] if an
/// `exp` timestamp is present and earlier than `now_unix`.
pub fn parse_pairing_uri_checked(uri: &str, now_unix: u64) -> Result<PairingQrPayload> {
    let payload = parse_pairing_uri(uri)?;
    if let Some(exp) = payload.expires_at_unix {
        if now_unix > exp {
            return Err(CrodefError::PairingExpired);
        }
    }
    Ok(payload)
}

fn validate_qr_fields(
    version: u16,
    port: u16,
    fingerprint: &str,
    token: &str,
    device_name: &str,
) -> Result<()> {
    if version != PROTOCOL_VERSION {
        return Err(CrodefError::InvalidInput(format!(
            "unsupported pairing URI version {version}; expected {PROTOCOL_VERSION}"
        )));
    }
    if port == 0 {
        return Err(CrodefError::InvalidInput(
            "pairing port must be in 1..=65535".into(),
        ));
    }
    validate_fingerprint(fingerprint)?;
    validate_token_hex(token)?;
    if device_name.trim().is_empty() || device_name.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "pairing device name must be non-empty without NUL bytes".into(),
        ));
    }
    Ok(())
}

/// Validates that `fp` matches exact uppercase `XXXX-XXXX-XXXX-XXXX` hex format.
pub fn validate_fingerprint(fp: &str) -> Result<()> {
    let bytes = fp.as_bytes();
    if bytes.len() != 19 {
        return Err(CrodefError::InvalidInput(
            "fingerprint must match XXXX-XXXX-XXXX-XXXX".into(),
        ));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 9 | 14) {
            if b != b'-' {
                return Err(CrodefError::InvalidInput(
                    "fingerprint must match XXXX-XXXX-XXXX-XXXX".into(),
                ));
            }
        } else if !(b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) {
            return Err(CrodefError::InvalidInput(
                "fingerprint must use uppercase hex characters".into(),
            ));
        }
    }
    Ok(())
}

/// Validates that `tok` is exactly 32 lowercase hex characters (`[0-9a-f]{32}`) and returns its 16 bytes.
pub fn validate_token_hex(tok: &str) -> Result<[u8; 16]> {
    if tok.len() != 32 || !tok.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(CrodefError::InvalidInput(
            "pairing token must be 32 lowercase hex characters".into(),
        ));
    }
    let decoded = hex::decode(tok)
        .map_err(|e| CrodefError::InvalidInput(format!("invalid hex token: {e}")))?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&decoded);
    Ok(raw)
}

/// Builds the canonical QR pairing transcript bytes (`PROTOCOL.md` §5.1) and returns its SHA-256 hash.
pub fn qr_transcript_hash(
    client_ed25519_pk: &[u8; 32],
    host_ed25519_pk: &[u8; 32],
    client_x25519_pk: &[u8; 32],
    host_x25519_pk: &[u8; 32],
    client_nonce: &[u8; 16],
    host_nonce: &[u8; 16],
) -> [u8; 32] {
    let bytes = qr_transcript_bytes(
        client_ed25519_pk,
        host_ed25519_pk,
        client_x25519_pk,
        host_x25519_pk,
        client_nonce,
        host_nonce,
    );
    Sha256::digest(&bytes).into()
}

/// Builds the raw QR pairing transcript byte sequence (`PROTOCOL.md` §5.1).
pub fn qr_transcript_bytes(
    client_ed25519_pk: &[u8; 32],
    host_ed25519_pk: &[u8; 32],
    client_x25519_pk: &[u8; 32],
    host_x25519_pk: &[u8; 32],
    client_nonce: &[u8; 16],
    host_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 4 * (4 + 32) + 32);
    out.extend_from_slice(b"crodef-qr-v1");
    push_len_prefixed(&mut out, client_ed25519_pk);
    push_len_prefixed(&mut out, host_ed25519_pk);
    push_len_prefixed(&mut out, client_x25519_pk);
    push_len_prefixed(&mut out, host_x25519_pk);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(host_nonce);
    out
}

/// Computes `HMAC-SHA256(key = raw_16B_tok, msg = shared_secret || transcript_hash)` (`PROTOCOL.md` §5.1).
pub fn compute_qr_tok_mac(
    token: &[u8; 16],
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(token)
        .expect("HMAC accepts 16-byte key");
    mac.update(shared_secret);
    mac.update(transcript_hash);
    mac.finalize().into_bytes().into()
}

/// Verifies `PairQrAuth` `tok_mac` in constant time against a known 16-byte token.
pub fn verify_qr_tok_mac(
    token: &[u8; 16],
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
    tok_mac: &[u8; 32],
) -> Result<()> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(token)
        .expect("HMAC accepts 16-byte key");
    mac.update(shared_secret);
    mac.update(transcript_hash);
    mac.verify_slice(tok_mac)
        .map_err(|_| CrodefError::PairingRejected("QR token MAC mismatch".into()))
}

/// Computes the 32-byte digest signed by `client_sig` in `PairQrAuth`:
/// `SHA-256(transcript || tok_mac)`.
pub fn qr_client_sig_digest(transcript: &[u8], tok_mac: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(transcript);
    hasher.update(tok_mac);
    hasher.finalize().into()
}

/// Ephemeral X25519 keypair for a single pairing handshake (`x25519-dalek` 3.0.0).
pub struct EphemeralX25519 {
    secret: EphemeralSecret,
    public: X25519PublicKey,
}

impl std::fmt::Debug for EphemeralX25519 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralX25519")
            .field("public_key", &hex::encode(self.public.as_bytes()))
            .finish_non_exhaustive()
    }
}

impl EphemeralX25519 {
    /// Generates a fresh ephemeral X25519 keypair from the OS CSPRNG (`SysRng`).
    pub fn generate() -> Self {
        let mut csprng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let secret = EphemeralSecret::random_from_rng(&mut csprng);
        let public = X25519PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Returns the 32-byte X25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    /// Performs X25519 Diffie-Hellman with `peer_public_bytes`, consuming the ephemeral secret
    /// and aborting if the peer key produces the non-contributory all-zero point.
    pub fn diffie_hellman(self, peer_public_bytes: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let peer_pk = X25519PublicKey::from(*peer_public_bytes);
        let shared = self.secret.diffie_hellman(&peer_pk);
        if !shared.was_contributory() {
            return Err(CrodefError::Crypto(
                "non-contributory X25519 public key (all-zero shared secret)".into(),
            ));
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

/// Peer public material included in the canonical SAS transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SasPeerInput {
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub nonce: [u8; 16],
}

/// Output of HKDF-SHA256 SAS key derivation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SasResult {
    /// Formatted 6-digit Short Authentication String (`XXX-XXX`).
    #[zeroize(skip)]
    pub code: String,
    /// Numeric value in `0..1_000_000`.
    #[zeroize(skip)]
    pub raw_code: u32,
    /// 32-byte MAC key (`auth_key`) bound to the SAS transcript.
    pub auth_key: Zeroizing<[u8; 32]>,
    /// SHA-256 digest of the canonical lexicographically ordered transcript.
    #[zeroize(skip)]
    pub transcript_hash: [u8; 32],
}

impl std::fmt::Debug for SasResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SasResult")
            .field("code", &self.code)
            .field("transcript_hash", &hex::encode(self.transcript_hash))
            .finish_non_exhaustive()
    }
}

/// Derives a symmetric 6-digit SAS (`XXX-XXX`) and `auth_key` via `HKDF-SHA256` using
/// deterministic lexicographical ordering of peer public keys/ephemerals + context string,
/// guaranteeing both peers compute the exact same SAS regardless of call order.
pub fn derive_sas(
    shared_secret: &[u8; 32],
    context: &str,
    peer_a: &SasPeerInput,
    peer_b: &SasPeerInput,
) -> Result<SasResult> {
    if bool::from(shared_secret.ct_eq(&[0u8; 32])) {
        return Err(CrodefError::Crypto(
            "cannot derive SAS from all-zero shared secret".into(),
        ));
    }

    let (first, second) = order_sas_peers(peer_a, peer_b);

    let mut transcript = Vec::with_capacity(context.len() + 4 * (4 + 32) + 32);
    transcript.extend_from_slice(context.as_bytes());
    push_len_prefixed(&mut transcript, &first.ed25519_pubkey);
    push_len_prefixed(&mut transcript, &second.ed25519_pubkey);
    push_len_prefixed(&mut transcript, &first.x25519_pubkey);
    push_len_prefixed(&mut transcript, &second.x25519_pubkey);
    transcript.extend_from_slice(&first.nonce);
    transcript.extend_from_slice(&second.nonce);

    let transcript_hash: [u8; 32] = Sha256::digest(&transcript).into();
    let hk = Hkdf::<Sha256>::new(Some(&transcript_hash), shared_secret);

    let mut sas_bytes = [0u8; 4];
    hk.expand(b"crodef-sas-code-v1", &mut sas_bytes)
        .map_err(|_| CrodefError::Crypto("HKDF expand failed for SAS code".into()))?;

    let mut auth_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"crodef-sas-auth-v1", auth_key.as_mut())
        .map_err(|_| CrodefError::Crypto("HKDF expand failed for SAS auth key".into()))?;

    let raw_code = u32::from_be_bytes(sas_bytes) % 1_000_000;
    let code = format!("{:03}-{:03}", raw_code / 1000, raw_code % 1000);

    Ok(SasResult {
        code,
        raw_code,
        auth_key,
        transcript_hash,
    })
}

/// Computes the `PairSasConfirm` HMAC-SHA256 tag (`HMAC-SHA256(auth_key, role_tag || transcript_hash)`).
pub fn compute_sas_confirm_mac(
    auth_key: &[u8; 32],
    role_tag: &[u8],
    transcript_hash: &[u8; 32],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(auth_key)
        .expect("HMAC accepts 32-byte key");
    mac.update(role_tag);
    mac.update(transcript_hash);
    mac.finalize().into_bytes().into()
}

/// Verifies a peer's `PairSasConfirm` HMAC-SHA256 tag in constant time.
pub fn verify_sas_confirm_mac(
    auth_key: &[u8; 32],
    role_tag: &[u8],
    transcript_hash: &[u8; 32],
    mac_bytes: &[u8; 32],
) -> Result<()> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(auth_key)
        .expect("HMAC accepts 32-byte key");
    mac.update(role_tag);
    mac.update(transcript_hash);
    mac.verify_slice(mac_bytes)
        .map_err(|_| CrodefError::PairingRejected("SAS confirmation MAC mismatch".into()))
}

/// Builds the payload signed by `ed25519_sig` in `PairSasConfirm` (`role_tag || transcript_hash`).
pub fn sas_confirm_sig_payload(role_tag: &[u8], transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(role_tag.len() + 32);
    out.extend_from_slice(role_tag);
    out.extend_from_slice(transcript_hash);
    out
}

/// Verifies a peer's `PairSasConfirm` Ed25519 signature over `role_tag || transcript_hash`.
pub fn verify_sas_confirm_signature(
    peer_ed25519_pk: &[u8; 32],
    role_tag: &[u8],
    transcript_hash: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    let payload = sas_confirm_sig_payload(role_tag, transcript_hash);
    verify_ed25519_signature(peer_ed25519_pk, &payload, signature)
}

fn order_sas_peers<'a>(a: &'a SasPeerInput, b: &'a SasPeerInput) -> (&'a SasPeerInput, &'a SasPeerInput) {
    let key_a = (&a.ed25519_pubkey, &a.x25519_pubkey, &a.nonce);
    let key_b = (&b.ed25519_pubkey, &b.x25519_pubkey, &b.nonce);
    if key_a <= key_b {
        (a, b)
    } else {
        (b, a)
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, slice: &[u8]) {
    let len = u32::try_from(slice.len()).expect("slice length fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(slice);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn token_expiry_and_single_use_burn() {
        let mgr = PairingTokenManager::default();
        assert_eq!(mgr.default_ttl(), Duration::from_secs(120));

        let tok = mgr.issue();
        assert_eq!(tok.token_hex().len(), 32);
        assert!(validate_token_hex(tok.token_hex()).is_ok());
        assert_eq!(mgr.active_count(), 1);

        // First verification succeeds and burns the token.
        let consumed = mgr.verify_and_consume(tok.token_hex()).unwrap();
        assert_eq!(&consumed, tok.raw_bytes());
        assert_eq!(mgr.active_count(), 0);

        // Second verification fails (single-use burn).
        assert!(matches!(
            mgr.verify_and_consume(tok.token_hex()),
            Err(CrodefError::PairingRejected(_))
        ));

        // Expired token is rejected with PairingExpired.
        let short = mgr.issue_with_ttl(Duration::from_millis(10));
        std::thread::sleep(Duration::from_millis(25));
        assert!(matches!(
            mgr.verify_and_consume(short.token_hex()),
            Err(CrodefError::PairingExpired)
        ));
        assert_eq!(mgr.active_count(), 0);
    }

    #[test]
    fn qr_tok_mac_single_use_and_rejection_burn() {
        let mgr = PairingTokenManager::default();
        let tok = mgr.issue();
        let shared = [7u8; 32];
        let th = [9u8; 32];
        let mac = compute_qr_tok_mac(tok.raw_bytes(), &shared, &th);

        mgr.verify_and_consume_qr_mac(&shared, &th, &mac).unwrap();
        // Replay fails.
        assert!(mgr.verify_and_consume_qr_mac(&shared, &th, &mac).is_err());

        // Bad MAC invalidates active token immediately.
        let _tok2 = mgr.issue();
        assert_eq!(mgr.active_count(), 1);
        assert!(mgr
            .verify_and_consume_qr_mac(&shared, &th, &[0xFF; 32])
            .is_err());
        assert_eq!(mgr.active_count(), 0);
    }

    #[test]
    fn qr_uri_roundtrip_and_strict_malformed_rejection() {
        let mgr = PairingTokenManager::default();
        let id = DeviceIdentity::from_seed(&[3u8; 32]);
        let tok = mgr.issue();

        let uri = mgr
            .build_qr_uri(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
                22441,
                &id,
                "Workstation & Lab",
                Some(OsType::Linux),
                &tok,
            )
            .unwrap();

        let parsed = parse_pairing_uri(&uri).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
        assert_eq!(parsed.port, 22441);
        assert_eq!(parsed.fingerprint, id.fingerprint());
        assert_eq!(parsed.token, tok.token_hex());
        assert_eq!(parsed.device_name, "Workstation & Lab");
        assert_eq!(parsed.os, Some(OsType::Linux));

        // Forward-compatible unknown query param is ignored.
        let with_extra = format!("{uri}&future_field=abc");
        assert_eq!(parse_pairing_uri(&with_extra).unwrap(), parsed);

        // IPv6 bracketed URI works.
        let uri_v6 = mgr
            .build_qr_uri(
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)),
                22441,
                &id,
                "Lab",
                None,
                &tok,
            )
            .unwrap();
        assert!(parse_pairing_uri(&uri_v6).is_ok());

        // Expiry check rejects past exp.
        let exp = parsed.expires_at_unix.unwrap();
        assert!(parse_pairing_uri_checked(&uri, exp).is_ok());
        assert!(matches!(
            parse_pairing_uri_checked(&uri, exp + 1),
            Err(CrodefError::PairingExpired)
        ));

        // Strict rejections:
        let fp = id.fingerprint();
        let hex_tok = tok.token_hex();
        let bad_cases = [
            // Wrong scheme
            format!("https://pair?v=1&ip=127.0.0.1&port=22441&fp={fp}&tok={hex_tok}&name=Bob"),
            // Missing v
            format!("crodef://pair?ip=127.0.0.1&port=22441&fp={fp}&tok={hex_tok}&name=Bob"),
            // Wrong version v=2
            format!("crodef://pair?v=2&ip=127.0.0.1&port=22441&fp={fp}&tok={hex_tok}&name=Bob"),
            // Port 0
            format!("crodef://pair?v=1&ip=127.0.0.1&port=0&fp={fp}&tok={hex_tok}&name=Bob"),
            // Non-uppercase / malformed fp
            format!("crodef://pair?v=1&ip=127.0.0.1&port=22441&fp={}&tok={hex_tok}&name=Bob", fp.to_lowercase()),
            format!("crodef://pair?v=1&ip=127.0.0.1&port=22441&fp=BADFP&tok={hex_tok}&name=Bob"),
            // Short or uppercase tok
            format!("crodef://pair?v=1&ip=127.0.0.1&port=22441&fp={fp}&tok=abcd&name=Bob"),
            format!("crodef://pair?v=1&ip=127.0.0.1&port=22441&fp={fp}&tok={}&name=Bob", hex_tok.to_uppercase()),
            // Empty name / whitespace name
            format!("crodef://pair?v=1&ip=127.0.0.1&port=22441&fp={fp}&tok={hex_tok}&name="),
            format!("crodef://pair?v=1&ip=127.0.0.1&port=22441&fp={fp}&tok={hex_tok}&name=%20%20"),
            // Unbracketed IPv6
            format!("crodef://pair?v=1&ip=::1&port=22441&fp={fp}&tok={hex_tok}&name=Bob"),
            // Duplicate parameter
            format!("crodef://pair?v=1&v=1&ip=127.0.0.1&port=22441&fp={fp}&tok={hex_tok}&name=Bob"),
        ];
        for bad in bad_cases {
            assert!(
                parse_pairing_uri(&bad).is_err(),
                "expected URI rejection for: {bad}"
            );
        }
    }

    #[test]
    fn sas_symmetry_and_low_order_point_rejection() {
        let id_a = DeviceIdentity::from_seed(&[10u8; 32]);
        let id_b = DeviceIdentity::from_seed(&[20u8; 32]);

        let eph_a = EphemeralX25519::generate();
        let eph_b = EphemeralX25519::generate();
        let pk_a = eph_a.public_key_bytes();
        let pk_b = eph_b.public_key_bytes();

        let nonce_a = random_nonce_16();
        let nonce_b = random_nonce_16();

        let ss_a = eph_a.diffie_hellman(&pk_b).unwrap();
        let ss_b = eph_b.diffie_hellman(&pk_a).unwrap();
        assert_eq!(&*ss_a, &*ss_b);

        let peer_a = SasPeerInput {
            ed25519_pubkey: id_a.public_key_bytes(),
            x25519_pubkey: pk_a,
            nonce: nonce_a,
        };
        let peer_b = SasPeerInput {
            ed25519_pubkey: id_b.public_key_bytes(),
            x25519_pubkey: pk_b,
            nonce: nonce_b,
        };

        let sas_from_a = derive_sas(&ss_a, SAS_CONTEXT_V1, &peer_a, &peer_b).unwrap();
        let sas_from_b = derive_sas(&ss_b, SAS_CONTEXT_V1, &peer_b, &peer_a).unwrap();

        assert_eq!(sas_from_a.code.len(), 7);
        assert_eq!(sas_from_a.code.as_bytes()[3], b'-');
        assert_eq!(sas_from_a.code, sas_from_b.code);
        assert_eq!(sas_from_a.raw_code, sas_from_b.raw_code);
        assert_eq!(sas_from_a.transcript_hash, sas_from_b.transcript_hash);
        assert_eq!(&*sas_from_a.auth_key, &*sas_from_b.auth_key);

        // Changing context produces a different derivation.
        let diff_ctx = derive_sas(&ss_a, "other-context", &peer_a, &peer_b).unwrap();
        assert_ne!(diff_ctx.transcript_hash, sas_from_a.transcript_hash);

        // SAS confirmation MAC + Ed25519 signature verification.
        let mac_a = compute_sas_confirm_mac(
            &sas_from_a.auth_key,
            b"init",
            &sas_from_a.transcript_hash,
        );
        verify_sas_confirm_mac(
            &sas_from_b.auth_key,
            b"init",
            &sas_from_b.transcript_hash,
            &mac_a,
        )
        .unwrap();
        assert!(verify_sas_confirm_mac(
            &sas_from_b.auth_key,
            b"resp",
            &sas_from_b.transcript_hash,
            &mac_a,
        )
        .is_err());

        let sig_payload = sas_confirm_sig_payload(b"init", &sas_from_a.transcript_hash);
        let sig_a = id_a.sign(&sig_payload);
        verify_sas_confirm_signature(
            &id_a.public_key_bytes(),
            b"init",
            &sas_from_b.transcript_hash,
            &sig_a,
        )
        .unwrap();

        // Low-order / all-zero public point MUST fail contributory check.
        let bad_eph = EphemeralX25519::generate();
        assert!(bad_eph.diffie_hellman(&[0u8; 32]).is_err());
    }

    #[test]
    fn qr_handshake_crypto_roundtrip_and_encoded_ipv6_rejection() {
        let host_id = DeviceIdentity::from_seed(&[31u8; 32]);
        let client_id = DeviceIdentity::from_seed(&[32u8; 32]);
        let mgr = PairingTokenManager::default();
        let tok = mgr.issue();

        let uri = mgr
            .build_qr_uri(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                22441,
                &host_id,
                "Host",
                Some(OsType::Linux),
                &tok,
            )
            .unwrap();
        let qr = parse_pairing_uri(&uri).unwrap();
        let qr_tok = validate_token_hex(&qr.token).unwrap();

        let eph_c = EphemeralX25519::generate();
        let eph_h = EphemeralX25519::generate();
        let epk_c = eph_c.public_key_bytes();
        let epk_h = eph_h.public_key_bytes();
        let nonce_c = random_nonce_16();
        let nonce_h = random_nonce_16();

        let transcript = qr_transcript_bytes(
            &client_id.public_key_bytes(),
            &host_id.public_key_bytes(),
            &epk_c,
            &epk_h,
            &nonce_c,
            &nonce_h,
        );
        let th = qr_transcript_hash(
            &client_id.public_key_bytes(),
            &host_id.public_key_bytes(),
            &epk_c,
            &epk_h,
            &nonce_c,
            &nonce_h,
        );

        let host_sig = host_id.sign(&th);
        verify_ed25519_signature(&host_id.public_key_bytes(), &th, &host_sig).unwrap();

        let ss_c = eph_c.diffie_hellman(&epk_h).unwrap();
        let ss_h = eph_h.diffie_hellman(&epk_c).unwrap();
        assert_eq!(&*ss_c, &*ss_h);

        let tok_mac = compute_qr_tok_mac(&qr_tok, &ss_c, &th);
        let client_digest = qr_client_sig_digest(&transcript, &tok_mac);
        let client_sig = client_id.sign(&client_digest);

        mgr.verify_and_consume_qr_mac(&ss_h, &th, &tok_mac).unwrap();
        verify_ed25519_signature(&client_id.public_key_bytes(), &client_digest, &client_sig)
            .unwrap();

        // Percent-encoded unbracketed IPv6 must also be rejected.
        let bad_v6 = format!(
            "crodef://pair?v=1&ip=fe80%3A%3A1&port=22441&fp={}&tok={}&name=Host",
            host_id.fingerprint(),
            mgr.issue().token_hex()
        );
        assert!(parse_pairing_uri(&bad_v6).is_err());
    }
}
