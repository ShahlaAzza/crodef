use crate::error::{CrodefError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

/// Unique identifier for a Crodef peer device (e.g., canonical Ed25519 fingerprint or UUID).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(pub String);

impl DeviceId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for DeviceId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for DeviceId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for DeviceId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Operating system of a Crodef device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsType {
    Linux,
    Windows,
    Android,
    MacOs,
    #[serde(other)]
    Unknown,
}

impl OsType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Android => "android",
            Self::MacOs => "mac_os",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for OsType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OsType {
    type Err = CrodefError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "windows" => Ok(Self::Windows),
            "android" => Ok(Self::Android),
            "macos" | "mac_os" | "darwin" => Ok(Self::MacOs),
            "unknown" => Ok(Self::Unknown),
            other => Err(CrodefError::InvalidInput(format!("unknown OS type: {other}"))),
        }
    }
}

/// Unique identifier for a shared folder exposed by a host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ShareId(pub String);

impl ShareId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for ShareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ShareId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ShareId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ShareId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Per-device / per-share access permission level ordered from least to greatest privilege.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    #[default]
    None = 0,
    ReadOnly = 1,
    ReadWrite = 2,
}

impl AccessLevel {
    /// Returns `true` when at least read access is granted.
    pub const fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    /// Returns `true` when write/mutation access is granted.
    pub const fn can_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    /// Returns `true` when `self` satisfies `required`.
    pub const fn allows(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }

    /// Returns the stricter (minimum) of two access levels.
    pub fn intersect(self, other: Self) -> Self {
        std::cmp::min(self, other)
    }

    /// Returns the broader (maximum) of two access levels.
    pub fn max_grant(self, other: Self) -> Self {
        std::cmp::max(self, other)
    }

    /// Resolves effective access when an explicit per-device override may exist over a fallback default.
    pub fn resolve(per_device_override: Option<Self>, fallback_default: Self) -> Self {
        per_device_override.unwrap_or(fallback_default)
    }
}

/// A paired and pinned peer device stored in the local trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub id: DeviceId,
    pub name: String,
    pub os: OsType,
    pub ed25519_pubkey: [u8; 32],
    pub fingerprint: String,
    pub paired_at_unix: u64,
    #[serde(default)]
    pub last_seen_unix: Option<u64>,
    #[serde(default)]
    pub last_addrs: Vec<IpAddr>,
    #[serde(default)]
    pub default_access: AccessLevel,
    #[serde(default)]
    pub revoked: bool,
}

/// Backing storage implementation for a shared folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareBackend {
    PosixPath(PathBuf),
    AndroidSaf { tree_uri: String },
}

/// A local folder exposed by this host over the Crodef VFS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolder {
    pub id: ShareId,
    pub name: String,
    pub backend: ShareBackend,
    pub default_access: AccessLevel,
    #[serde(default)]
    pub per_device_access: BTreeMap<DeviceId, AccessLevel>,
    pub enabled: bool,
}

impl SharedFolder {
    /// Computes the effective access level for a given `DeviceId` using folder-level policy.
    ///
    /// Precedence:
    /// 1. If `!self.enabled`, returns `AccessLevel::None`.
    /// 2. If `self.per_device_access` contains an explicit entry for `device_id`, returns it.
    /// 3. Otherwise returns `self.default_access`.
    pub fn effective_access(&self, device_id: &DeviceId) -> AccessLevel {
        if !self.enabled {
            return AccessLevel::None;
        }
        AccessLevel::resolve(self.per_device_access.get(device_id).copied(), self.default_access)
    }

    /// Computes effective access for a full `TrustedDevice` record, respecting revocation and
    /// device-level defaults when no explicit per-share override exists.
    pub fn effective_access_for_device(&self, device: &TrustedDevice) -> AccessLevel {
        if !self.enabled || device.revoked {
            return AccessLevel::None;
        }
        if let Some(&override_level) = self.per_device_access.get(&device.id) {
            return override_level;
        }
        self.default_access.intersect(device.default_access)
    }
}

/// Kind of virtual filesystem node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsNodeKind {
    File,
    Directory,
    Symlink,
}

/// Portable file or directory metadata returned across VFS, SFTP, and FFI layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsMetadata {
    pub kind: VfsNodeKind,
    pub size: u64,
    pub permissions: u32,
    pub modified_unix: u64,
    #[serde(default)]
    pub accessed_unix: Option<u64>,
    #[serde(default)]
    pub created_unix: Option<u64>,
    #[serde(default)]
    pub readonly: bool,
}

impl VfsMetadata {
    pub fn file(size: u64, modified_unix: u64) -> Self {
        Self {
            kind: VfsNodeKind::File,
            size,
            permissions: 0o644,
            modified_unix,
            accessed_unix: None,
            created_unix: None,
            readonly: false,
        }
    }

    pub fn directory(modified_unix: u64) -> Self {
        Self {
            kind: VfsNodeKind::Directory,
            size: 0,
            permissions: 0o755,
            modified_unix,
            accessed_unix: None,
            created_unix: None,
            readonly: false,
        }
    }
}

/// Single directory entry returned by `readdir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDirEntry {
    pub name: String,
    pub metadata: VfsMetadata,
}

/// Filesystem capacity metrics returned by `statfs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsStatFs {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub block_size: u32,
    pub max_name_len: u32,
}

/// A peer discovered on the LAN via mDNS (`_crodef._tcp.local.`) or manual entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: DeviceId,
    pub name: String,
    pub os: OsType,
    pub protocol_version: u16,
    pub addrs: Vec<IpAddr>,
    pub sftp_port: u16,
    #[serde(default)]
    pub pair_port: Option<u16>,
    pub discovered_at_unix: u64,
}

/// QR pairing payload encoded as `crodef://pair?v=1&ip=...&port=22441&fp=...&tok=...&name=...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingQrPayload {
    pub version: u16,
    pub ip: IpAddr,
    pub port: u16,
    pub fingerprint: String,
    pub token: String,
    pub device_name: String,
    #[serde(default)]
    pub os: Option<OsType>,
    #[serde(default)]
    pub expires_at_unix: Option<u64>,
}

impl PairingQrPayload {
    /// Serializes this payload into a canonical `crodef://pair?...` URI.
    pub fn to_uri(&self) -> String {
        let ip_str = match self.ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let mut uri = format!(
            "crodef://pair?v={}&ip={}&port={}&fp={}&tok={}&name={}",
            self.version,
            ip_str,
            self.port,
            percent_encode(&self.fingerprint),
            percent_encode(&self.token),
            percent_encode(&self.device_name),
        );
        if let Some(os) = self.os {
            uri.push_str("&os=");
            uri.push_str(os.as_str());
        }
        if let Some(exp) = self.expires_at_unix {
            uri.push_str("&exp=");
            uri.push_str(&exp.to_string());
        }
        uri
    }

    /// Parses a `crodef://pair?...` URI into a validated `PairingQrPayload`.
    pub fn from_uri(uri: &str) -> Result<Self> {
        let rest = uri
            .strip_prefix("crodef://pair?")
            .ok_or_else(|| CrodefError::InvalidInput("URI must start with crodef://pair?".into()))?;

        let mut version: Option<u16> = None;
        let mut ip: Option<IpAddr> = None;
        let mut port: Option<u16> = None;
        let mut fingerprint: Option<String> = None;
        let mut token: Option<String> = None;
        let mut device_name: Option<String> = None;
        let mut os: Option<OsType> = None;
        let mut expires_at_unix: Option<u64> = None;

        for pair in rest.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| CrodefError::InvalidInput(format!("malformed query pair: {pair}")))?;
            let decoded = percent_decode(v)?;
            match k {
                "v" => {
                    version = Some(
                        decoded
                            .parse()
                            .map_err(|_| CrodefError::InvalidInput("invalid pairing version".into()))?,
                    );
                }
                "ip" => {
                    let trimmed = decoded
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(&decoded);
                    ip = Some(
                        trimmed
                            .parse()
                            .map_err(|_| CrodefError::InvalidInput("invalid pairing ip".into()))?,
                    );
                }
                "port" => {
                    port = Some(
                        decoded
                            .parse()
                            .map_err(|_| CrodefError::InvalidInput("invalid pairing port".into()))?,
                    );
                }
                "fp" => fingerprint = Some(decoded),
                "tok" => token = Some(decoded),
                "name" => device_name = Some(decoded),
                "os" => os = Some(OsType::from_str(&decoded)?),
                "exp" => {
                    expires_at_unix = Some(
                        decoded
                            .parse()
                            .map_err(|_| CrodefError::InvalidInput("invalid pairing expiry".into()))?,
                    );
                }
                _ => {}
            }
        }

        let fp = fingerprint.ok_or_else(|| CrodefError::InvalidInput("missing fp".into()))?;
        let tok = token.ok_or_else(|| CrodefError::InvalidInput("missing tok".into()))?;
        let name = device_name.ok_or_else(|| CrodefError::InvalidInput("missing name".into()))?;
        if fp.is_empty() || tok.is_empty() || name.is_empty() {
            return Err(CrodefError::InvalidInput(
                "fp, tok, and name must not be empty".into(),
            ));
        }

        Ok(Self {
            version: version.unwrap_or(1),
            ip: ip.ok_or_else(|| CrodefError::InvalidInput("missing ip".into()))?,
            port: port.ok_or_else(|| CrodefError::InvalidInput("missing port".into()))?,
            fingerprint: fp,
            token: tok,
            device_name: name,
            os,
            expires_at_unix,
        })
    }
}

/// Snapshot of an active authenticated incoming peer session on the host server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSessionInfo {
    pub device_id: DeviceId,
    pub device_name: String,
    pub remote_addr: String,
    pub connected_at_unix: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// Public summary of a share exposed by a remote peer over `crodef-ctrl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteShareInfo {
    pub id: ShareId,
    pub name: String,
    pub access: AccessLevel,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub available_bytes: Option<u64>,
}

/// Wire messages exchanged over the `crodef-ctrl` SSH channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Ping {
        timestamp_ms: u64,
    },
    Pong {
        timestamp_ms: u64,
    },
    DeviceInfoRequest,
    DeviceInfo {
        device_id: DeviceId,
        name: String,
        os: OsType,
        protocol_version: u16,
    },
    ListSharesRequest,
    ListSharesResponse {
        shares: Vec<RemoteShareInfo>,
    },
    SharesUpdated {
        shares: Vec<RemoteShareInfo>,
    },
    Error {
        code: String,
        message: String,
    },
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            _ => {
                out.push('%');
                out.push(hex_char(byte >> 4));
                out.push(hex_char(byte & 0x0f));
            }
        }
    }
    out
}

fn hex_char(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CrodefError::InvalidInput("truncated percent escape".into()));
            }
            let hi = from_hex_digit(bytes[i + 1])?;
            let lo = from_hex_digit(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| CrodefError::InvalidInput("invalid UTF-8 in URI".into()))
}

fn from_hex_digit(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CrodefError::InvalidInput("invalid hex escape in URI".into())),
    }
}
