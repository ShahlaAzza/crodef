use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand::rand_core::{TryRng, UnwrapErr};
use rand::rngs::SysRng;
use subtle::ConstantTimeEq;

/// Default username used when HTTP Basic authentication is enabled.
pub const DEFAULT_WEBDAV_USERNAME: &str = "crodef";

/// Length of generated CSPRNG URL-safe alphanumeric passwords.
const PASSWORD_LEN: usize = 16;

/// URL-safe alphanumeric alphabet (62 characters).
const ALPHANUMERIC_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Generates a 16-character URL-safe alphanumeric CSPRNG password using `SysRng`.
pub fn generate_webdav_password() -> String {
    generate_alphanumeric_password(PASSWORD_LEN)
}

/// HTTP Basic authentication configuration for a mounted WebDAV server.
#[derive(Clone)]
pub(crate) struct WebDavAuth {
    enabled: bool,
    username: Option<String>,
    password: Option<String>,
    expected_credentials: Option<String>,
}

impl WebDavAuth {
    /// Builds a new authentication configuration.
    ///
    /// When `auth_required` is `true`, uses `supplied_password` if non-empty, otherwise generates
    /// a 16-character CSPRNG URL-safe alphanumeric password via the OS RNG (`SysRng`).
    pub(crate) fn with_password(auth_required: bool, supplied_password: Option<String>) -> Self {
        if !auth_required {
            return Self {
                enabled: false,
                username: None,
                password: None,
                expected_credentials: None,
            };
        }

        let username = DEFAULT_WEBDAV_USERNAME.to_string();
        let password = match supplied_password {
            Some(p) if !p.is_empty() => p,
            _ => generate_webdav_password(),
        };
        let expected = format!("{username}:{password}");

        Self {
            enabled: true,
            username: Some(username),
            password: Some(password),
            expected_credentials: Some(expected),
        }
    }

    #[cfg(test)]
    pub(crate) fn new(auth_required: bool) -> Self {
        Self::with_password(auth_required, None)
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub(crate) fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    /// Verifies an incoming `Authorization` header value in constant time.
    pub(crate) fn verify_header(&self, authorization_header: Option<&str>) -> bool {
        if !self.enabled {
            return true;
        }
        let Some(expected) = self.expected_credentials.as_deref() else {
            return false;
        };
        let Some(raw_header) = authorization_header else {
            return false;
        };

        let trimmed = raw_header.trim();
        let Some((scheme, encoded)) = split_once_ascii_whitespace(trimmed) else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }

        let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
            return false;
        };

        constant_time_slice_eq(&decoded, expected.as_bytes())
    }
}

impl std::fmt::Debug for WebDavAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavAuth")
            .field("enabled", &self.enabled)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

fn split_once_ascii_whitespace(input: &str) -> Option<(&str, &str)> {
    let idx = input.find(|c: char| c.is_ascii_whitespace())?;
    let (left, right) = input.split_at(idx);
    let right = right.trim_start();
    if left.is_empty() || right.is_empty() {
        None
    } else {
        Some((left, right))
    }
}

/// Constant-time equality over byte slices without leaking contents of matching-length inputs.
fn constant_time_slice_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Generates `len` uniform URL-safe alphanumeric characters using rejection sampling over OS `SysRng`.
pub(crate) fn generate_alphanumeric_password(len: usize) -> String {
    // 256 - (256 % 62) = 248 -> completely uniform distribution over 62 chars.
    const UNIFORM_LIMIT: u8 = 248;

    let mut rng = UnwrapErr(SysRng);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];

    while out.len() < len {
        let _ = rng.try_fill_bytes(&mut buf);
        for &byte in &buf {
            if byte < UNIFORM_LIMIT {
                let idx = (byte % 62) as usize;
                out.push(ALPHANUMERIC_ALPHABET[idx] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_16_char_alphanumeric_passwords() {
        let p1 = generate_alphanumeric_password(16);
        let p2 = generate_alphanumeric_password(16);
        assert_eq!(p1.len(), 16);
        assert_eq!(p2.len(), 16);
        assert!(p1.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert!(p2.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(p1, p2);
    }

    #[test]
    fn verifies_basic_auth_constant_time() {
        let auth = WebDavAuth::new(true);
        assert_eq!(auth.username(), Some("crodef"));
        let pass = auth.password().unwrap();
        assert_eq!(pass.len(), 16);

        let valid_token = STANDARD.encode(format!("crodef:{pass}"));
        assert!(auth.verify_header(Some(&format!("Basic {valid_token}"))));
        assert!(auth.verify_header(Some(&format!("basic   {valid_token} "))));

        let wrong_token = STANDARD.encode("crodef:wrongpassword12");
        assert!(!auth.verify_header(Some(&format!("Basic {wrong_token}"))));
        assert!(!auth.verify_header(Some("Bearer abc")));
        assert!(!auth.verify_header(Some("Basic !!!not-base64!!!")));
        assert!(!auth.verify_header(None));
    }

    #[test]
    fn auth_disabled_allows_all_requests() {
        let auth = WebDavAuth::new(false);
        assert!(!auth.is_enabled());
        assert_eq!(auth.username(), None);
        assert_eq!(auth.password(), None);
        assert!(auth.verify_header(None));
    }

    #[test]
    fn supplied_password_is_used_when_non_empty() {
        let auth = WebDavAuth::with_password(true, Some("CustomPass987654".into()));
        assert!(auth.is_enabled());
        assert_eq!(auth.username(), Some("crodef"));
        assert_eq!(auth.password(), Some("CustomPass987654"));

        let valid_token = STANDARD.encode("crodef:CustomPass987654");
        assert!(auth.verify_header(Some(&format!("Basic {valid_token}"))));

        let disabled = WebDavAuth::with_password(false, Some("IgnoredPass".into()));
        assert!(!disabled.is_enabled());
        assert_eq!(disabled.username(), None);
        assert_eq!(disabled.password(), None);
        assert!(disabled.verify_header(None));

        let empty_fallback = WebDavAuth::with_password(true, Some(String::new()));
        assert_eq!(empty_fallback.password().unwrap().len(), 16);
    }
}
