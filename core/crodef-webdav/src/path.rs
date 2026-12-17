use std::fmt;

/// Path validation error mapping cleanly to HTTP 400 / 403 / 502 status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathError {
    BadRequest(&'static str),
    Forbidden(&'static str),
    BadGateway(&'static str),
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(msg) | Self::Forbidden(msg) | Self::BadGateway(msg) => {
                f.write_str(msg)
            }
        }
    }
}

/// Decodes and normalizes an HTTP request-target into a canonical Crodef virtual path (`/`, `/Share`, `/Share/a/b`).
///
/// Handles both origin-form (`/a/b?q=1`) and absolute-form (`http://127.0.0.1:8080/a/b?q=1`),
/// strips query strings and fragments before decoding, percent-decodes UTF-8, normalizes `/`,
/// and strictly rejects `..`, `\`, and NUL bytes.
pub(crate) fn decode_request_path(raw_target: &str) -> Result<String, PathError> {
    if raw_target == "*" {
        return Ok("/".to_string());
    }

    let path_only = strip_scheme_authority_and_query(raw_target)?;
    normalize_encoded_path(path_only)
}

/// Parses a WebDAV `Destination` header (full URL or path) into a validated Crodef virtual path.
///
/// Ensures any absolute URL points to the local loopback server (or the request's `Host` authority)
/// so requests cannot reference remote hosts.
pub(crate) fn decode_destination_header(
    raw_destination: &str,
    request_host: Option<&str>,
    server_port: u16,
) -> Result<String, PathError> {
    let trimmed = raw_destination.trim();
    if trimmed.is_empty() {
        return Err(PathError::BadRequest("empty Destination header"));
    }

    let path_part = if let Some(after_scheme) = strip_http_scheme(trimmed) {
        let (authority, rest) = match after_scheme.find(['/', '?', '#']) {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        if !is_allowed_local_authority(authority, request_host, server_port) {
            return Err(PathError::BadGateway(
                "Destination URI targets a different server",
            ));
        }
        strip_query_and_fragment(rest)
    } else if trimmed.contains("://") {
        return Err(PathError::BadGateway(
            "unsupported URI scheme in Destination header",
        ));
    } else {
        if !trimmed.starts_with('/') {
            return Err(PathError::BadRequest(
                "Destination path must be absolute or full HTTP URI",
            ));
        }
        strip_query_and_fragment(trimmed)
    };

    normalize_encoded_path(path_part)
}

fn strip_scheme_authority_and_query(raw_target: &str) -> Result<&str, PathError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(PathError::BadRequest("empty request target"));
    }

    let without_authority = if let Some(after_scheme) = strip_http_scheme(trimmed) {
        match after_scheme.find(['/', '?', '#']) {
            Some(idx) => &after_scheme[idx..],
            None => "/",
        }
    } else if trimmed.contains("://") {
        return Err(PathError::BadRequest("unsupported URI scheme"));
    } else {
        trimmed
    };

    Ok(strip_query_and_fragment(without_authority))
}

fn strip_http_scheme(input: &str) -> Option<&str> {
    if input.len() >= 7 && input[..7].eq_ignore_ascii_case("http://") {
        Some(&input[7..])
    } else if input.len() >= 8 && input[..8].eq_ignore_ascii_case("https://") {
        Some(&input[8..])
    } else {
        None
    }
}

fn strip_query_and_fragment(input: &str) -> &str {
    match input.find(['?', '#']) {
        Some(idx) => &input[..idx],
        None => input,
    }
}

fn is_allowed_local_authority(
    authority: &str,
    request_host: Option<&str>,
    server_port: u16,
) -> bool {
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return false;
    }

    let (host, port_opt) = split_host_port(host_port);
    if let Some(port) = port_opt {
        if port != server_port {
            return false;
        }
    }

    if host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host == "::1"
    {
        return true;
    }

    if let Some(req_host) = request_host {
        let (req_h, _) = split_host_port(req_host.trim());
        if !req_h.is_empty() && host.eq_ignore_ascii_case(req_h) {
            return true;
        }
    }

    false
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end_bracket) = rest.find(']') {
            let host = &rest[..end_bracket];
            let tail = &rest[end_bracket + 1..];
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (authority, None)
}

fn normalize_encoded_path(encoded_path: &str) -> Result<String, PathError> {
    if encoded_path.contains('\0') {
        return Err(PathError::BadRequest("NUL byte in request path"));
    }
    if encoded_path.contains('\\') {
        return Err(PathError::Forbidden(
            "backslash separator not allowed in path",
        ));
    }

    let decoded = percent_decode_utf8(encoded_path)?;

    if decoded.contains('\0') {
        return Err(PathError::BadRequest("NUL byte in decoded path"));
    }
    if decoded.contains('\\') {
        return Err(PathError::Forbidden(
            "backslash separator not allowed in decoded path",
        ));
    }

    let mut segments = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathError::Forbidden("parent directory traversal blocked"));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

fn percent_decode_utf8(input: &str) -> Result<String, PathError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathError::BadRequest("truncated percent encoding in path"));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PathError::BadRequest("invalid UTF-8 in path"))
}

fn hex_nibble(b: u8) -> Result<u8, PathError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PathError::BadRequest("invalid hex escape in path")),
    }
}

/// Encodes a virtual path for RFC 3986 `<D:href>` and HTML `<a href>` attributes.
///
/// Preserves `/` separators, percent-encodes each path segment using RFC 3986 unreserved
/// characters, and appends a trailing `/` for directories (and keeps `/` for root).
pub(crate) fn encode_href_path(vpath: &str, is_dir: bool) -> String {
    if vpath == "/" {
        return "/".to_string();
    }
    let mut out = String::with_capacity(vpath.len() + 8);
    for seg in vpath.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        encode_rfc3986_segment_into(seg, &mut out);
    }
    if out.is_empty() {
        out.push('/');
    } else if is_dir {
        out.push('/');
    }
    out
}

fn encode_rfc3986_segment_into(seg: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in seg.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
}

/// Returns the parent virtual path (`None` only for `/`).
pub(crate) fn parent_virtual_path(vpath: &str) -> Option<&str> {
    if vpath == "/" {
        return None;
    }
    match vpath.rfind('/') {
        Some(0) | None => Some("/"),
        Some(idx) => Some(&vpath[..idx]),
    }
}

/// Returns the terminal segment name of `vpath` (`"/"` for root).
pub(crate) fn display_name(vpath: &str) -> &str {
    if vpath == "/" {
        "/"
    } else {
        vpath.rsplit('/').next().unwrap_or(vpath)
    }
}

/// Joins a normalized virtual parent path and a child segment.
pub(crate) fn join_virtual_path(parent: &str, child: &str) -> String {
    if parent == "/" {
        format!("/{child}")
    } else {
        format!("{parent}/{child}")
    }
}

/// Returns `true` if `vpath` is `/` or a single-segment share root (`/<ShareName>`).
pub(crate) fn is_root_or_share_mount(vpath: &str) -> bool {
    vpath == "/" || vpath.trim_start_matches('/').find('/').is_none()
}

/// Returns the number of normalized segments in `vpath` (`0` for `/`, `1` for `/A`, `2` for `/A/B`).
pub(crate) fn path_segment_count(vpath: &str) -> usize {
    vpath.split('/').filter(|s| !s.is_empty()).count()
}

/// Returns `true` if `candidate` is strictly inside `ancestor` (`ancestor/...`).
pub(crate) fn is_strict_descendant(candidate: &str, ancestor: &str) -> bool {
    if ancestor == "/" {
        return candidate != "/";
    }
    candidate
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_normalizes_safe_paths() {
        assert_eq!(decode_request_path("/").unwrap(), "/");
        assert_eq!(decode_request_path("///./").unwrap(), "/");
        assert_eq!(decode_request_path("/rw/hello%20world.txt?dl=1").unwrap(), "/rw/hello world.txt");
        assert_eq!(decode_request_path("/rw/a+b%3Fc.txt?foo=bar").unwrap(), "/rw/a+b?c.txt");
        assert_eq!(
            decode_request_path("http://127.0.0.1:9000/rw/caf%C3%A9.txt?x=1").unwrap(),
            "/rw/café.txt"
        );
    }

    #[test]
    fn rejects_traversal_backslash_nul_and_invalid_utf8() {
        assert!(matches!(
            decode_request_path("/rw/../ro/secret.txt"),
            Err(PathError::Forbidden(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/%2e%2e/ro/secret.txt"),
            Err(PathError::Forbidden(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/%2E%2E%2Fsecret"),
            Err(PathError::Forbidden(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/evil%5cfile.txt"),
            Err(PathError::Forbidden(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/evil\\file.txt"),
            Err(PathError::Forbidden(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/evil%00.txt"),
            Err(PathError::BadRequest(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/bad%FF.txt"),
            Err(PathError::BadRequest(_))
        ));
        assert!(matches!(
            decode_request_path("/rw/bad%2"),
            Err(PathError::BadRequest(_))
        ));
    }

    #[test]
    fn encodes_rfc3986_hrefs() {
        assert_eq!(encode_href_path("/", true), "/");
        assert_eq!(encode_href_path("/rw", true), "/rw/");
        assert_eq!(
            encode_href_path("/rw/My File #1?.txt", false),
            "/rw/My%20File%20%231%3F.txt"
        );
    }

    #[test]
    fn destination_header_parses_local_urls_and_rejects_external_hosts() {
        assert_eq!(
            decode_destination_header("http://127.0.0.1:8080/rw/moved%20file.txt", Some("127.0.0.1:8080"), 8080).unwrap(),
            "/rw/moved file.txt"
        );
        assert_eq!(
            decode_destination_header("/rw/sub/dest.txt", Some("127.0.0.1:8080"), 8080).unwrap(),
            "/rw/sub/dest.txt"
        );
        assert!(matches!(
            decode_destination_header("http://evil.example/rw/dest.txt", Some("127.0.0.1:8080"), 8080),
            Err(PathError::BadGateway(_))
        ));
        assert!(matches!(
            decode_destination_header("http://127.0.0.1:9999/rw/dest.txt", Some("127.0.0.1:8080"), 8080),
            Err(PathError::BadGateway(_))
        ));
    }
}
