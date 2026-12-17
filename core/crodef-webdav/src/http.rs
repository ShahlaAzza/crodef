use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

/// Streaming chunk size (256 KiB) used for both `GET` (`read_at`) and `PUT` (`write_at`).
pub(crate) const STREAM_CHUNK_SIZE: usize = 256 * 1024;

/// Maximum request-line byte length (8 KiB).
const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;

/// Maximum total header section size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum number of headers per request.
const MAX_HEADERS: usize = 128;

/// Maximum chunk-size header line length.
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;

/// Idle timeout between keep-alive HTTP/1.1 requests.
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    Http10,
    Http11,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyKind {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug)]
pub(crate) struct HttpRequestHead {
    pub(crate) method: String,
    pub(crate) raw_target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body_kind: BodyKind,
    pub(crate) keep_alive: bool,
    pub(crate) expect_continue: bool,
}

impl HttpRequestHead {
    pub(crate) fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn has_unread_body(&self) -> bool {
        matches!(self.body_kind, BodyKind::Chunked)
            || matches!(self.body_kind, BodyKind::ContentLength(n) if n > 0)
    }
}

#[derive(Debug)]
pub(crate) enum ParseHeadError {
    BadRequest(&'static str),
    UriTooLong,
    HeadersTooLarge,
    UnsupportedVersion,
    NotImplemented(&'static str),
    Io(std::io::Error),
}

#[derive(Debug)]
pub(crate) enum BodyReadError<E = std::convert::Infallible> {
    Malformed(&'static str),
    TooLarge,
    Io(std::io::Error),
    Sink(E),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteRange {
    Satisfied { start: u64, end_inclusive: u64 },
    Unsatisfiable,
}

/// Parses an HTTP `Range: bytes=...` header value against `file_size`.
///
/// Returns `None` if no `bytes=` range specification applies (e.g. non-`bytes` unit or multi-range
/// fallback to full `200 OK`). Returns `Some(ByteRange::Satisfied { .. })` for `206`, or
/// `Some(ByteRange::Unsatisfiable)` for `416`.
pub(crate) fn parse_range_header(raw: &str, file_size: u64) -> Option<ByteRange> {
    let trimmed = raw.trim();
    let eq_idx = trimmed.find('=')?;
    let unit = trimmed[..eq_idx].trim();
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let spec = trimmed[eq_idx + 1..].trim();
    if spec.contains(',') {
        // Multi-range requests fall back to serving the full 200 entity per RFC 9110.
        return None;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return Some(ByteRange::Unsatisfiable);
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() && end_str.is_empty() {
        return Some(ByteRange::Unsatisfiable);
    }

    if start_str.is_empty() {
        // Suffix range: bytes=-suffix
        let Ok(suffix) = end_str.parse::<u64>() else {
            return Some(ByteRange::Unsatisfiable);
        };
        if suffix == 0 || file_size == 0 {
            return Some(ByteRange::Unsatisfiable);
        }
        let len = suffix.min(file_size);
        let start = file_size - len;
        let end_inclusive = file_size - 1;
        return Some(ByteRange::Satisfied {
            start,
            end_inclusive,
        });
    }

    let Ok(start) = start_str.parse::<u64>() else {
        return Some(ByteRange::Unsatisfiable);
    };
    if file_size == 0 || start >= file_size {
        return Some(ByteRange::Unsatisfiable);
    }

    if end_str.is_empty() {
        // Open-ended range: bytes=start-
        return Some(ByteRange::Satisfied {
            start,
            end_inclusive: file_size - 1,
        });
    }

    let Ok(end) = end_str.parse::<u64>() else {
        return Some(ByteRange::Unsatisfiable);
    };
    if start > end {
        return Some(ByteRange::Unsatisfiable);
    }

    Some(ByteRange::Satisfied {
        start,
        end_inclusive: end.min(file_size - 1),
    })
}

/// Reads the next HTTP/1.x request head from `reader`, returning `Ok(None)` on clean EOF or shutdown.
pub(crate) async fn read_request_head<R>(
    reader: &mut BufReader<R>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Option<HttpRequestHead>, ParseHeadError>
where
    R: AsyncRead + Unpin,
{
    let request_line = match read_request_line(reader, shutdown_rx).await? {
        Some(line) => line,
        None => return Ok(None),
    };

    let mut parts = request_line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or(ParseHeadError::BadRequest("missing HTTP method"))?;
    let raw_target = parts
        .next()
        .ok_or(ParseHeadError::BadRequest("missing request target"))?;
    let version_str = parts
        .next()
        .ok_or(ParseHeadError::BadRequest("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(ParseHeadError::BadRequest("extra tokens in request line"));
    }
    if !is_valid_token(method) {
        return Err(ParseHeadError::BadRequest("invalid HTTP method token"));
    }
    let version = match version_str {
        "HTTP/1.1" => HttpVersion::Http11,
        "HTTP/1.0" => HttpVersion::Http10,
        _ => return Err(ParseHeadError::UnsupportedVersion),
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;

    loop {
        if *shutdown_rx.borrow() {
            return Ok(None);
        }
        let line = match read_crlf_line_with_limit(reader, MAX_HEADER_BYTES - header_bytes).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(ParseHeadError::BadRequest("unexpected EOF in headers")),
            Err(LineError::TooLong) => return Err(ParseHeadError::HeadersTooLarge),
            Err(LineError::InvalidUtf8) => {
                return Err(ParseHeadError::BadRequest("non-UTF-8 header line"))
            }
            Err(LineError::Io(e)) => return Err(ParseHeadError::Io(e)),
        };

        header_bytes += line.len() + 2;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ParseHeadError::HeadersTooLarge);
        }
        if line.starts_with([' ', '\t']) {
            return Err(ParseHeadError::BadRequest("obsolete header line folding"));
        }

        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(ParseHeadError::BadRequest("malformed header line"));
        };
        if raw_name.is_empty() || !is_valid_token(raw_name) {
            return Err(ParseHeadError::BadRequest("invalid header name"));
        }
        headers.push((raw_name.to_ascii_lowercase(), raw_val.trim().to_string()));
    }

    if version == HttpVersion::Http11 {
        let host_count = headers.iter().filter(|(k, _)| k == "host").count();
        if host_count != 1 {
            return Err(ParseHeadError::BadRequest(
                "HTTP/1.1 requires exactly one Host header",
            ));
        }
    }

    let mut is_chunked = false;
    for (k, v) in &headers {
        if k == "transfer-encoding" {
            let mut saw_chunked = false;
            for coding in v.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if coding.eq_ignore_ascii_case("chunked") {
                    saw_chunked = true;
                } else {
                    return Err(ParseHeadError::NotImplemented(
                        "unsupported Transfer-Encoding",
                    ));
                }
            }
            if saw_chunked {
                is_chunked = true;
            }
        }
    }

    let mut parsed_content_len: Option<u64> = None;
    for (k, v) in &headers {
        if k == "content-length" {
            let len = v
                .parse::<u64>()
                .map_err(|_| ParseHeadError::BadRequest("invalid Content-Length"))?;
            if let Some(prev) = parsed_content_len {
                if prev != len {
                    return Err(ParseHeadError::BadRequest("conflicting Content-Length headers"));
                }
            }
            parsed_content_len = Some(len);
        }
    }

    if is_chunked && parsed_content_len.is_some() {
        return Err(ParseHeadError::BadRequest(
            "ambiguous Transfer-Encoding and Content-Length",
        ));
    }

    let body_kind = if is_chunked {
        BodyKind::Chunked
    } else if let Some(len) = parsed_content_len {
        BodyKind::ContentLength(len)
    } else {
        BodyKind::None
    };

    let mut conn_close = false;
    let mut conn_keep_alive = false;
    for (k, v) in &headers {
        if k == "connection" {
            for token in v.split(',').map(|s| s.trim()) {
                if token.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        }
    }

    let keep_alive = match version {
        HttpVersion::Http11 => !conn_close,
        HttpVersion::Http10 => conn_keep_alive && !conn_close,
    };

    let expect_continue = headers
        .iter()
        .any(|(k, v)| k == "expect" && v.eq_ignore_ascii_case("100-continue"));

    Ok(Some(HttpRequestHead {
        method: method.to_ascii_uppercase(),
        raw_target: raw_target.to_string(),
        headers,
        body_kind,
        keep_alive,
        expect_continue,
    }))
}

/// Reads the entire request body (for bounded XML payloads like `PROPFIND`/`LOCK`) into memory.
pub(crate) async fn read_body_bounded<R>(
    reader: &mut BufReader<R>,
    body_kind: BodyKind,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    stream_request_body(reader, body_kind, max_bytes.max(1), |chunk| {
        if out.len() + chunk.len() > max_bytes {
            return std::future::ready(Err(BodyReadError::TooLarge));
        }
        out.extend_from_slice(chunk);
        std::future::ready(Ok(()))
    })
    .await?;
    Ok(out)
}

/// Streams a `Content-Length` or `Transfer-Encoding: chunked` body in chunks up to `chunk_size` bytes.
pub(crate) async fn stream_request_body<R, E, F, Fut>(
    reader: &mut BufReader<R>,
    body_kind: BodyKind,
    chunk_size: usize,
    mut on_chunk: F,
) -> Result<(), BodyReadError<E>>
where
    R: AsyncRead + Unpin,
    F: FnMut(&[u8]) -> Fut,
    Fut: std::future::Future<Output = Result<(), BodyReadError<E>>>,
{
    let chunk_cap = chunk_size.max(1);
    match body_kind {
        BodyKind::None | BodyKind::ContentLength(0) => Ok(()),
        BodyKind::ContentLength(mut remaining) => {
            let mut buf = vec![0u8; chunk_cap.min(remaining as usize)];
            while remaining > 0 {
                let to_read = remaining.min(chunk_cap as u64) as usize;
                reader.read_exact(&mut buf[..to_read]).await.map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        BodyReadError::Malformed("unexpected EOF reading Content-Length body")
                    } else {
                        BodyReadError::Io(e)
                    }
                })?;
                on_chunk(&buf[..to_read]).await?;
                remaining -= to_read as u64;
            }
            Ok(())
        }
        BodyKind::Chunked => {
            let mut buf = Vec::with_capacity(chunk_cap);
            loop {
                let line = match read_crlf_line_with_limit(reader, MAX_CHUNK_LINE_BYTES).await {
                    Ok(Some(l)) => l,
                    Ok(None) => {
                        return Err(BodyReadError::Malformed("unexpected EOF in chunk header"))
                    }
                    Err(LineError::TooLong) => {
                        return Err(BodyReadError::Malformed("chunk header line too long"))
                    }
                    Err(LineError::InvalidUtf8) => {
                        return Err(BodyReadError::Malformed("invalid UTF-8 in chunk header"))
                    }
                    Err(LineError::Io(e)) => return Err(BodyReadError::Io(e)),
                };

                let size_hex = line.split(';').next().unwrap_or("").trim();
                if size_hex.is_empty() {
                    return Err(BodyReadError::Malformed("empty chunk size"));
                }
                let mut chunk_rem = u64::from_str_radix(size_hex, 16)
                    .map_err(|_| BodyReadError::Malformed("invalid hex chunk size"))?;

                if chunk_rem == 0 {
                    // Consume optional trailer headers up to empty CRLF line.
                    let mut trailer_bytes = 0usize;
                    loop {
                        let trailer = match read_crlf_line_with_limit(
                            reader,
                            MAX_HEADER_BYTES.saturating_sub(trailer_bytes),
                        )
                        .await
                        {
                            Ok(Some(t)) => t,
                            Ok(None) => {
                                return Err(BodyReadError::Malformed("EOF in chunk trailers"))
                            }
                            Err(LineError::TooLong) => {
                                return Err(BodyReadError::Malformed("chunk trailers too large"))
                            }
                            Err(LineError::InvalidUtf8) => {
                                return Err(BodyReadError::Malformed("non-UTF-8 chunk trailer"))
                            }
                            Err(LineError::Io(e)) => return Err(BodyReadError::Io(e)),
                        };
                        trailer_bytes += trailer.len() + 2;
                        if trailer.is_empty() {
                            break;
                        }
                    }
                    break;
                }

                while chunk_rem > 0 {
                    let space = chunk_cap - buf.len();
                    let take = chunk_rem.min(space as u64) as usize;
                    let old_len = buf.len();
                    buf.resize(old_len + take, 0);
                    reader
                        .read_exact(&mut buf[old_len..old_len + take])
                        .await
                        .map_err(|e| {
                            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                                BodyReadError::Malformed("unexpected EOF inside chunk data")
                            } else {
                                BodyReadError::Io(e)
                            }
                        })?;
                    chunk_rem -= take as u64;
                    if buf.len() == chunk_cap {
                        on_chunk(&buf).await?;
                        buf.clear();
                    }
                }

                // Consume trailing CRLF after each chunk payload.
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await.map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        BodyReadError::Malformed("unexpected EOF after chunk data")
                    } else {
                        BodyReadError::Io(e)
                    }
                })?;
                if crlf != *b"\r\n" {
                    return Err(BodyReadError::Malformed("missing CRLF after chunk payload"));
                }
            }

            if !buf.is_empty() {
                on_chunk(&buf).await?;
            }
            Ok(())
        }
    }
}

/// Writes an HTTP/1.1 response head + optional body and flushes `writer`.
pub(crate) async fn write_response<W>(
    writer: &mut W,
    status_code: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
    send_body: bool,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_response_head(
        writer,
        status_code,
        reason,
        headers,
        Some(body.len() as u64),
        keep_alive,
    )
    .await?;
    if send_body && !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

/// Writes only the HTTP/1.1 status line and headers (used for streaming responses and `HEAD`).
pub(crate) async fn write_response_head<W>(
    writer: &mut W,
    status_code: u16,
    reason: &str,
    headers: &[(&str, &str)],
    content_length: Option<u64>,
    keep_alive: bool,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    use std::fmt::Write as _;

    let mut head = String::with_capacity(256);
    let _ = write!(head, "HTTP/1.1 {status_code} {reason}\r\n");
    let mut has_cl = false;
    let mut has_conn = false;

    for (name, val) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        } else if name.eq_ignore_ascii_case("connection") {
            has_conn = true;
        }
        let _ = write!(head, "{name}: {val}\r\n");
    }
    if !has_cl {
        if let Some(len) = content_length {
            let _ = write!(head, "Content-Length: {len}\r\n");
        }
    }
    if !has_conn {
        let conn = if keep_alive { "keep-alive" } else { "close" };
        let _ = write!(head, "Connection: {conn}\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes()).await
}

/// Sends `HTTP/1.1 100 Continue\r\n\r\n` for `Expect: 100-continue` requests.
pub(crate) async fn write_100_continue<W>(writer: &mut W) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    writer.flush().await
}

async fn read_request_line<R>(
    reader: &mut BufReader<R>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Option<String>, ParseHeadError>
where
    R: AsyncRead + Unpin,
{
    for _ in 0..4 {
        if *shutdown_rx.borrow() {
            return Ok(None);
        }

        let line_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                return Ok(None);
            }
            res = tokio::time::timeout(
                KEEPALIVE_IDLE_TIMEOUT,
                read_crlf_line_with_limit(reader, MAX_REQUEST_LINE_BYTES),
            ) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => return Ok(None),
                }
            }
        };

        match line_res {
            Ok(Some(line)) => {
                if line.is_empty() {
                    continue;
                }
                return Ok(Some(line));
            }
            Ok(None) => return Ok(None),
            Err(LineError::TooLong) => return Err(ParseHeadError::UriTooLong),
            Err(LineError::InvalidUtf8) => {
                return Err(ParseHeadError::BadRequest("non-UTF-8 request line"))
            }
            Err(LineError::Io(e)) => return Err(ParseHeadError::Io(e)),
        }
    }

    Err(ParseHeadError::BadRequest("too many empty lines"))
}

enum LineError {
    TooLong,
    InvalidUtf8,
    Io(std::io::Error),
}

async fn read_crlf_line_with_limit<R>(
    reader: &mut BufReader<R>,
    max_len: usize,
) -> Result<Option<String>, LineError>
where
    R: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    loop {
        let buf = reader.fill_buf().await.map_err(LineError::Io)?;
        if buf.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(LineError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unterminated HTTP line",
            )));
        }

        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if raw.len() + pos + 1 > max_len {
                return Err(LineError::TooLong);
            }
            raw.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
            let s = String::from_utf8(raw).map_err(|_| LineError::InvalidUtf8)?;
            return Ok(Some(s));
        }

        if raw.len() + buf.len() > max_len {
            return Err(LineError::TooLong);
        }
        raw.extend_from_slice(buf);
        let len = buf.len();
        reader.consume(len);
    }
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parser_handles_all_rfc9110_forms() {
        // File size 100 (valid indices 0..=99)
        assert_eq!(
            parse_range_header("bytes=0-9", 100),
            Some(ByteRange::Satisfied {
                start: 0,
                end_inclusive: 9
            })
        );
        assert_eq!(
            parse_range_header("bytes=50-999", 100),
            Some(ByteRange::Satisfied {
                start: 50,
                end_inclusive: 99
            })
        );
        assert_eq!(
            parse_range_header("bytes=90-", 100),
            Some(ByteRange::Satisfied {
                start: 90,
                end_inclusive: 99
            })
        );
        assert_eq!(
            parse_range_header("bytes=-15", 100),
            Some(ByteRange::Satisfied {
                start: 85,
                end_inclusive: 99
            })
        );
        assert_eq!(
            parse_range_header("bytes=-500", 100),
            Some(ByteRange::Satisfied {
                start: 0,
                end_inclusive: 99
            })
        );
        assert_eq!(
            parse_range_header("bytes=100-105", 100),
            Some(ByteRange::Unsatisfiable)
        );
        assert_eq!(
            parse_range_header("bytes=50-10", 100),
            Some(ByteRange::Unsatisfiable)
        );
        assert_eq!(
            parse_range_header("bytes=-0", 100),
            Some(ByteRange::Unsatisfiable)
        );
        assert_eq!(
            parse_range_header("bytes=0-0", 0),
            Some(ByteRange::Unsatisfiable)
        );
        assert_eq!(parse_range_header("items=0-5", 100), None);
    }

    #[tokio::test]
    async fn chunked_body_streams_in_bounded_chunks() {
        let payload = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut reader = BufReader::new(&payload[..]);
        let mut collected = Vec::new();
        let mut calls = 0usize;
        stream_request_body(&mut reader, BodyKind::Chunked, 4, |chunk| {
            assert!(chunk.len() <= 4);
            calls += 1;
            collected.extend_from_slice(chunk);
            std::future::ready(Ok::<(), BodyReadError>(()))
        })
        .await
        .unwrap();
        assert_eq!(collected, b"hello world");
        assert!(calls >= 3);
    }
}
