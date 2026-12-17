use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use crodef_types::{CrodefError, RemoteFsClient, VfsMetadata, VfsNodeKind};
use rand::rand_core::{TryRng, UnwrapErr};
use rand::rngs::SysRng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::debug;

use crate::auth::WebDavAuth;
use crate::http::{
    BodyReadError, ByteRange, HttpRequestHead, ParseHeadError, STREAM_CHUNK_SIZE,
    parse_range_header, read_body_bounded, read_request_head, stream_request_body,
    write_100_continue, write_response, write_response_head,
};
use crate::path::{
    PathError, decode_destination_header, decode_request_path, display_name,
    is_root_or_share_mount, is_strict_descendant, join_virtual_path, parent_virtual_path,
    path_segment_count,
};
use crate::xml::{
    DavResource, compute_etag, extract_lock_owner, format_http_date, guess_mime_type,
    parse_propfind_body, render_html_directory, render_lock_response, render_multistatus,
};

const ALLOW_METHODS: &str =
    "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, MOVE, COPY, LOCK, UNLOCK";
const MAX_XML_BODY_BYTES: usize = 256 * 1024;
const DEFAULT_LOCK_TIMEOUT_SECS: u64 = 3600;
const MAX_LOCK_TIMEOUT_SECS: u64 = 86_400;

#[derive(Debug, Clone)]
struct LockEntry {
    token: String,
    path: String,
    owner_xml: String,
    depth: String,
    timeout_secs: u64,
    expires_at: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct LockManager {
    locks: StdMutex<HashMap<String, LockEntry>>,
}

impl LockManager {
    fn acquire(
        &self,
        path: String,
        owner_xml: String,
        depth: String,
        timeout_secs: u64,
    ) -> LockEntry {
        let token = generate_lock_token();
        let entry = LockEntry {
            token: token.clone(),
            path,
            owner_xml,
            depth,
            timeout_secs,
            expires_at: Instant::now() + Duration::from_secs(timeout_secs),
        };
        let mut guard = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired_locks(&mut guard);
        guard.insert(token, entry.clone());
        entry
    }

    fn refresh(&self, token: &str, timeout_secs: u64) -> Option<LockEntry> {
        let mut guard = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired_locks(&mut guard);
        let entry = guard.get_mut(token)?;
        entry.timeout_secs = timeout_secs;
        entry.expires_at = Instant::now() + Duration::from_secs(timeout_secs);
        Some(entry.clone())
    }

    fn release(&self, token: &str) -> bool {
        let mut guard = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        purge_expired_locks(&mut guard);
        guard.remove(token).is_some()
    }

    pub(crate) fn remove_subtree(&self, path: &str) {
        let mut guard = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| entry.path != path && !is_strict_descendant(&entry.path, path));
    }
}

fn purge_expired_locks(locks: &mut HashMap<String, LockEntry>) {
    let now = Instant::now();
    locks.retain(|_, entry| entry.expires_at > now);
}

fn generate_lock_token() -> String {
    let mut rng = UnwrapErr(SysRng);
    let mut b = [0u8; 16];
    let _ = rng.try_fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

pub(crate) struct ServerState {
    pub(crate) client: Arc<dyn RemoteFsClient>,
    pub(crate) device_name: String,
    pub(crate) port: u16,
    pub(crate) auth: Arc<StdRwLock<WebDavAuth>>,
    pub(crate) locks: Arc<LockManager>,
    pub(crate) is_hub: bool,
}

enum DavError {
    Http {
        status: u16,
        reason: &'static str,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
        force_close: bool,
    },
    Io(std::io::Error),
}

impl DavError {
    fn simple(status: u16, reason: &'static str, msg: impl Into<Vec<u8>>) -> Self {
        Self::Http {
            status,
            reason,
            headers: Vec::new(),
            body: msg.into(),
            force_close: false,
        }
    }

    fn bad_request(msg: impl Into<Vec<u8>>) -> Self {
        Self::simple(400, "Bad Request", msg)
    }

    fn forbidden(msg: impl Into<Vec<u8>>) -> Self {
        Self::simple(403, "Forbidden", msg)
    }

    fn conflict(msg: impl Into<Vec<u8>>) -> Self {
        Self::simple(409, "Conflict", msg)
    }

    fn precondition_failed(msg: impl Into<Vec<u8>>) -> Self {
        Self::simple(412, "Precondition Failed", msg)
    }

    fn from_path(err: PathError) -> Self {
        let (status, reason) = match err {
            PathError::BadRequest(_) => (400, "Bad Request"),
            PathError::Forbidden(_) => (403, "Forbidden"),
            PathError::BadGateway(_) => (502, "Bad Gateway"),
        };
        Self::simple(status, reason, err.to_string().into_bytes())
    }

    fn from_crodef(err: &CrodefError) -> Self {
        let (status, reason) = crodef_error_to_http(err);
        Self::simple(status, reason, err.to_string().into_bytes())
    }
}

impl From<std::io::Error> for DavError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Serves HTTP/1.1 + RFC 4918 WebDAV requests on a single accepted loopback TCP connection.
pub(crate) async fn handle_connection(
    stream: TcpStream,
    state: Arc<ServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::with_capacity(64 * 1024, rd);

    loop {
        let head = match read_request_head(&mut reader, &mut shutdown_rx).await {
            Ok(Some(head)) => head,
            Ok(None) => break,
            Err(err) => {
                let (status, reason, body) = match err {
                    ParseHeadError::BadRequest(msg) => (400, "Bad Request", msg),
                    ParseHeadError::UriTooLong => (414, "URI Too Long", "URI Too Long"),
                    ParseHeadError::HeadersTooLarge => (
                        431,
                        "Request Header Fields Too Large",
                        "Request Header Fields Too Large",
                    ),
                    ParseHeadError::UnsupportedVersion => (
                        505,
                        "HTTP Version Not Supported",
                        "HTTP Version Not Supported",
                    ),
                    ParseHeadError::NotImplemented(msg) => (501, "Not Implemented", msg),
                    ParseHeadError::Io(io_err) => {
                        debug!(error = %io_err, "WebDAV connection read error");
                        break;
                    }
                };
                let _ = write_response(&mut wr, status, reason, &[], body.as_bytes(), false, true)
                    .await;
                break;
            }
        };

        let mut body_consumed = false;
        let res = dispatch_request(&head, &mut reader, &mut wr, &state, &mut body_consumed).await;
        let mut keep_alive = head.keep_alive && (body_consumed || !head.has_unread_body());

        if let Err(err) = res {
            match err {
                DavError::Http {
                    status,
                    reason,
                    headers,
                    body,
                    force_close,
                } => {
                    if force_close {
                        keep_alive = false;
                    }
                    let hdr_refs: Vec<(&str, &str)> =
                        headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    if write_response(
                        &mut wr,
                        status,
                        reason,
                        &hdr_refs,
                        &body,
                        keep_alive,
                        head.method != "HEAD",
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                DavError::Io(io_err) => {
                    debug!(method = %head.method, target = %head.raw_target, error = %io_err, "WebDAV I/O error");
                    break;
                }
            }
        }

        if !keep_alive {
            break;
        }
    }
}

async fn dispatch_request<R, W>(
    head: &HttpRequestHead,
    reader: &mut BufReader<R>,
    writer: &mut W,
    state: &ServerState,
    body_consumed: &mut bool,
) -> Result<(), DavError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let authorized = {
        let guard = state.auth.read().unwrap_or_else(|e| e.into_inner());
        guard.verify_header(head.header("authorization"))
    };
    if !authorized {
        return Err(DavError::Http {
            status: 401,
            reason: "Unauthorized",
            headers: vec![("WWW-Authenticate", "Basic realm=\"Crodef\"".to_string())],
            body: b"Unauthorized".to_vec(),
            force_close: head.has_unread_body(),
        });
    }

    let vpath = decode_request_path(&head.raw_target).map_err(DavError::from_path)?;
    let keep_alive = head.keep_alive && !head.has_unread_body();

    match head.method.as_str() {
        "OPTIONS" => {
            write_response(
                writer,
                200,
                "OK",
                &[
                    ("DAV", "1, 2"),
                    ("MS-Author-Via", "DAV"),
                    ("Allow", ALLOW_METHODS),
                    ("Accept-Ranges", "bytes"),
                ],
                b"",
                keep_alive,
                false,
            )
            .await?;
            Ok(())
        }
        "GET" | "HEAD" => {
            handle_get_or_head(head, &vpath, writer, state, head.method == "HEAD").await
        }
        "PROPFIND" => handle_propfind(head, &vpath, reader, writer, state, body_consumed).await,
        "PUT" => handle_put(head, &vpath, reader, writer, state, body_consumed).await,
        "MKCOL" => handle_mkcol(head, &vpath, writer, state).await,
        "DELETE" => handle_delete(head, &vpath, writer, state).await,
        "MOVE" => handle_move(head, &vpath, writer, state).await,
        "COPY" => handle_copy(head, &vpath, writer, state).await,
        "LOCK" => handle_lock(head, &vpath, reader, writer, state, body_consumed).await,
        "UNLOCK" => handle_unlock(head, writer, state).await,
        _ => Err(DavError::Http {
            status: 405,
            reason: "Method Not Allowed",
            headers: vec![("Allow", ALLOW_METHODS.to_string())],
            body: b"Method Not Allowed".to_vec(),
            force_close: false,
        }),
    }
}

async fn handle_get_or_head<W>(
    head: &HttpRequestHead,
    vpath: &str,
    writer: &mut W,
    state: &ServerState,
    is_head: bool,
) -> Result<(), DavError>
where
    W: AsyncWrite + Unpin,
{
    let meta = state
        .client
        .stat(vpath)
        .await
        .map_err(|e| DavError::from_crodef(&e))?;
    let keep_alive = head.keep_alive && !head.has_unread_body();

    if meta.kind == VfsNodeKind::Directory {
        let entries = state
            .client
            .readdir(vpath)
            .await
            .map_err(|e| DavError::from_crodef(&e))?;
        let html = render_html_directory(&state.device_name, vpath, &entries);
        let modified = format_http_date(meta.modified_unix);
        write_response(
            writer,
            200,
            "OK",
            &[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Last-Modified", &modified),
                ("Cache-Control", "no-store"),
            ],
            html.as_bytes(),
            keep_alive,
            !is_head,
        )
        .await?;
        return Ok(());
    }

    let file_size = meta.size;
    let mime = guess_mime_type(vpath);
    let etag = compute_etag(&meta);
    let modified = format_http_date(meta.modified_unix);

    if let Some(raw_range) = head.header("range") {
        if let Some(parsed) = parse_range_header(raw_range, file_size) {
            match parsed {
                ByteRange::Unsatisfiable => {
                    let content_range = format!("bytes */{file_size}");
                    write_response(
                        writer,
                        416,
                        "Range Not Satisfiable",
                        &[
                            ("Content-Range", &content_range),
                            ("Accept-Ranges", "bytes"),
                        ],
                        b"",
                        keep_alive,
                        false,
                    )
                    .await?;
                    return Ok(());
                }
                ByteRange::Satisfied {
                    start,
                    end_inclusive,
                } => {
                    let length = end_inclusive - start + 1;
                    let content_range = format!("bytes {start}-{end_inclusive}/{file_size}");
                    write_response_head(
                        writer,
                        206,
                        "Partial Content",
                        &[
                            ("Content-Type", mime),
                            ("Content-Range", &content_range),
                            ("Accept-Ranges", "bytes"),
                            ("ETag", &etag),
                            ("Last-Modified", &modified),
                        ],
                        Some(length),
                        keep_alive,
                    )
                    .await?;
                    if is_head {
                        writer.flush().await?;
                        return Ok(());
                    }
                    stream_file_range(&state.client, vpath, start, length, writer).await?;
                    return Ok(());
                }
            }
        }
    }

    write_response_head(
        writer,
        200,
        "OK",
        &[
            ("Content-Type", mime),
            ("Accept-Ranges", "bytes"),
            ("ETag", &etag),
            ("Last-Modified", &modified),
        ],
        Some(file_size),
        keep_alive,
    )
    .await?;

    if is_head {
        writer.flush().await?;
        return Ok(());
    }

    stream_file_range(&state.client, vpath, 0, file_size, writer).await?;
    Ok(())
}

async fn stream_file_range<W>(
    client: &Arc<dyn RemoteFsClient>,
    vpath: &str,
    mut offset: u64,
    mut remaining: u64,
    writer: &mut W,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while remaining > 0 {
        let want = remaining.min(STREAM_CHUNK_SIZE as u64) as u32;
        let chunk = client
            .read_at(vpath, offset, want)
            .await
            .map_err(|err| std::io::Error::new(err.io_error_kind(), err.to_string()))?;
        if chunk.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "remote file truncated mid-stream",
            ));
        }
        let to_send = (chunk.len() as u64).min(remaining) as usize;
        writer.write_all(&chunk[..to_send]).await?;
        offset += to_send as u64;
        remaining -= to_send as u64;
    }
    writer.flush().await
}

async fn read_xml_body<R, W>(
    head: &HttpRequestHead,
    reader: &mut BufReader<R>,
    writer: &mut W,
    body_consumed: &mut bool,
) -> Result<Vec<u8>, DavError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if head.expect_continue {
        write_100_continue(writer).await?;
    }
    let body = match read_body_bounded(reader, head.body_kind, MAX_XML_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return Err(DavError::Http {
                status: 413,
                reason: "Payload Too Large",
                headers: Vec::new(),
                body: b"XML body too large".to_vec(),
                force_close: true,
            });
        }
        Err(BodyReadError::Malformed(msg)) => {
            return Err(DavError::Http {
                status: 400,
                reason: "Bad Request",
                headers: Vec::new(),
                body: msg.as_bytes().to_vec(),
                force_close: true,
            });
        }
        Err(BodyReadError::Io(e)) => return Err(DavError::Io(e)),
        Err(BodyReadError::Sink(inf)) => match inf {},
    };
    *body_consumed = true;
    Ok(body)
}

async fn handle_propfind<R, W>(
    head: &HttpRequestHead,
    vpath: &str,
    reader: &mut BufReader<R>,
    writer: &mut W,
    state: &ServerState,
    body_consumed: &mut bool,
) -> Result<(), DavError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let depth = match head.header("depth").map(|d| d.trim()) {
        None => 1u8,
        Some("0") => 0,
        Some("1") => 1,
        Some(d) if d.eq_ignore_ascii_case("infinity") => {
            return Err(DavError::Http {
                status: 403,
                reason: "Forbidden",
                headers: vec![("Content-Type", "application/xml; charset=\"utf-8\"".to_string())],
                body: b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>\n".to_vec(),
                force_close: false,
            });
        }
        Some(_) => return Err(DavError::bad_request(b"Invalid Depth header")),
    };

    let body = read_xml_body(head, reader, writer, body_consumed).await?;
    let query = parse_propfind_body(&body).map_err(|m| DavError::bad_request(m.as_bytes()))?;

    let target_meta = state
        .client
        .stat(vpath)
        .await
        .map_err(|e| DavError::from_crodef(&e))?;

    let root_label = if vpath == "/" {
        if state.device_name.is_empty() {
            "/"
        } else {
            state.device_name.as_str()
        }
    } else {
        display_name(vpath)
    };

    let mut owned_children: Vec<(String, String, VfsMetadata)> = Vec::new();
    if depth == 1 && target_meta.kind == VfsNodeKind::Directory {
        let entries = state
            .client
            .readdir(vpath)
            .await
            .map_err(|e| DavError::from_crodef(&e))?;
        for entry in entries {
            if entry.name == "."
                || entry.name == ".."
                || entry.name.contains(['/', '\\', '\0'])
                || entry.metadata.kind == VfsNodeKind::Symlink
            {
                continue;
            }
            owned_children.push((
                join_virtual_path(vpath, &entry.name),
                entry.name,
                entry.metadata,
            ));
        }
    }

    let mut resources = Vec::with_capacity(1 + owned_children.len());
    resources.push(DavResource {
        vpath,
        label: root_label,
        metadata: &target_meta,
    });
    for (child_vpath, child_name, child_meta) in &owned_children {
        resources.push(DavResource {
            vpath: child_vpath,
            label: child_name,
            metadata: child_meta,
        });
    }

    let xml = render_multistatus(&resources, &query);
    write_response(
        writer,
        207,
        "Multi-Status",
        &[("Content-Type", "application/xml; charset=\"utf-8\"")],
        xml.as_bytes(),
        head.keep_alive,
        true,
    )
    .await?;
    Ok(())
}

async fn handle_put<R, W>(
    head: &HttpRequestHead,
    vpath: &str,
    reader: &mut BufReader<R>,
    writer: &mut W,
    state: &ServerState,
    body_consumed: &mut bool,
) -> Result<(), DavError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if is_root_or_share_mount(vpath) {
        return Err(DavError::forbidden(
            b"Cannot overwrite virtual root or share directory",
        ));
    }

    let existed = match state.client.stat(vpath).await {
        Ok(meta) => {
            if meta.kind == VfsNodeKind::Directory {
                return Err(DavError::simple(
                    405,
                    "Method Not Allowed",
                    b"Target is a directory",
                ));
            }
            true
        }
        Err(CrodefError::NotFound(_)) => false,
        Err(err) => return Err(DavError::from_crodef(&err)),
    };

    if let Err(err) = state.client.create(vpath, 0o644, true).await {
        return Err(match err {
            CrodefError::NotFound(_) | CrodefError::NotADirectory(_) => {
                DavError::conflict(err.to_string().into_bytes())
            }
            CrodefError::IsADirectory(_) => {
                DavError::simple(405, "Method Not Allowed", err.to_string().into_bytes())
            }
            other => DavError::from_crodef(&other),
        });
    }

    if head.expect_continue {
        write_100_continue(writer).await?;
    }

    let mut offset = 0u64;
    let stream_res = stream_request_body(reader, head.body_kind, STREAM_CHUNK_SIZE, |chunk| {
        let client = state.client.clone();
        let path = vpath.to_string();
        let data = chunk.to_vec();
        let cur_offset = offset;
        offset = offset.saturating_add(data.len() as u64);
        async move {
            write_all_at(&client, &path, cur_offset, &data)
                .await
                .map_err(BodyReadError::Sink)
        }
    })
    .await;

    match stream_res {
        Ok(()) => *body_consumed = true,
        Err(BodyReadError::Malformed(msg)) => {
            return Err(DavError::Http {
                status: 400,
                reason: "Bad Request",
                headers: Vec::new(),
                body: msg.as_bytes().to_vec(),
                force_close: true,
            });
        }
        Err(BodyReadError::TooLarge) => {
            return Err(DavError::Http {
                status: 413,
                reason: "Payload Too Large",
                headers: Vec::new(),
                body: b"Payload too large".to_vec(),
                force_close: true,
            });
        }
        Err(BodyReadError::Sink(crodef_err)) => {
            let mut err = DavError::from_crodef(&crodef_err);
            if let DavError::Http {
                ref mut force_close,
                ..
            } = err
            {
                *force_close = true;
            }
            return Err(err);
        }
        Err(BodyReadError::Io(io_err)) => return Err(DavError::Io(io_err)),
    }

    let (status, reason) = if existed {
        (204, "No Content")
    } else {
        (201, "Created")
    };
    write_response(writer, status, reason, &[], b"", head.keep_alive, false).await?;
    Ok(())
}

async fn write_all_at(
    client: &Arc<dyn RemoteFsClient>,
    vpath: &str,
    mut offset: u64,
    mut data: &[u8],
) -> crodef_types::Result<()> {
    while !data.is_empty() {
        let written = client.write_at(vpath, offset, data).await? as usize;
        if written == 0 {
            return Err(CrodefError::Backend("write_at wrote 0 bytes".into()));
        }
        offset = offset.saturating_add(written as u64);
        data = &data[written..];
    }
    Ok(())
}

async fn handle_mkcol<W>(
    head: &HttpRequestHead,
    vpath: &str,
    writer: &mut W,
    state: &ServerState,
) -> Result<(), DavError>
where
    W: AsyncWrite + Unpin,
{
    if head.has_unread_body() {
        return Err(DavError::Http {
            status: 415,
            reason: "Unsupported Media Type",
            headers: Vec::new(),
            body: b"MKCOL request body is not supported".to_vec(),
            force_close: true,
        });
    }

    match state.client.mkdir(vpath, 0o755).await {
        Ok(()) => {
            write_response(writer, 201, "Created", &[], b"", head.keep_alive, false).await?;
            Ok(())
        }
        Err(CrodefError::AlreadyExists(_)) => Err(DavError::simple(
            405,
            "Method Not Allowed",
            b"Collection already exists",
        )),
        Err(CrodefError::NotFound(_)) | Err(CrodefError::NotADirectory(_)) => {
            Err(DavError::conflict(b"Parent collection does not exist"))
        }
        Err(err) => Err(DavError::from_crodef(&err)),
    }
}

async fn handle_delete<W>(
    head: &HttpRequestHead,
    vpath: &str,
    writer: &mut W,
    state: &ServerState,
) -> Result<(), DavError>
where
    W: AsyncWrite + Unpin,
{
    if is_root_or_share_mount(vpath) {
        return Err(DavError::forbidden(
            b"Cannot delete virtual root or share mount point",
        ));
    }

    let meta = state
        .client
        .stat(vpath)
        .await
        .map_err(|e| DavError::from_crodef(&e))?;
    if meta.readonly {
        return Err(DavError::forbidden(b"Target is read-only"));
    }

    delete_target_safe(state, vpath, meta.kind)
        .await
        .map_err(|e| DavError::from_crodef(&e))?;
    state.locks.remove_subtree(vpath);

    let keep_alive = head.keep_alive && !head.has_unread_body();
    write_response(writer, 204, "No Content", &[], b"", keep_alive, false).await?;
    Ok(())
}

async fn delete_target_safe(
    state: &ServerState,
    vpath: &str,
    kind: VfsNodeKind,
) -> crodef_types::Result<()> {
    if state.is_hub && path_segment_count(vpath) == 2 && kind == VfsNodeKind::Directory {
        // On Crodef peers, `/<Peer>/<Share>` directories are immutable share mount points;
        // probe rmdir first so we reject immediately without deleting share contents.
        match state.client.rmdir(vpath).await {
            Ok(()) => return Ok(()),
            Err(CrodefError::DirectoryNotEmpty(_)) => {}
            Err(err) => return Err(err),
        }
    }
    delete_recursive(&state.client, vpath, kind).await
}

async fn delete_recursive(
    client: &Arc<dyn RemoteFsClient>,
    vpath: &str,
    kind: VfsNodeKind,
) -> crodef_types::Result<()> {
    if kind != VfsNodeKind::Directory {
        return client.unlink(vpath).await;
    }

    let mut stack: Vec<(String, bool)> = vec![(vpath.to_string(), false)];
    while let Some((dir_path, expanded)) = stack.pop() {
        if expanded {
            client.rmdir(&dir_path).await?;
            continue;
        }
        let entries = client.readdir(&dir_path).await?;
        stack.push((dir_path.clone(), true));
        for entry in entries {
            if entry.name == "." || entry.name == ".." || entry.name.contains(['/', '\\', '\0']) {
                continue;
            }
            let child = join_virtual_path(&dir_path, &entry.name);
            if entry.metadata.kind == VfsNodeKind::Directory {
                stack.push((child, false));
            } else {
                client.unlink(&child).await?;
            }
        }
    }
    Ok(())
}

fn parse_dest_and_overwrite(
    head: &HttpRequestHead,
    src_vpath: &str,
    server_port: u16,
) -> Result<(String, bool), DavError> {
    let raw_dest = head
        .header("destination")
        .ok_or_else(|| DavError::bad_request(b"Missing Destination header"))?;
    let dest_vpath =
        decode_destination_header(raw_dest, head.header("host"), server_port)
            .map_err(DavError::from_path)?;
    let overwrite = match head.header("overwrite").map(|s| s.trim()) {
        None => true,
        Some(v) if v.eq_ignore_ascii_case("T") => true,
        Some(v) if v.eq_ignore_ascii_case("F") => false,
        Some(_) => return Err(DavError::bad_request(b"Invalid Overwrite header")),
    };
    if is_root_or_share_mount(&dest_vpath) {
        return Err(DavError::forbidden(
            b"Destination cannot be virtual root or share mount point",
        ));
    }
    if src_vpath == dest_vpath || is_strict_descendant(&dest_vpath, src_vpath) {
        return Err(DavError::forbidden(
            b"Destination cannot be source or inside source",
        ));
    }
    Ok((dest_vpath, overwrite))
}

async fn check_dest_overwrite(
    client: &Arc<dyn RemoteFsClient>,
    dest_vpath: &str,
    overwrite: bool,
) -> Result<Option<VfsMetadata>, DavError> {
    match client.stat(dest_vpath).await {
        Ok(meta) => {
            if !overwrite {
                return Err(DavError::precondition_failed(
                    b"Destination exists and Overwrite is F",
                ));
            }
            if meta.readonly {
                return Err(DavError::forbidden(b"Destination is read-only"));
            }
            Ok(Some(meta))
        }
        Err(CrodefError::NotFound(_)) => Ok(None),
        Err(err) => Err(DavError::from_crodef(&err)),
    }
}

async fn handle_move<W>(
    head: &HttpRequestHead,
    src_vpath: &str,
    writer: &mut W,
    state: &ServerState,
) -> Result<(), DavError>
where
    W: AsyncWrite + Unpin,
{
    if is_root_or_share_mount(src_vpath) {
        return Err(DavError::forbidden(
            b"Cannot move virtual root or share mount point",
        ));
    }
    let (dest_vpath, overwrite) = parse_dest_and_overwrite(head, src_vpath, state.port)?;

    let src_meta = state
        .client
        .stat(src_vpath)
        .await
        .map_err(|e| DavError::from_crodef(&e))?;
    if src_meta.readonly {
        return Err(DavError::forbidden(b"Source is read-only"));
    }

    let dest_existing = check_dest_overwrite(&state.client, &dest_vpath, overwrite).await?;
    let dest_existed = dest_existing.is_some();

    let rename_res = match state.client.rename(src_vpath, &dest_vpath).await {
        Ok(()) => Ok(()),
        Err(CrodefError::Unsupported(_)) => {
            // Cross-share move fallback: verify destination parent before deleting anything.
            ensure_writable_parent(&state.client, &dest_vpath).await?;
            if let Some(existing) = dest_existing {
                if existing.kind == VfsNodeKind::Directory || src_meta.kind == VfsNodeKind::Directory
                {
                    delete_target_safe(state, &dest_vpath, existing.kind)
                        .await
                        .map_err(|e| DavError::from_crodef(&e))?;
                }
            }
            match copy_recursive(&state.client, src_vpath, &dest_vpath, true).await {
                Ok(()) => delete_recursive(&state.client, src_vpath, src_meta.kind).await,
                Err(e) => Err(e),
            }
        }
        Err(
            CrodefError::AlreadyExists(_)
            | CrodefError::DirectoryNotEmpty(_)
            | CrodefError::IsADirectory(_)
            | CrodefError::NotADirectory(_),
        ) if overwrite => {
            if let Some(existing) = dest_existing {
                match delete_target_safe(state, &dest_vpath, existing.kind).await {
                    Ok(()) => state.client.rename(src_vpath, &dest_vpath).await,
                    Err(e) => Err(e),
                }
            } else {
                Err(CrodefError::AlreadyExists(dest_vpath.clone()))
            }
        }
        Err(other) => Err(other),
    };

    rename_res.map_err(|err| match &err {
        CrodefError::NotFound(_) | CrodefError::NotADirectory(_) => {
            DavError::conflict(err.to_string().into_bytes())
        }
        _ => DavError::from_crodef(&err),
    })?;

    state.locks.remove_subtree(src_vpath);
    let (status, reason) = if dest_existed {
        (204, "No Content")
    } else {
        (201, "Created")
    };
    let keep_alive = head.keep_alive && !head.has_unread_body();
    write_response(writer, status, reason, &[], b"", keep_alive, false).await?;
    Ok(())
}

async fn handle_copy<W>(
    head: &HttpRequestHead,
    src_vpath: &str,
    writer: &mut W,
    state: &ServerState,
) -> Result<(), DavError>
where
    W: AsyncWrite + Unpin,
{
    if src_vpath == "/" {
        return Err(DavError::forbidden(b"Cannot copy virtual root '/'"));
    }
    let recursive = match head.header("depth").map(|d| d.trim()) {
        None => true,
        Some(d) if d.eq_ignore_ascii_case("infinity") => true,
        Some("0") => false,
        Some(_) => return Err(DavError::bad_request(b"COPY Depth must be 0 or infinity")),
    };
    let (dest_vpath, overwrite) = parse_dest_and_overwrite(head, src_vpath, state.port)?;

    let src_meta = state
        .client
        .stat(src_vpath)
        .await
        .map_err(|e| DavError::from_crodef(&e))?;
    ensure_writable_parent(&state.client, &dest_vpath).await?;
    let dest_existing = check_dest_overwrite(&state.client, &dest_vpath, overwrite).await?;
    let dest_existed = dest_existing.is_some();

    if let Some(existing) = dest_existing {
        if existing.kind == VfsNodeKind::Directory || src_meta.kind == VfsNodeKind::Directory {
            delete_target_safe(state, &dest_vpath, existing.kind)
                .await
                .map_err(|e| DavError::from_crodef(&e))?;
        }
    }

    copy_recursive(&state.client, src_vpath, &dest_vpath, recursive)
        .await
        .map_err(|err| match &err {
            CrodefError::NotFound(_) | CrodefError::NotADirectory(_) => {
                DavError::conflict(err.to_string().into_bytes())
            }
            _ => DavError::from_crodef(&err),
        })?;

    let (status, reason) = if dest_existed {
        (204, "No Content")
    } else {
        (201, "Created")
    };
    let keep_alive = head.keep_alive && !head.has_unread_body();
    write_response(writer, status, reason, &[], b"", keep_alive, false).await?;
    Ok(())
}

async fn ensure_writable_parent(
    client: &Arc<dyn RemoteFsClient>,
    vpath: &str,
) -> Result<(), DavError> {
    if let Some(parent) = parent_virtual_path(vpath) {
        match client.stat(parent).await {
            Ok(pm) if pm.kind != VfsNodeKind::Directory => {
                return Err(DavError::conflict(b"Destination parent is not a directory"));
            }
            Ok(pm) if pm.readonly => {
                return Err(DavError::forbidden(b"Destination share is read-only"));
            }
            Ok(_) => {}
            Err(CrodefError::NotFound(_)) => {
                return Err(DavError::conflict(
                    b"Destination parent directory does not exist",
                ));
            }
            Err(err) => return Err(DavError::from_crodef(&err)),
        }
    }
    Ok(())
}

async fn copy_recursive(
    client: &Arc<dyn RemoteFsClient>,
    src_root: &str,
    dest_root: &str,
    recursive: bool,
) -> crodef_types::Result<()> {
    let root_meta = client.stat(src_root).await?;
    if root_meta.kind != VfsNodeKind::Directory {
        return stream_copy_file(client, src_root, dest_root, root_meta.size, root_meta.permissions)
            .await;
    }

    let mut stack: Vec<(String, String, u32)> = vec![(
        src_root.to_string(),
        dest_root.to_string(),
        root_meta.permissions,
    )];

    while let Some((src_dir, dest_dir, _perms)) = stack.pop() {
        client.mkdir(&dest_dir, 0o755).await?;
        if !recursive {
            continue;
        }
        let entries = client.readdir(&src_dir).await?;
        for entry in entries {
            if entry.name == "."
                || entry.name == ".."
                || entry.name.contains(['/', '\\', '\0'])
                || entry.metadata.kind == VfsNodeKind::Symlink
            {
                continue;
            }
            let src_child = join_virtual_path(&src_dir, &entry.name);
            let dest_child = join_virtual_path(&dest_dir, &entry.name);
            if entry.metadata.kind == VfsNodeKind::Directory {
                stack.push((src_child, dest_child, entry.metadata.permissions));
            } else {
                stream_copy_file(
                    client,
                    &src_child,
                    &dest_child,
                    entry.metadata.size,
                    entry.metadata.permissions,
                )
                .await?;
            }
        }
    }

    Ok(())
}

async fn stream_copy_file(
    client: &Arc<dyn RemoteFsClient>,
    src_vpath: &str,
    dest_vpath: &str,
    size: u64,
    permissions: u32,
) -> crodef_types::Result<()> {
    let file_perms = if permissions & 0o100 != 0 {
        0o755
    } else {
        0o644
    };
    client.create(dest_vpath, file_perms, true).await?;

    let mut offset = 0u64;
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(STREAM_CHUNK_SIZE as u64) as u32;
        let chunk = client.read_at(src_vpath, offset, want).await?;
        if chunk.is_empty() {
            break;
        }
        write_all_at(client, dest_vpath, offset, &chunk).await?;
        let n = chunk.len() as u64;
        offset += n;
        remaining = remaining.saturating_sub(n);
    }
    Ok(())
}

async fn handle_lock<R, W>(
    head: &HttpRequestHead,
    vpath: &str,
    reader: &mut BufReader<R>,
    writer: &mut W,
    state: &ServerState,
    body_consumed: &mut bool,
) -> Result<(), DavError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let body = read_xml_body(head, reader, writer, body_consumed).await?;

    if is_root_or_share_mount(vpath) {
        return Err(DavError::forbidden(
            b"Cannot lock virtual root or share mount point",
        ));
    }

    let timeout_secs = parse_lock_timeout(head.header("timeout"));

    if body.iter().all(|b| b.is_ascii_whitespace()) {
        if let Some(if_hdr) = head.header("if") {
            if let Some(token) = extract_lock_token_from_header(if_hdr) {
                if let Some(refreshed) = state.locks.refresh(&token, timeout_secs) {
                    return send_lock_ok(writer, &refreshed, head.keep_alive).await;
                }
            }
            return Err(DavError::precondition_failed(
                b"Lock token not found or expired",
            ));
        }
    }

    match state.client.stat(vpath).await {
        Ok(meta) if meta.readonly => {
            return Err(DavError::forbidden(b"Target is read-only"));
        }
        Ok(_) => {}
        Err(CrodefError::NotFound(_)) => {
            ensure_writable_parent(&state.client, vpath).await?;
        }
        Err(err) => return Err(DavError::from_crodef(&err)),
    }

    let depth = match head.header("depth").map(|d| d.trim()) {
        Some("0") => "0".to_string(),
        _ => "infinity".to_string(),
    };
    let owner_xml = extract_lock_owner(&body);
    let entry = state
        .locks
        .acquire(vpath.to_string(), owner_xml, depth, timeout_secs);

    send_lock_ok(writer, &entry, head.keep_alive).await
}

async fn send_lock_ok<W: AsyncWrite + Unpin>(
    writer: &mut W,
    entry: &LockEntry,
    keep_alive: bool,
) -> Result<(), DavError> {
    let xml = render_lock_response(
        &entry.path,
        &entry.token,
        &entry.owner_xml,
        &entry.depth,
        entry.timeout_secs,
    );
    let hdr_token = format!("<{}>", entry.token);
    write_response(
        writer,
        200,
        "OK",
        &[
            ("Content-Type", "application/xml; charset=\"utf-8\""),
            ("Lock-Token", &hdr_token),
        ],
        xml.as_bytes(),
        keep_alive,
        true,
    )
    .await?;
    Ok(())
}

async fn handle_unlock<W>(
    head: &HttpRequestHead,
    writer: &mut W,
    state: &ServerState,
) -> Result<(), DavError>
where
    W: AsyncWrite + Unpin,
{
    let raw_token = head
        .header("lock-token")
        .ok_or_else(|| DavError::bad_request(b"Missing Lock-Token header"))?;
    let token = strip_angle_brackets(raw_token);
    if token.is_empty() {
        return Err(DavError::bad_request(b"Invalid Lock-Token header"));
    }

    if !state.locks.release(token) {
        return Err(DavError::conflict(b"Lock token not found"));
    }

    let keep_alive = head.keep_alive && !head.has_unread_body();
    write_response(writer, 204, "No Content", &[], b"", keep_alive, false).await?;
    Ok(())
}

fn parse_lock_timeout(raw: Option<&str>) -> u64 {
    let Some(header) = raw else {
        return DEFAULT_LOCK_TIMEOUT_SECS;
    };
    for part in header.split(',').map(|s| s.trim()) {
        if let Some(secs_str) = part
            .strip_prefix("Second-")
            .or_else(|| part.strip_prefix("second-"))
        {
            if let Ok(secs) = secs_str.trim().parse::<u64>() {
                return secs.clamp(1, MAX_LOCK_TIMEOUT_SECS);
            }
        }
    }
    DEFAULT_LOCK_TIMEOUT_SECS
}

fn extract_lock_token_from_header(raw: &str) -> Option<String> {
    let start = raw.find('<')?;
    let end = raw[start + 1..].find('>')?;
    let token = raw[start + 1..start + 1 + end].trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn strip_angle_brackets(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(trimmed)
        .trim()
}

fn crodef_error_to_http(err: &CrodefError) -> (u16, &'static str) {
    match err {
        CrodefError::NotFound(_) => (404, "Not Found"),
        CrodefError::PermissionDenied(_)
        | CrodefError::PathTraversal(_)
        | CrodefError::SymlinkEscape(_)
        | CrodefError::UntrustedPeer(_) => (403, "Forbidden"),
        CrodefError::AlreadyExists(_)
        | CrodefError::IsADirectory(_)
        | CrodefError::NotADirectory(_)
        | CrodefError::DirectoryNotEmpty(_) => (409, "Conflict"),
        CrodefError::InvalidInput(_) => (400, "Bad Request"),
        CrodefError::Unsupported(_) => (501, "Not Implemented"),
        CrodefError::Timeout(_) => (504, "Gateway Timeout"),
        CrodefError::Disconnected(_) | CrodefError::Network(_) => (502, "Bad Gateway"),
        CrodefError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound => (404, "Not Found"),
            std::io::ErrorKind::PermissionDenied => (403, "Forbidden"),
            std::io::ErrorKind::AlreadyExists => (409, "Conflict"),
            std::io::ErrorKind::InvalidInput => (400, "Bad Request"),
            _ => (500, "Internal Server Error"),
        },
        _ => (500, "Internal Server Error"),
    }
}
