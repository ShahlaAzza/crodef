use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use crodef_client::{CrodefClientConfig, CrodefSftpClient};
use crodef_crypto::{DeviceIdentity, FileTrustStore};
use crodef_protocol::{CrodefServer, CrodefServerConfig, CrodefServerHandle};
use crodef_types::{
    AccessLevel, OsType, ShareBackend, ShareId, SharedFolder, TrustStoreBackend, TrustedDevice,
};
use crodef_vfs::{ShareRegistry, VirtualFs};
use crodef_webdav::{
    DEFAULT_WEBDAV_HUB_PORT, WebDavHubOptions, WebDavMountHandle, WebDavMountOptions,
    generate_webdav_password, mount_webdav, start_webdav_hub,
};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn trusted_from_identity(id: &DeviceIdentity, name: &str, os: OsType) -> TrustedDevice {
    TrustedDevice {
        id: id.device_id().clone(),
        name: name.to_string(),
        os,
        ed25519_pubkey: id.public_key_bytes(),
        fingerprint: id.fingerprint().to_string(),
        paired_at_unix: 1_000,
        last_seen_unix: Some(1_000),
        last_addrs: vec![],
        default_access: AccessLevel::ReadWrite,
        revoked: false,
    }
}

struct LiveTestRig {
    _root_dir: TempDir,
    rw_dir: PathBuf,
    ro_dir: PathBuf,
    server: CrodefServerHandle,
    client: Arc<CrodefSftpClient>,
}

async fn setup_live_rig() -> LiveTestRig {
    let root_dir = TempDir::new().unwrap();
    let rw_dir = root_dir.path().join("share_rw");
    let ro_dir = root_dir.path().join("share_ro");
    let hidden_dir = root_dir.path().join("share_hidden");
    let outside_dir = root_dir.path().join("outside_secret");

    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(ro_dir.join("ro_sub")).unwrap();
    fs::create_dir_all(&hidden_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    fs::write(rw_dir.join("hello.txt"), b"hello from crodef webdav").unwrap();
    fs::write(rw_dir.join("a&b '1'.txt"), b"xml-escaped").unwrap();
    #[cfg(unix)]
    fs::write(rw_dir.join("a&b <1>.txt"), b"xml-escaped-unix").unwrap();
    fs::write(rw_dir.join("overwrite.txt"), b"initial_much_longer_payload").unwrap();

    // Multi-chunk (> 256 KiB) deterministic payload for Range & streaming tests.
    let large_data: Vec<u8> = (0..(700 * 1024))
        .map(|i| ((i * 31 + (i >> 8)) & 0xFF) as u8)
        .collect();
    fs::write(rw_dir.join("large.bin"), &large_data).unwrap();

    fs::write(ro_dir.join("readme.txt"), b"read only content").unwrap();
    fs::write(ro_dir.join("ro_sub/sub.txt"), b"nested read only").unwrap();
    fs::write(hidden_dir.join("secret.txt"), b"hidden share secret").unwrap();

    let outside_secret = outside_dir.join("secret.txt");
    fs::write(&outside_secret, b"SECRET_OUTSIDE_DATA").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_secret, rw_dir.join("escape_secret.txt")).unwrap();
        symlink(Path::new("/etc/hostname"), rw_dir.join("escape_etc")).unwrap();
    }

    let server_id = DeviceIdentity::generate();
    let client_id = DeviceIdentity::generate();

    let server_trust =
        Arc::new(FileTrustStore::open(root_dir.path().join("server_trust.json")).unwrap());
    let client_trust =
        Arc::new(FileTrustStore::open(root_dir.path().join("client_trust.json")).unwrap());

    server_trust
        .upsert_device(trusted_from_identity(&client_id, "ClientNode", OsType::Android))
        .await
        .unwrap();
    client_trust
        .upsert_device(trusted_from_identity(&server_id, "HostNode", OsType::Linux))
        .await
        .unwrap();

    let registry = Arc::new(ShareRegistry::in_memory());
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-rw"),
            name: "rw".to_string(),
            backend: ShareBackend::PosixPath(rw_dir.clone()),
            default_access: AccessLevel::ReadWrite,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-ro"),
            name: "ro".to_string(),
            backend: ShareBackend::PosixPath(ro_dir.clone()),
            default_access: AccessLevel::ReadOnly,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();
    registry
        .add_share(SharedFolder {
            id: ShareId::new("share-hidden"),
            name: "hidden".to_string(),
            backend: ShareBackend::PosixPath(hidden_dir),
            default_access: AccessLevel::None,
            per_device_access: BTreeMap::new(),
            enabled: true,
        })
        .await
        .unwrap();

    let vfs = Arc::new(VirtualFs::with_trust_store(
        registry,
        server_trust.clone(),
    ));
    let server_cfg = CrodefServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        "HostNode",
        OsType::Linux,
        *server_id.seed_bytes(),
        server_trust,
        vfs,
    );
    let server = CrodefServer::start(server_cfg).await.unwrap();
    let addr = server.local_addr();

    let client_cfg = CrodefClientConfig::from_identity(
        server_id.device_id().clone(),
        vec![addr],
        &client_id,
        client_trust,
    );
    let client = Arc::new(CrodefSftpClient::connect(client_cfg).await.unwrap());

    LiveTestRig {
        _root_dir: root_dir,
        rw_dir,
        ro_dir,
        server,
        client,
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn basic_auth_value(user: &str, pass: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")))
}

fn auth_header_for(handle: &WebDavMountHandle) -> (String, String) {
    (
        "Authorization".to_string(),
        basic_auth_value(handle.username().unwrap(), handle.password().unwrap()),
    )
}

async fn send_http(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    let mut has_cl = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_cl && !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();
    read_http_response(&mut stream, method == "HEAD").await
}

async fn send_raw_http(port: u16, raw_request: &[u8], is_head: bool) -> HttpResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(raw_request).await.unwrap();
    stream.flush().await.unwrap();
    read_http_response(&mut stream, is_head).await
}

async fn read_http_response(stream: &mut TcpStream, is_head: bool) -> HttpResponse {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    loop {
        status_line.clear();
        let n = reader.read_line(&mut status_line).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP status line");
        let code: u16 = status_line
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        if code == 100 {
            // Consume empty line after `100 Continue` and wait for final status.
            let mut blank = String::new();
            reader.read_line(&mut blank).await.unwrap();
            continue;
        }
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            let (k, v) = trimmed.split_once(':').unwrap();
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }

        let mut body = Vec::new();
        if !is_head {
            if let Some(cl) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.parse::<usize>().ok())
            {
                body.resize(cl, 0);
                reader.read_exact(&mut body).await.unwrap();
            } else {
                reader.read_to_end(&mut body).await.unwrap();
            }
        }
        return HttpResponse {
            status: code,
            headers,
            body,
        };
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_webdav_full_rfc4918_crud_range_auth_and_security() {
    let rig = setup_live_rig().await;
    let handle = mount_webdav(rig.client.clone(), "Pixel 9 Pro", WebDavMountOptions::default())
        .await
        .expect("mount_webdav should succeed");

    assert!(handle.is_mounted());
    let port = handle.port();
    assert!(port > 0);
    assert_eq!(handle.url(), format!("http://127.0.0.1:{port}/"));
    assert_eq!(handle.username(), Some("crodef"));
    let password = handle.password().expect("password must exist");
    assert_eq!(password.len(), 16);
    assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));

    let (auth_k, auth_v) = auth_header_for(&handle);
    let auth = [(auth_k.as_str(), auth_v.as_str())];

    // 1. Basic Auth enforcement (401 + WWW-Authenticate on missing / wrong creds).
    for (method, target) in [
        ("OPTIONS", "/"),
        ("PROPFIND", "/"),
        ("GET", "/rw/hello.txt"),
        ("PUT", "/rw/unauth.txt"),
    ] {
        let unauth = send_http(port, method, target, &[], b"").await;
        assert_eq!(unauth.status, 401, "{method} {target} without auth must 401");
        assert_eq!(
            unauth.header("www-authenticate"),
            Some("Basic realm=\"Crodef\"")
        );

        let wrong = basic_auth_value("crodef", "WrongPassword123");
        let bad = send_http(port, method, target, &[("Authorization", &wrong)], b"").await;
        assert_eq!(bad.status, 401);
        assert_eq!(
            bad.header("www-authenticate"),
            Some("Basic realm=\"Crodef\"")
        );
    }

    // 2. OPTIONS headers.
    let opts_res = send_http(port, "OPTIONS", "/", &auth, b"").await;
    assert_eq!(opts_res.status, 200);
    assert_eq!(opts_res.header("dav"), Some("1, 2"));
    assert_eq!(opts_res.header("ms-author-via"), Some("DAV"));
    assert_eq!(opts_res.header("accept-ranges"), Some("bytes"));
    let allow = opts_res.header("allow").unwrap();
    for m in [
        "OPTIONS", "GET", "HEAD", "PUT", "DELETE", "PROPFIND", "MKCOL", "MOVE", "COPY", "LOCK",
        "UNLOCK",
    ] {
        assert!(allow.contains(m), "Allow header missing {m}: {allow}");
    }

    // 3. PROPFIND Depth 0/1, virtual root shares, hidden None share, escaping symlinks, Depth infinity 403.
    let pf_root_0 = send_http(
        port,
        "PROPFIND",
        "/",
        &[(auth_k.as_str(), auth_v.as_str()), ("Depth", "0")],
        b"",
    )
    .await;
    assert_eq!(pf_root_0.status, 207);
    assert_eq!(
        pf_root_0.header("content-type"),
        Some("application/xml; charset=\"utf-8\"")
    );
    let pf_root_0_xml = pf_root_0.body_str();
    assert!(pf_root_0_xml.contains("<D:href>/</D:href>"));
    assert!(pf_root_0_xml.contains("<D:resourcetype><D:collection/></D:resourcetype>"));
    assert!(!pf_root_0_xml.contains("/rw/"));

    let pf_root_1 = send_http(
        port,
        "PROPFIND",
        "/",
        &[(auth_k.as_str(), auth_v.as_str()), ("Depth", "1")],
        b"<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>",
    )
    .await;
    assert_eq!(pf_root_1.status, 207);
    let pf_root_1_xml = pf_root_1.body_str();
    assert!(pf_root_1_xml.contains("<D:href>/rw/</D:href>"));
    assert!(pf_root_1_xml.contains("<D:href>/ro/</D:href>"));
    assert!(!pf_root_1_xml.contains("hidden"), "None share must be hidden");

    let pf_hidden = send_http(
        port,
        "PROPFIND",
        "/hidden",
        &[(auth_k.as_str(), auth_v.as_str()), ("Depth", "0")],
        b"",
    )
    .await;
    assert_eq!(pf_hidden.status, 404);

    let pf_rw_1 = send_http(
        port,
        "PROPFIND",
        "/rw",
        &[(auth_k.as_str(), auth_v.as_str()), ("Depth", "1")],
        b"",
    )
    .await;
    assert_eq!(pf_rw_1.status, 207);
    let pf_rw_xml = pf_rw_1.body_str();
    assert!(pf_rw_xml.contains("<D:href>/rw/hello.txt</D:href>"));
    assert!(pf_rw_xml.contains("<D:href>/rw/a%26b%20%271%27.txt</D:href>"));
    assert!(pf_rw_xml.contains("<D:displayname>a&amp;b &apos;1&apos;.txt</D:displayname>"));
    #[cfg(unix)]
    {
        assert!(pf_rw_xml.contains("<D:href>/rw/a%26b%20%3C1%3E.txt</D:href>"));
        assert!(pf_rw_xml.contains("<D:displayname>a&amp;b &lt;1&gt;.txt</D:displayname>"));
    }
    assert!(pf_rw_xml.contains("<D:getcontentlength>24</D:getcontentlength>"));
    assert!(pf_rw_xml.contains("GMT</D:getlastmodified>"));
    assert!(pf_rw_xml.contains("<D:getcontenttype>text/plain; charset=utf-8</D:getcontenttype>"));
    assert!(pf_rw_xml.contains("<D:getetag>"));
    assert!(!pf_rw_xml.contains("escape_secret"));
    assert!(!pf_rw_xml.contains("escape_etc"));

    let pf_inf = send_http(
        port,
        "PROPFIND",
        "/rw",
        &[(auth_k.as_str(), auth_v.as_str()), ("Depth", "infinity")],
        b"",
    )
    .await;
    assert_eq!(pf_inf.status, 403);

    // 4. GET HTML directory listing, full GET, HEAD, and Range 206 / 416.
    let get_root = send_http(port, "GET", "/", &auth, b"").await;
    assert_eq!(get_root.status, 200);
    assert!(get_root.header("content-type").unwrap().contains("text/html"));
    let html_root = get_root.body_str();
    assert!(html_root.contains("/rw/"));
    assert!(html_root.contains("/ro/"));
    assert!(!html_root.contains("hidden"));

    let get_rw_dir = send_http(port, "GET", "/rw/", &auth, b"").await;
    assert_eq!(get_rw_dir.status, 200);
    let html_rw = get_rw_dir.body_str();
    assert!(!html_rw.contains("escape_secret"));
    assert!(!html_rw.contains("escape_etc"));

    let get_small = send_http(port, "GET", "/rw/hello.txt", &auth, b"").await;
    assert_eq!(get_small.status, 200);
    assert_eq!(get_small.body, b"hello from crodef webdav");

    let expected_large = fs::read(rig.rw_dir.join("large.bin")).unwrap();
    let get_large = send_http(port, "GET", "/rw/large.bin", &auth, b"").await;
    assert_eq!(get_large.status, 200);
    assert_eq!(get_large.body, expected_large);

    let head_large = send_http(port, "HEAD", "/rw/large.bin", &auth, b"").await;
    assert_eq!(head_large.status, 200);
    assert_eq!(
        head_large.header("content-length"),
        Some(expected_large.len().to_string().as_str())
    );
    assert!(head_large.body.is_empty());

    // Single range across chunk boundaries.
    let range_1 = send_http(
        port,
        "GET",
        "/rw/large.bin",
        &[(auth_k.as_str(), auth_v.as_str()), ("Range", "bytes=262140-524299")],
        b"",
    )
    .await;
    assert_eq!(range_1.status, 206);
    assert_eq!(
        range_1.header("content-range"),
        Some(format!("bytes 262140-524299/{}", expected_large.len()).as_str())
    );
    assert_eq!(range_1.body, &expected_large[262140..=524299]);

    // Open-ended start range.
    let tail_start = expected_large.len() - 1024;
    let range_open = send_http(
        port,
        "GET",
        "/rw/large.bin",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Range", &format!("bytes={tail_start}-")),
        ],
        b"",
    )
    .await;
    assert_eq!(range_open.status, 206);
    assert_eq!(range_open.body, &expected_large[tail_start..]);

    // Suffix range.
    let range_suffix = send_http(
        port,
        "GET",
        "/rw/hello.txt",
        &[(auth_k.as_str(), auth_v.as_str()), ("Range", "bytes=-6")],
        b"",
    )
    .await;
    assert_eq!(range_suffix.status, 206);
    assert_eq!(range_suffix.header("content-range"), Some("bytes 18-23/24"));
    assert_eq!(range_suffix.body, b"webdav");

    // Unsatisfiable ranges -> 416.
    for bad_range in ["bytes=99999999-", "bytes=10-5", "bytes=-0"] {
        let r416 = send_http(
            port,
            "GET",
            "/rw/hello.txt",
            &[(auth_k.as_str(), auth_v.as_str()), ("Range", bad_range)],
            b"",
        )
        .await;
        assert_eq!(r416.status, 416, "expected 416 for {bad_range}");
        assert_eq!(r416.header("content-range"), Some("bytes */24"));
    }

    // 5. PUT (Content-Length create + overwrite + large multi-chunk + Transfer-Encoding: chunked + Expect: 100-continue).
    let uploaded_large: Vec<u8> = (0..(600 * 1024))
        .map(|i| ((i * 17 + 5) & 0xFF) as u8)
        .collect();
    let put_new = send_http(
        port,
        "PUT",
        "/rw/uploaded_cl.bin",
        &[(auth_k.as_str(), auth_v.as_str()), ("Expect", "100-continue")],
        &uploaded_large,
    )
    .await;
    assert_eq!(put_new.status, 201);
    assert_eq!(
        fs::read(rig.rw_dir.join("uploaded_cl.bin")).unwrap(),
        uploaded_large
    );

    let put_overwrite = send_http(port, "PUT", "/rw/overwrite.txt", &auth, b"short").await;
    assert_eq!(put_overwrite.status, 204);
    assert_eq!(
        fs::read(rig.rw_dir.join("overwrite.txt")).unwrap(),
        b"short"
    );

    // Chunked PUT across > 300 KiB to exercise coalescing + 256 KiB chunked streaming.
    let chunked_payload: Vec<u8> = (0..(310 * 1024))
        .map(|i| ((i * 13 + 7) & 0xFF) as u8)
        .collect();
    let mut raw_chunked = format!(
        "PUT /rw/chunked.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth_v}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    for piece in chunked_payload.chunks(40_000) {
        raw_chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        raw_chunked.extend_from_slice(piece);
        raw_chunked.extend_from_slice(b"\r\n");
    }
    raw_chunked.extend_from_slice(b"0\r\n\r\n");
    let put_chunked = send_raw_http(port, &raw_chunked, false).await;
    assert_eq!(put_chunked.status, 201);
    assert_eq!(
        fs::read(rig.rw_dir.join("chunked.bin")).unwrap(),
        chunked_payload
    );

    let put_missing_parent = send_http(port, "PUT", "/rw/no_such_dir/file.txt", &auth, b"x").await;
    assert_eq!(put_missing_parent.status, 409);

    let put_ro = send_http(port, "PUT", "/ro/denied.txt", &auth, b"nope").await;
    assert_eq!(put_ro.status, 403);
    let put_root = send_http(port, "PUT", "/denied.txt", &auth, b"nope").await;
    assert_eq!(put_root.status, 403);

    // 6. MKCOL (201, 405 if exists, 409 if parent missing, 403 if RO or root).
    assert_eq!(send_http(port, "MKCOL", "/rw/mk_dir", &auth, b"").await.status, 201);
    assert_eq!(send_http(port, "MKCOL", "/rw/mk_dir", &auth, b"").await.status, 405);
    assert_eq!(
        send_http(port, "MKCOL", "/rw/missing_p/child", &auth, b"")
            .await
            .status,
        409
    );
    assert_eq!(send_http(port, "MKCOL", "/ro/denied_dir", &auth, b"").await.status, 403);
    assert_eq!(send_http(port, "MKCOL", "/new_share", &auth, b"").await.status, 403);

    // 7. MOVE (Overwrite F -> 412, Overwrite T -> 204, fresh -> 201, RO -> 403).
    assert_eq!(
        send_http(port, "PUT", "/rw/move_src.txt", &auth, b"move-payload")
            .await
            .status,
        201
    );
    assert_eq!(
        send_http(port, "PUT", "/rw/move_existing.txt", &auth, b"keep-me")
            .await
            .status,
        201
    );
    let mv_no_ow = send_http(
        port,
        "MOVE",
        "/rw/move_src.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Destination", "/rw/move_existing.txt"),
            ("Overwrite", "F"),
        ],
        b"",
    )
    .await;
    assert_eq!(mv_no_ow.status, 412);
    assert_eq!(
        fs::read(rig.rw_dir.join("move_existing.txt")).unwrap(),
        b"keep-me"
    );

    let dest_url = format!("http://127.0.0.1:{port}/rw/moved%20target.txt");
    let mv_fresh = send_http(
        port,
        "MOVE",
        "/rw/move_src.txt",
        &[(auth_k.as_str(), auth_v.as_str()), ("Destination", &dest_url)],
        b"",
    )
    .await;
    assert_eq!(mv_fresh.status, 201);
    assert_eq!(send_http(port, "GET", "/rw/move_src.txt", &auth, b"").await.status, 404);
    assert_eq!(
        send_http(port, "GET", "/rw/moved%20target.txt", &auth, b"")
            .await
            .body,
        b"move-payload"
    );

    let mv_ow = send_http(
        port,
        "MOVE",
        "/rw/moved%20target.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Destination", "/rw/move_existing.txt"),
            ("Overwrite", "T"),
        ],
        b"",
    )
    .await;
    assert_eq!(mv_ow.status, 204);
    assert_eq!(
        fs::read(rig.rw_dir.join("move_existing.txt")).unwrap(),
        b"move-payload"
    );

    assert_eq!(
        send_http(
            port,
            "MOVE",
            "/ro/readme.txt",
            &[
                (auth_k.as_str(), auth_v.as_str()),
                ("Destination", "/ro/readme2.txt"),
            ],
            b"",
        )
        .await
        .status,
        403
    );

    // 8. COPY (RO -> RW file, recursive directory copy, Overwrite F -> 412, into RO -> 403).
    let cp_ro_to_rw = send_http(
        port,
        "COPY",
        "/ro",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Destination", "/rw/copied_ro"),
        ],
        b"",
    )
    .await;
    assert_eq!(cp_ro_to_rw.status, 201);
    assert_eq!(
        fs::read(rig.rw_dir.join("copied_ro/readme.txt")).unwrap(),
        b"read only content"
    );
    assert_eq!(
        fs::read(rig.rw_dir.join("copied_ro/ro_sub/sub.txt")).unwrap(),
        b"nested read only"
    );

    let cp_no_ow = send_http(
        port,
        "COPY",
        "/ro/readme.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Destination", "/rw/copied_ro/readme.txt"),
            ("Overwrite", "F"),
        ],
        b"",
    )
    .await;
    assert_eq!(cp_no_ow.status, 412);

    let cp_to_ro = send_http(
        port,
        "COPY",
        "/rw/hello.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Destination", "/ro/forbidden_copy.txt"),
        ],
        b"",
    )
    .await;
    assert_eq!(cp_to_ro.status, 403);
    assert!(!rig.ro_dir.join("forbidden_copy.txt").exists());

    // 9. LOCK / UNLOCK pre-write lock workflow.
    let lock_res = send_http(
        port,
        "LOCK",
        "/rw/locked.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Depth", "0"),
            ("Timeout", "Second-600"),
        ],
        b"<?xml version=\"1.0\"?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>SolidExplorer</D:href></D:owner></D:lockinfo>",
    )
    .await;
    assert_eq!(lock_res.status, 200);
    let lock_token = lock_res
        .header("lock-token")
        .expect("Lock-Token header missing")
        .to_string();
    assert!(lock_token.starts_with("<urn:uuid:"));
    let lock_xml = lock_res.body_str();
    assert!(lock_xml.contains("SolidExplorer"));
    assert!(lock_xml.contains("<D:locktoken>"));

    // Refresh lock using If header + empty body.
    let refresh_res = send_http(
        port,
        "LOCK",
        "/rw/locked.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("If", &format!("({lock_token})")),
        ],
        b"",
    )
    .await;
    assert_eq!(refresh_res.status, 200);

    let unlock_res = send_http(
        port,
        "UNLOCK",
        "/rw/locked.txt",
        &[
            (auth_k.as_str(), auth_v.as_str()),
            ("Lock-Token", &lock_token),
        ],
        b"",
    )
    .await;
    assert_eq!(unlock_res.status, 204);
    assert_eq!(
        send_http(
            port,
            "UNLOCK",
            "/rw/locked.txt",
            &[
                (auth_k.as_str(), auth_v.as_str()),
                ("Lock-Token", &lock_token),
            ],
            b"",
        )
        .await
        .status,
        409
    );
    assert_eq!(
        send_http(port, "LOCK", "/ro/readme.txt", &auth, b"")
            .await
            .status,
        403
    );

    // 10. DELETE (single file, recursive directory, root/share/RO 403).
    assert_eq!(
        send_http(port, "DELETE", "/rw/move_existing.txt", &auth, b"")
            .await
            .status,
        204
    );
    assert!(!rig.rw_dir.join("move_existing.txt").exists());

    assert_eq!(
        send_http(port, "DELETE", "/rw/copied_ro", &auth, b"")
            .await
            .status,
        204
    );
    assert!(!rig.rw_dir.join("copied_ro").exists());

    assert_eq!(send_http(port, "DELETE", "/", &auth, b"").await.status, 403);
    assert_eq!(send_http(port, "DELETE", "/rw", &auth, b"").await.status, 403);
    // Regression guard: DELETE /rw must NOT wipe children of /rw!
    assert!(rig.rw_dir.join("hello.txt").exists());
    assert_eq!(
        send_http(port, "DELETE", "/ro/readme.txt", &auth, b"")
            .await
            .status,
        403
    );

    // 11. Traversal (`..`, `\`, `\0`) and escaping symlinks blocked on the wire.
    for (bad_target, allowed_statuses) in [
        ("/rw/../ro/readme.txt", &[403u16][..]),
        ("/rw/%2e%2e/ro/readme.txt", &[403u16][..]),
        ("/rw/evil%5cpath.txt", &[403u16][..]),
        ("/rw/evil\\path.txt", &[403u16][..]),
        ("/rw/null%00.txt", &[400u16, 403u16][..]),
    ] {
        let raw_req = format!(
            "GET {bad_target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth_v}\r\nConnection: close\r\n\r\n"
        );
        let res = send_raw_http(port, raw_req.as_bytes(), false).await;
        assert!(
            allowed_statuses.contains(&res.status),
            "expected {:?} for {bad_target}, got {}",
            allowed_statuses,
            res.status
        );
    }

    #[cfg(unix)]
    {
        assert_eq!(
            send_http(port, "GET", "/rw/escape_secret.txt", &auth, b"")
                .await
                .status,
            403
        );
        assert_eq!(
            send_http(port, "GET", "/rw/escape_etc", &auth, b"")
                .await
                .status,
            403
        );
        assert_eq!(
            send_http(port, "DELETE", "/rw/escape_secret.txt", &auth, b"")
                .await
                .status,
            403
        );
    }

    // 11b. HTTP/1.1 Keep-Alive connection reuse + explicit <D:prop> PROPFIND + MKCOL body 415 + MOVE dir.
    {
        let mut ka_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req1 = format!(
            "OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth_v}\r\n\r\n"
        );
        ka_stream.write_all(req1.as_bytes()).await.unwrap();
        let res1 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res1.status, 200);
        assert_eq!(res1.header("connection"), Some("keep-alive"));

        let prop_body = b"<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:prop><D:getcontentlength/><D:resourcetype/></D:prop></D:propfind>";
        let req2 = format!(
            "PROPFIND /rw/hello.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth_v}\r\nDepth: 0\r\nContent-Length: {}\r\n\r\n",
            prop_body.len()
        );
        ka_stream.write_all(req2.as_bytes()).await.unwrap();
        ka_stream.write_all(prop_body).await.unwrap();
        let res2 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res2.status, 207);
        assert!(res2.body_str().contains("<D:getcontentlength>24</D:getcontentlength>"));

        let req3 = format!(
            "MKCOL /rw/ka_dir HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth_v}\r\n\r\n"
        );
        ka_stream.write_all(req3.as_bytes()).await.unwrap();
        let res3 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res3.status, 201);

        let req4 = format!(
            "MOVE /rw/ka_dir HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth_v}\r\nDestination: /rw/ka_dir_moved\r\nConnection: close\r\n\r\n"
        );
        ka_stream.write_all(req4.as_bytes()).await.unwrap();
        let res4 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res4.status, 201);
        assert!(rig.rw_dir.join("ka_dir_moved").is_dir());
    }

    assert_eq!(
        send_http(port, "MKCOL", "/rw/bad_mkcol", &auth, b"<body/>")
            .await
            .status,
        415
    );

    // 12. Clean unmount closes listener so subsequent TCP connect fails.
    handle.unmount().await.expect("unmount should succeed");
    let connect_err = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect_err("listener must be closed after unmount");
    assert_eq!(connect_err.kind(), std::io::ErrorKind::ConnectionRefused);

    rig.client.close().await;
    rig.server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_webdav_port_fallback_no_auth_and_drop_shutdown() {
    let rig = setup_live_rig().await;

    // Occupy a loopback port so mount_webdav exercises busy-port fallback to 127.0.0.1:0.
    let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy_port = blocker.local_addr().unwrap().port();

    let port = {
        let handle = mount_webdav(
            rig.client.clone(),
            "DropTest",
            WebDavMountOptions {
                port: Some(busy_port),
                auth_required: false,
                password: None,
            },
        )
        .await
        .unwrap();

        assert_ne!(handle.port(), busy_port);
        assert_eq!(handle.username(), None);
        assert_eq!(handle.password(), None);
        assert!(handle.is_mounted());

        let unauth_ok = send_http(handle.port(), "GET", "/rw/hello.txt", &[], b"").await;
        assert_eq!(unauth_ok.status, 200);
        assert_eq!(unauth_ok.body, b"hello from crodef webdav");

        handle.port()
        // `handle` drops here without calling `.unmount().await`.
    };

    // Give the background accept task a few yields to drop its TcpListener cleanly.
    let mut closed = false;
    for _ in 0..50 {
        tokio::task::yield_now().await;
        if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(closed, "Drop must shut down WebDAV listener");

    drop(blocker);
    rig.client.close().await;
    rig.server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_mount_webdav_uses_supplied_password_and_generates_csprng_password() {
    let generated = generate_webdav_password();
    assert_eq!(generated.len(), 16);
    assert!(generated.bytes().all(|b| b.is_ascii_alphanumeric()));

    let rig = setup_live_rig().await;
    let custom_pw = "PersistentPass99";
    let handle = mount_webdav(
        rig.client.clone(),
        "SuppliedPassPeer",
        WebDavMountOptions {
            port: None,
            auth_required: true,
            password: Some(custom_pw.to_string()),
        },
    )
    .await
    .unwrap();

    assert_eq!(handle.username(), Some("crodef"));
    assert_eq!(handle.password(), Some(custom_pw));

    let unauth = send_http(handle.port(), "GET", "/rw/hello.txt", &[], b"").await;
    assert_eq!(unauth.status, 401);

    let auth_val = basic_auth_value("crodef", custom_pw);
    let ok = send_http(
        handle.port(),
        "GET",
        "/rw/hello.txt",
        &[("Authorization", &auth_val)],
        b"",
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body, b"hello from crodef webdav");

    handle.unmount().await.unwrap();
    rig.client.close().await;
    rig.server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_webdav_hub_multipeer_crud_rotation_detach_and_shutdown() {
    let rig_a = setup_live_rig().await;
    let rig_b = setup_live_rig().await;

    // Give PeerB distinct content so we prove requests route to distinct backends.
    fs::write(rig_b.rw_dir.join("peer_b_only.txt"), b"from-peer-b").unwrap();

    // Verify default options constant.
    assert_eq!(DEFAULT_WEBDAV_HUB_PORT, 22448);
    assert_eq!(WebDavHubOptions::default().port, DEFAULT_WEBDAV_HUB_PORT);

    // Occupy a loopback port so start_webdav_hub also exercises busy-port fallback to 127.0.0.1:0.
    let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy_port = blocker.local_addr().unwrap().port();

    let initial_pw = "HubSecretPass123";
    let hub = start_webdav_hub(WebDavHubOptions {
        port: busy_port,
        auth_required: true,
        password: Some(initial_pw.to_string()),
    })
    .await
    .expect("start_webdav_hub should succeed");

    let port = hub.port();
    assert!(port > 0);
    assert_ne!(port, busy_port);
    assert!(hub.is_active());
    assert!(hub.auth_required());
    assert_eq!(hub.username(), Some("crodef"));
    assert_eq!(hub.password().as_deref(), Some(initial_pw));
    assert_eq!(hub.url(), format!("http://127.0.0.1:{port}/"));
    assert_eq!(hub.peer_count(), 0);
    assert!(hub.mounted_device_ids().is_empty());

    let mount_a = hub
        .attach_peer("dev-a", "PeerA", rig_a.client.clone())
        .expect("attach PeerA");
    assert_eq!(mount_a.folder_name, "PeerA");
    assert_eq!(mount_a.peer_url, format!("http://127.0.0.1:{port}/PeerA/"));
    assert_eq!(mount_a.username.as_deref(), Some("crodef"));
    assert_eq!(mount_a.password.as_deref(), Some(initial_pw));

    let mount_b = hub
        .attach_peer("dev-b", "PeerB", rig_b.client.clone())
        .expect("attach PeerB");
    assert_eq!(mount_b.folder_name, "PeerB");
    assert_eq!(mount_b.peer_url, format!("http://127.0.0.1:{port}/PeerB/"));

    // Attach colliding display name with space to check sanitization, disambiguation & URL encoding.
    let mount_c = hub
        .attach_peer("dev-c", "Peer A", rig_a.client.clone())
        .expect("attach Peer A");
    assert_eq!(mount_c.folder_name, "Peer A");
    assert_eq!(
        mount_c.peer_url,
        format!("http://127.0.0.1:{port}/Peer%20A/")
    );
    let mount_d = hub
        .attach_peer("dev-d", "Peer A", rig_b.client.clone())
        .expect("attach colliding Peer A");
    assert_eq!(mount_d.folder_name, "Peer A (2)");
    assert_eq!(
        mount_d.peer_url,
        format!("http://127.0.0.1:{port}/Peer%20A%20%282%29/")
    );

    // Re-attaching an existing device_id updates cleanly without duplicating peer count.
    let mount_a_updated = hub
        .attach_peer("dev-a", "PeerA", rig_a.client.clone())
        .expect("re-attach PeerA");
    assert_eq!(mount_a_updated.folder_name, "PeerA");
    assert_eq!(hub.peer_count(), 4);
    assert!(hub.detach_peer("dev-c"));
    assert!(hub.detach_peer("dev-d"));
    assert_eq!(hub.peer_count(), 2);
    assert_eq!(
        hub.mounted_device_ids(),
        vec!["dev-a".to_string(), "dev-b".to_string()]
    );

    let auth_initial = basic_auth_value("crodef", initial_pw);
    let auth = [("Authorization", auth_initial.as_str())];

    // 1. PROPFIND / (Depth: 1) lists both attached peers (PeerA and PeerB).
    let pf_root = send_http(
        port,
        "PROPFIND",
        "/",
        &[("Authorization", &auth_initial), ("Depth", "1")],
        b"",
    )
    .await;
    assert_eq!(pf_root.status, 207);
    let pf_root_xml = pf_root.body_str();
    assert!(pf_root_xml.contains("<D:href>/</D:href>"));
    assert!(pf_root_xml.contains("<D:href>/PeerA/</D:href>"));
    assert!(pf_root_xml.contains("<D:href>/PeerB/</D:href>"));

    // PROPFIND /PeerB (Depth: 1) lists PeerB shares.
    let pf_b = send_http(
        port,
        "PROPFIND",
        "/PeerB",
        &[("Authorization", &auth_initial), ("Depth", "1")],
        b"",
    )
    .await;
    assert_eq!(pf_b.status, 207);
    assert!(pf_b.body_str().contains("<D:href>/PeerB/rw/</D:href>"));
    assert!(pf_b.body_str().contains("<D:href>/PeerB/ro/</D:href>"));

    // 2. GET / Range 206 / PUT / MKCOL / DELETE under /PeerA/rw/... and 403 on /PeerB/ro/... and /.
    let get_a = send_http(port, "GET", "/PeerA/rw/hello.txt", &auth, b"").await;
    assert_eq!(get_a.status, 200);
    assert_eq!(get_a.body, b"hello from crodef webdav");

    let get_b_unique = send_http(port, "GET", "/PeerB/rw/peer_b_only.txt", &auth, b"").await;
    assert_eq!(get_b_unique.status, 200);
    assert_eq!(get_b_unique.body, b"from-peer-b");

    let expected_large_a = fs::read(rig_a.rw_dir.join("large.bin")).unwrap();
    let range_a = send_http(
        port,
        "GET",
        "/PeerA/rw/large.bin",
        &[("Authorization", &auth_initial), ("Range", "bytes=100-499")],
        b"",
    )
    .await;
    assert_eq!(range_a.status, 206);
    assert_eq!(range_a.body, &expected_large_a[100..=499]);

    let put_a = send_http(port, "PUT", "/PeerA/rw/hub_created.txt", &auth, b"hub-put-ok").await;
    assert_eq!(put_a.status, 201);
    assert_eq!(
        fs::read(rig_a.rw_dir.join("hub_created.txt")).unwrap(),
        b"hub-put-ok"
    );

    let mkcol_a = send_http(port, "MKCOL", "/PeerA/rw/hub_dir", &auth, b"").await;
    assert_eq!(mkcol_a.status, 201);
    assert!(rig_a.rw_dir.join("hub_dir").is_dir());

    let del_a_file = send_http(port, "DELETE", "/PeerA/rw/hub_created.txt", &auth, b"").await;
    assert_eq!(del_a_file.status, 204);
    assert!(!rig_a.rw_dir.join("hub_created.txt").exists());

    let del_a_dir = send_http(port, "DELETE", "/PeerA/rw/hub_dir", &auth, b"").await;
    assert_eq!(del_a_dir.status, 204);
    assert!(!rig_a.rw_dir.join("hub_dir").exists());

    // 403 enforcement on /PeerB/ro/..., /, /PeerA, /PeerA/rw, and cross-peer MOVE.
    assert_eq!(
        send_http(port, "PUT", "/PeerB/ro/denied.txt", &auth, b"no")
            .await
            .status,
        403
    );
    assert_eq!(
        send_http(port, "MKCOL", "/PeerB/ro/denied_dir", &auth, b"")
            .await
            .status,
        403
    );
    assert_eq!(
        send_http(port, "DELETE", "/PeerB/ro/readme.txt", &auth, b"")
            .await
            .status,
        403
    );
    assert_eq!(send_http(port, "PUT", "/denied.txt", &auth, b"no").await.status, 403);
    assert_eq!(send_http(port, "MKCOL", "/NewPeer", &auth, b"").await.status, 403);
    assert_eq!(send_http(port, "DELETE", "/", &auth, b"").await.status, 403);
    assert_eq!(send_http(port, "DELETE", "/PeerA", &auth, b"").await.status, 403);
    assert_eq!(send_http(port, "DELETE", "/PeerA/rw", &auth, b"").await.status, 403);
    // Regression guard: DELETE /PeerA/rw must NOT wipe children of /PeerA/rw!
    assert!(rig_a.rw_dir.join("hello.txt").exists());

    assert_eq!(
        send_http(
            port,
            "MOVE",
            "/PeerA/rw/hello.txt",
            &[
                ("Authorization", &auth_initial),
                ("Destination", "/PeerB/rw/stolen.txt"),
            ],
            b"",
        )
        .await
        .status,
        403
    );
    assert!(rig_a.rw_dir.join("hello.txt").exists());
    assert!(!rig_b.rw_dir.join("stolen.txt").exists());

    // 3. Live set_credentials password rotation without restarting listener.
    let (new_user, new_pw_opt) = hub.set_credentials(true, Some("RotatedSecret456".to_string()));
    assert_eq!(new_user.as_deref(), Some("crodef"));
    assert_eq!(new_pw_opt.as_deref(), Some("RotatedSecret456"));
    assert_eq!(hub.port(), port);
    assert_eq!(hub.password().as_deref(), Some("RotatedSecret456"));

    // Old password immediately returns 401; new password immediately returns 200.
    let old_rejected = send_http(port, "GET", "/PeerA/rw/hello.txt", &auth, b"").await;
    assert_eq!(old_rejected.status, 401);

    let auth_rotated = basic_auth_value("crodef", "RotatedSecret456");
    let new_accepted = send_http(
        port,
        "GET",
        "/PeerA/rw/hello.txt",
        &[("Authorization", &auth_rotated)],
        b"",
    )
    .await;
    assert_eq!(new_accepted.status, 200);
    assert_eq!(new_accepted.body, b"hello from crodef webdav");

    // Auto-generated rotation when password=None, and auth toggle off/on.
    let (_, gen_pw) = hub.set_credentials(true, None);
    let gen_pw = gen_pw.expect("generated password");
    assert_eq!(gen_pw.len(), 16);
    assert_ne!(gen_pw, "RotatedSecret456");
    let auth_gen = basic_auth_value("crodef", &gen_pw);
    assert_eq!(
        send_http(
            port,
            "GET",
            "/PeerA/rw/hello.txt",
            &[("Authorization", &auth_gen)],
            b"",
        )
        .await
        .status,
        200
    );

    let (no_user, no_pw) = hub.set_credentials(false, None);
    assert_eq!(no_user, None);
    assert_eq!(no_pw, None);
    assert!(!hub.auth_required());
    assert_eq!(hub.username(), None);
    assert_eq!(hub.password(), None);
    assert_eq!(
        send_http(port, "GET", "/PeerA/rw/hello.txt", &[], b"")
            .await
            .status,
        200
    );

    // 4. detach_peer removes peer folder cleanly.
    assert!(hub.detach_peer("dev-b"));
    assert!(!hub.detach_peer("dev-b"));
    assert_eq!(hub.peer_count(), 1);
    assert_eq!(hub.mounted_device_ids(), vec!["dev-a".to_string()]);
    assert_eq!(
        send_http(port, "GET", "/PeerB/rw/peer_b_only.txt", &[], b"")
            .await
            .status,
        404
    );
    let pf_after_detach = send_http(port, "PROPFIND", "/", &[("Depth", "1")], b"").await;
    assert_eq!(pf_after_detach.status, 207);
    let after_xml = pf_after_detach.body_str();
    assert!(after_xml.contains("<D:href>/PeerA/</D:href>"));
    assert!(!after_xml.contains("/PeerB/"));

    // 5. shutdown() closes socket cleanly.
    hub.shutdown().await.expect("hub shutdown should succeed");
    let connect_err = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect_err("hub listener must be closed after shutdown");
    assert_eq!(connect_err.kind(), std::io::ErrorKind::ConnectionRefused);

    drop(blocker);
    rig_a.client.close().await;
    rig_a.server.shutdown();
    rig_b.client.close().await;
    rig_b.server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_webdav_hub_keepalive_rotation_copy_guard_and_drop_cleanup() {
    let rig = setup_live_rig().await;
    let hub = start_webdav_hub(WebDavHubOptions {
        port: 0,
        auth_required: true,
        password: Some("FirstPass1234567".to_string()),
    })
    .await
    .unwrap();
    let port = hub.port();
    hub.attach_peer("dev-1", "Alpha", rig.client.clone())
        .unwrap();

    // Verify keep-alive connection immediately sees live set_credentials rotation + COPY guard.
    {
        let mut ka_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let auth1 = basic_auth_value("crodef", "FirstPass1234567");
        let req1 = format!(
            "GET /Alpha/rw/hello.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth1}\r\n\r\n"
        );
        ka_stream.write_all(req1.as_bytes()).await.unwrap();
        let res1 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res1.status, 200);
        assert_eq!(res1.body, b"hello from crodef webdav");

        // Rotate password while keep-alive socket stays open.
        hub.set_credentials(true, Some("SecondPass765432".to_string()));

        // Same keep-alive socket with old credentials must immediately get 401.
        ka_stream.write_all(req1.as_bytes()).await.unwrap();
        let res2 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res2.status, 401);

        // Same keep-alive socket with new credentials must immediately succeed.
        let auth2 = basic_auth_value("crodef", "SecondPass765432");
        let req3 = format!(
            "COPY /Alpha/rw/hello.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth2}\r\nDestination: /Alpha/rw\r\nOverwrite: T\r\nConnection: close\r\n\r\n"
        );
        ka_stream.write_all(req3.as_bytes()).await.unwrap();
        let res3 = read_http_response(&mut ka_stream, false).await;
        assert_eq!(res3.status, 403);
        assert!(rig.rw_dir.join("hello.txt").exists());
    }

    // Dropping hub without calling .shutdown().await must close listener cleanly.
    drop(hub);
    let mut closed = false;
    for _ in 0..50 {
        tokio::task::yield_now().await;
        if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(closed, "Drop must shut down WebDavHub listener");

    rig.client.close().await;
    rig.server.shutdown();
}
