use crodef_types::{VfsDirEntry, VfsMetadata, VfsNodeKind};

use crate::path::{display_name, encode_href_path, join_virtual_path};

/// Parsed `PROPFIND` request mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PropFindQuery {
    AllProp,
    PropName,
    Props(Vec<String>),
}

/// Metadata + virtual path tuple rendered into a WebDAV `<D:response>` element.
pub(crate) struct DavResource<'a> {
    pub(crate) vpath: &'a str,
    pub(crate) label: &'a str,
    pub(crate) metadata: &'a VfsMetadata,
}

/// Parses a `PROPFIND` XML request body without an external XML parser dependency.
pub(crate) fn parse_propfind_body(body: &[u8]) -> Result<PropFindQuery, &'static str> {
    let text = std::str::from_utf8(body).map_err(|_| "PROPFIND body must be valid UTF-8")?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(PropFindQuery::AllProp);
    }
    if !trimmed.contains('<') {
        return Err("malformed PROPFIND XML body");
    }

    let tags = extract_xml_tag_names(trimmed);
    if tags.is_empty() {
        return Err("malformed PROPFIND XML body");
    }

    let mut in_prop = false;
    let mut requested_props = Vec::new();
    let mut saw_propfind = false;
    let mut saw_allprop = false;
    let mut saw_propname = false;

    for tag in tags {
        match tag.as_str() {
            "propfind" => saw_propfind = true,
            "/propfind" => {}
            "allprop" => saw_allprop = true,
            "propname" => saw_propname = true,
            "prop" => in_prop = true,
            "/prop" => in_prop = false,
            other if in_prop && !other.starts_with('/') => {
                if !requested_props.iter().any(|p| p == other) {
                    requested_props.push(other.to_string());
                }
            }
            _ => {}
        }
    }

    if !saw_propfind && requested_props.is_empty() && !saw_allprop && !saw_propname {
        return Err("missing DAV:propfind root element");
    }

    if saw_propname {
        Ok(PropFindQuery::PropName)
    } else if saw_allprop || requested_props.is_empty() {
        Ok(PropFindQuery::AllProp)
    } else {
        Ok(PropFindQuery::Props(requested_props))
    }
}

/// Extracts `<D:owner>...</D:owner>` XML fragment or text from a `LOCK` request body, if present.
pub(crate) fn extract_lock_owner(body: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(body) else {
        return "<D:href>crodef</D:href>".to_string();
    };
    let lower = text.to_ascii_lowercase();
    if let Some(start_tag_idx) = find_local_open_tag(&lower, "owner") {
        if let Some(gt_rel) = text[start_tag_idx..].find('>') {
            let content_start = start_tag_idx + gt_rel + 1;
            if let Some(end_rel) = find_local_close_tag(&lower[content_start..], "owner") {
                let inner = text[content_start..content_start + end_rel].trim();
                if !inner.is_empty() {
                    if inner.contains('<') {
                        return inner.to_string();
                    }
                    return xml_escape(inner);
                }
            }
        }
    }
    "<D:href>crodef</D:href>".to_string()
}

/// Renders an RFC 4918 `207 Multi-Status` XML response body.
pub(crate) fn render_multistatus(resources: &[DavResource<'_>], query: &PropFindQuery) -> String {
    let mut xml = String::with_capacity(resources.len() * 512 + 128);
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str("<D:multistatus xmlns:D=\"DAV:\">\n");

    for res in resources {
        let is_dir = res.metadata.kind == VfsNodeKind::Directory;
        let href = encode_href_path(res.vpath, is_dir);
        let modified_rfc1123 = format_http_date(res.metadata.modified_unix);
        let created_iso = format_iso8601_utc(
            res.metadata
                .created_unix
                .unwrap_or(res.metadata.modified_unix),
        );
        let etag = compute_etag(res.metadata);
        let content_type = if is_dir {
            None
        } else {
            Some(guess_mime_type(res.vpath))
        };

        xml.push_str("  <D:response>\n");
        xml.push_str("    <D:href>");
        xml.push_str(&xml_escape(&href));
        xml.push_str("</D:href>\n");

        match query {
            PropFindQuery::PropName => {
                xml.push_str("    <D:propstat>\n      <D:prop>\n");
                xml.push_str("        <D:displayname/>\n");
                xml.push_str("        <D:resourcetype/>\n");
                xml.push_str("        <D:getlastmodified/>\n");
                xml.push_str("        <D:creationdate/>\n");
                xml.push_str("        <D:getetag/>\n");
                xml.push_str("        <D:supportedlock/>\n");
                xml.push_str("        <D:lockdiscovery/>\n");
                if !is_dir {
                    xml.push_str("        <D:getcontentlength/>\n");
                    xml.push_str("        <D:getcontenttype/>\n");
                }
                xml.push_str("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n");
            }
            PropFindQuery::AllProp => {
                xml.push_str("    <D:propstat>\n      <D:prop>\n");
                write_displayname(&mut xml, res.label);
                write_resourcetype(&mut xml, is_dir);
                if !is_dir {
                    xml.push_str("        <D:getcontentlength>");
                    xml.push_str(&res.metadata.size.to_string());
                    xml.push_str("</D:getcontentlength>\n");
                }
                xml.push_str("        <D:getlastmodified>");
                xml.push_str(&modified_rfc1123);
                xml.push_str("</D:getlastmodified>\n");
                xml.push_str("        <D:creationdate>");
                xml.push_str(&created_iso);
                xml.push_str("</D:creationdate>\n");
                if let Some(mime) = content_type {
                    xml.push_str("        <D:getcontenttype>");
                    xml.push_str(&xml_escape(mime));
                    xml.push_str("</D:getcontenttype>\n");
                }
                xml.push_str("        <D:getetag>");
                xml.push_str(&xml_escape(&etag));
                xml.push_str("</D:getetag>\n");
                write_supportedlock(&mut xml);
                xml.push_str("        <D:lockdiscovery/>\n");
                xml.push_str("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n");
            }
            PropFindQuery::Props(props) => {
                let mut found = String::new();
                let mut not_found = String::new();

                for prop in props {
                    match prop.as_str() {
                        "displayname" => write_displayname(&mut found, res.label),
                        "resourcetype" => write_resourcetype(&mut found, is_dir),
                        "getcontentlength" => {
                            if !is_dir {
                                found.push_str("        <D:getcontentlength>");
                                found.push_str(&res.metadata.size.to_string());
                                found.push_str("</D:getcontentlength>\n");
                            } else {
                                not_found.push_str("        <D:getcontentlength/>\n");
                            }
                        }
                        "getlastmodified" => {
                            found.push_str("        <D:getlastmodified>");
                            found.push_str(&modified_rfc1123);
                            found.push_str("</D:getlastmodified>\n");
                        }
                        "creationdate" => {
                            found.push_str("        <D:creationdate>");
                            found.push_str(&created_iso);
                            found.push_str("</D:creationdate>\n");
                        }
                        "getcontenttype" => {
                            if let Some(mime) = content_type {
                                found.push_str("        <D:getcontenttype>");
                                found.push_str(&xml_escape(mime));
                                found.push_str("</D:getcontenttype>\n");
                            } else {
                                not_found.push_str("        <D:getcontenttype/>\n");
                            }
                        }
                        "getetag" => {
                            found.push_str("        <D:getetag>");
                            found.push_str(&xml_escape(&etag));
                            found.push_str("</D:getetag>\n");
                        }
                        "supportedlock" => write_supportedlock(&mut found),
                        "lockdiscovery" => found.push_str("        <D:lockdiscovery/>\n"),
                        "iscollection" => {
                            found.push_str("        <D:iscollection>");
                            found.push_str(if is_dir { "1" } else { "0" });
                            found.push_str("</D:iscollection>\n");
                        }
                        "ishidden" => found.push_str("        <D:ishidden>0</D:ishidden>\n"),
                        "isreadonly" => {
                            found.push_str("        <D:isreadonly>");
                            found.push_str(if res.metadata.readonly { "1" } else { "0" });
                            found.push_str("</D:isreadonly>\n");
                        }
                        unknown if is_safe_xml_name(unknown) => {
                            not_found.push_str("        <D:");
                            not_found.push_str(unknown);
                            not_found.push_str("/>\n");
                        }
                        _ => {}
                    }
                }

                if !found.is_empty() {
                    xml.push_str("    <D:propstat>\n      <D:prop>\n");
                    xml.push_str(&found);
                    xml.push_str("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n");
                }
                if !not_found.is_empty() {
                    xml.push_str("    <D:propstat>\n      <D:prop>\n");
                    xml.push_str(&not_found);
                    xml.push_str("      </D:prop>\n      <D:status>HTTP/1.1 404 Not Found</D:status>\n    </D:propstat>\n");
                }
            }
        }

        xml.push_str("  </D:response>\n");
    }

    xml.push_str("</D:multistatus>\n");
    xml
}

/// Renders an RFC 4918 `LOCK` discovery XML response body.
pub(crate) fn render_lock_response(
    vpath: &str,
    token: &str,
    owner_xml: &str,
    depth: &str,
    timeout_secs: u64,
) -> String {
    let lock_root = encode_href_path(vpath, false);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\">\n\
           <D:lockdiscovery>\n\
             <D:activelock>\n\
               <D:locktype><D:write/></D:locktype>\n\
               <D:lockscope><D:exclusive/></D:lockscope>\n\
               <D:depth>{depth}</D:depth>\n\
               <D:owner>{owner}</D:owner>\n\
               <D:timeout>Second-{timeout_secs}</D:timeout>\n\
               <D:locktoken><D:href>{token}</D:href></D:locktoken>\n\
               <D:lockroot><D:href>{root}</D:href></D:lockroot>\n\
             </D:activelock>\n\
           </D:lockdiscovery>\n\
         </D:prop>\n",
        depth = xml_escape(depth),
        owner = owner_xml,
        token = xml_escape(token),
        root = xml_escape(&lock_root),
    )
}

/// Renders a clean minimal HTML directory index for browser `GET` requests on directories.
pub(crate) fn render_html_directory(
    device_name: &str,
    vpath: &str,
    entries: &[VfsDirEntry],
) -> String {
    let escaped_device = xml_escape(device_name);
    let escaped_path = xml_escape(vpath);
    let mut html = String::with_capacity(entries.len() * 128 + 512);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    html.push_str(&format!("<title>Crodef — {escaped_device} ({escaped_path})</title>\n"));
    html.push_str(
        "<style>\
         body{font-family:system-ui,-apple-system,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1f2937}\
         h1{font-size:1.2rem;margin-bottom:1rem;word-break:break-all}\
         table{width:100%;border-collapse:collapse}\
         th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #e5e7eb}\
         th{font-size:.8rem;color:#6b7280;text-transform:uppercase}\
         a{color:#2563eb;text-decoration:none}a:hover{text-decoration:underline}\
         .size,.date{color:#6b7280;font-variant-numeric:tabular-nums;white-space:nowrap}\
         </style>\n</head>\n<body>\n",
    );
    html.push_str(&format!("<h1>{escaped_device}: {escaped_path}</h1>\n"));
    html.push_str("<table>\n<thead><tr><th>Name</th><th>Size</th><th>Modified</th></tr></thead>\n<tbody>\n");

    if vpath != "/" {
        let parent = crate::path::parent_virtual_path(vpath).unwrap_or("/");
        let parent_href = encode_href_path(parent, true);
        html.push_str(&format!(
            "<tr><td><a href=\"{}\">../</a></td><td class=\"size\">-</td><td class=\"date\">-</td></tr>\n",
            xml_escape(&parent_href)
        ));
    }

    for entry in entries {
        if entry.name == "." || entry.name == ".." || entry.name.contains(['/', '\\', '\0']) {
            continue;
        }
        let is_dir = entry.metadata.kind == VfsNodeKind::Directory;
        let child_vpath = join_virtual_path(vpath, &entry.name);
        let href = encode_href_path(&child_vpath, is_dir);
        let label = if is_dir {
            format!("{}/", xml_escape(&entry.name))
        } else {
            xml_escape(&entry.name)
        };
        let size_str = if is_dir {
            "-".to_string()
        } else {
            entry.metadata.size.to_string()
        };
        let date_str = format_http_date(entry.metadata.modified_unix);
        html.push_str(&format!(
            "<tr><td><a href=\"{}\">{label}</a></td><td class=\"size\">{size_str}</td><td class=\"date\">{date_str}</td></tr>\n",
            xml_escape(&href)
        ));
    }

    html.push_str("</tbody>\n</table>\n</body>\n</html>\n");
    html
}

/// Computes a deterministic HTTP/WebDAV strong ETag from metadata.
pub(crate) fn compute_etag(meta: &VfsMetadata) -> String {
    let kind_tag = match meta.kind {
        VfsNodeKind::Directory => 'd',
        VfsNodeKind::File => 'f',
        VfsNodeKind::Symlink => 'l',
    };
    format!("\"{kind_tag}-{:x}-{:x}\"", meta.size, meta.modified_unix)
}

/// Formats a Unix epoch timestamp (seconds) as an RFC 1123 GMT date (`Thu, 01 Jan 1970 00:00:00 GMT`).
pub(crate) fn format_http_date(unix_secs: u64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, hour, min, sec, weekday) = split_unix_utc(unix_secs);
    let wday = DAYS[weekday as usize];
    let mon = MONTHS[(month - 1) as usize];
    format!("{wday}, {day:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

/// Formats a Unix epoch timestamp (seconds) as an ISO-8601 UTC date (`1970-01-01T00:00:00Z`).
pub(crate) fn format_iso8601_utc(unix_secs: u64) -> String {
    let (year, month, day, hour, min, sec, _) = split_unix_utc(unix_secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Converts Unix epoch seconds into `(year, month 1..=12, day 1..=31, hour, min, sec, weekday 0=Sun..=6)`.
fn split_unix_utc(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // 1970-01-01 was Thursday (4).
    let weekday = ((days + 4).rem_euclid(7)) as u32;

    // Howard Hinnant civil-from-days algorithm (UTC proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };

    (year, m, d, hour, min, sec, weekday)
}

/// Maps file extensions to standard MIME types for browsers and media players (VLC/Nova/Android).
pub(crate) fn guess_mime_type(vpath: &str) -> &'static str {
    let name = display_name(vpath);
    let Some((_, ext)) = name.rsplit_once('.') else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "log" | "ini" | "conf" | "cfg" | "rs" | "kt" | "dart" => {
            "text/plain; charset=utf-8"
        }
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "7z" => "application/x-7z-compressed",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "ts" => "video/mp2t",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "aac" | "m4a" => "audio/mp4",
        "apk" => "application/vnd.android.package-archive",
        _ => "application/octet-stream",
    }
}

/// Escapes XML/HTML special characters (`&`, `<`, `>`, `"`, `'`).
pub(crate) fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn write_displayname(xml: &mut String, label: &str) {
    xml.push_str("        <D:displayname>");
    xml.push_str(&xml_escape(label));
    xml.push_str("</D:displayname>\n");
}

fn write_resourcetype(xml: &mut String, is_dir: bool) {
    if is_dir {
        xml.push_str("        <D:resourcetype><D:collection/></D:resourcetype>\n");
    } else {
        xml.push_str("        <D:resourcetype/>\n");
    }
}

fn write_supportedlock(xml: &mut String) {
    xml.push_str(
        "        <D:supportedlock><D:lockentry>\
         <D:lockscope><D:exclusive/></D:lockscope>\
         <D:locktype><D:write/></D:locktype>\
         </D:lockentry></D:supportedlock>\n",
    );
}

fn extract_xml_tag_names(xml: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        let after_lt = &rest[lt + 1..];
        let Some(gt) = after_lt.find('>') else {
            break;
        };
        let inside = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];

        if inside.is_empty()
            || inside.starts_with('?')
            || inside.starts_with('!')
        {
            continue;
        }
        let closing = inside.starts_with('/');
        let name_part = inside
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        if name_part.is_empty() {
            continue;
        }
        let local = name_part
            .rsplit_once(':')
            .map(|(_, l)| l)
            .unwrap_or(name_part)
            .to_ascii_lowercase();
        if closing {
            tags.push(format!("/{local}"));
        } else {
            tags.push(local);
        }
    }
    tags
}

fn find_local_open_tag(lower_xml: &str, local_name: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(rel) = lower_xml[offset..].find('<') {
        let idx = offset + rel;
        let after = &lower_xml[idx + 1..];
        let gt = after.find('>')?;
        let token = after[..gt]
            .trim()
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        if !token.starts_with('/') {
            let local = token.rsplit_once(':').map(|(_, l)| l).unwrap_or(token);
            if local == local_name {
                return Some(idx);
            }
        }
        offset = idx + 1 + gt + 1;
    }
    None
}

fn find_local_close_tag(lower_xml: &str, local_name: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(rel) = lower_xml[offset..].find("</") {
        let idx = offset + rel;
        let after = &lower_xml[idx + 2..];
        let gt = after.find('>')?;
        let token = after[..gt].trim();
        let local = token.rsplit_once(':').map(|(_, l)| l).unwrap_or(token);
        if local == local_name {
            return Some(idx);
        }
        offset = idx + 2 + gt + 1;
    }
    None
}

fn is_safe_xml_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc1123_dates_accurately() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(1_700_000_000),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
        // 2024-02-29 12:34:56 UTC (leap day)
        assert_eq!(
            format_http_date(1_709_210_096),
            "Thu, 29 Feb 2024 12:34:56 GMT"
        );
    }

    #[test]
    fn parses_propfind_requests() {
        assert_eq!(parse_propfind_body(b"").unwrap(), PropFindQuery::AllProp);
        assert_eq!(
            parse_propfind_body(b"<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>")
                .unwrap(),
            PropFindQuery::AllProp
        );
        assert_eq!(
            parse_propfind_body(
                b"<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><getcontentlength/><D:resourcetype/></prop></propfind>"
            )
            .unwrap(),
            PropFindQuery::Props(vec![
                "getcontentlength".to_string(),
                "resourcetype".to_string()
            ])
        );
        assert!(parse_propfind_body(b"not xml at all").is_err());
    }

    #[test]
    fn renders_escaped_multistatus_xml() {
        let meta = VfsMetadata::file(42, 1_700_000_000);
        let resources = [DavResource {
            vpath: "/rw/a&b <1>.txt",
            label: "a&b <1>.txt",
            metadata: &meta,
        }];
        let xml = render_multistatus(&resources, &PropFindQuery::AllProp);
        assert!(xml.contains("<D:href>/rw/a%26b%20%3C1%3E.txt</D:href>"));
        assert!(xml.contains("<D:displayname>a&amp;b &lt;1&gt;.txt</D:displayname>"));
        assert!(xml.contains("<D:getcontentlength>42</D:getcontentlength>"));
        assert!(xml.contains("<D:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</D:getlastmodified>"));
        assert!(xml.contains("<D:getcontenttype>text/plain; charset=utf-8</D:getcontenttype>"));
    }
}
