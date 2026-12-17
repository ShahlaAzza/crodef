use crodef_types::{CrodefError, Result};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates a single relative path segment (share name, file name, or directory name).
///
/// Rejects empty strings, `.`, `..`, `/`, `\`, and NUL bytes (`\0`).
pub(crate) fn validate_segment(seg: &str) -> Result<()> {
    if seg.is_empty() {
        return Err(CrodefError::InvalidInput(
            "path segment must not be empty".into(),
        ));
    }
    if seg.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "path segment must not contain NUL bytes".into(),
        ));
    }
    if seg.contains('\\') {
        return Err(CrodefError::PathTraversal(format!(
            "backslash blocked in path segment: {seg}"
        )));
    }
    if seg.contains('/') {
        return Err(CrodefError::PathTraversal(format!(
            "slash blocked in path segment: {seg}"
        )));
    }
    if seg == ".." {
        return Err(CrodefError::PathTraversal(
            "parent directory ('..') traversal blocked".into(),
        ));
    }
    if seg == "." {
        return Err(CrodefError::InvalidInput(
            "current directory ('.') segment not allowed".into(),
        ));
    }
    Ok(())
}

/// Validates that `local_dir` is a safe, non-root, non-system, non-traversal mirror target.
///
/// Rejects empty paths, relative paths, `..` traversal components, symlinks at `local_dir`,
/// and critical system/storage roots such as `/`, `/home`, `/home/<user>`, `/storage`,
/// `/storage/emulated`, `/storage/emulated/0`, `/sdcard`, `C:\`, `C:\Users`, `C:\Windows`, etc.
pub fn validate_safe_mirror_dir(local_dir: &Path) -> Result<()> {
    if local_dir.as_os_str().is_empty() {
        return Err(CrodefError::InvalidInput(
            "mirror local_dir must not be empty".into(),
        ));
    }

    let raw = local_dir.to_str().ok_or_else(|| {
        CrodefError::InvalidInput("mirror local_dir must be valid UTF-8".into())
    })?;
    if raw.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "mirror local_dir must not contain NUL bytes".into(),
        ));
    }

    for part in raw.split(['/', '\\']) {
        if part == ".." {
            return Err(CrodefError::PathTraversal(format!(
                "mirror local_dir must not contain '..': {raw}"
            )));
        }
    }

    for comp in local_dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CrodefError::PathTraversal(format!(
                "mirror local_dir must not contain '..': {}",
                local_dir.display()
            )));
        }
    }

    if !local_dir.is_absolute() {
        return Err(CrodefError::InvalidInput(format!(
            "mirror local_dir must be an absolute path: {}",
            local_dir.display()
        )));
    }

    // Refuse if `local_dir` itself already exists as a symlink or non-directory.
    match fs::symlink_metadata(local_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CrodefError::SymlinkEscape(format!(
                    "mirror local_dir must not be a symlink: {}",
                    local_dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CrodefError::NotADirectory(format!(
                    "mirror local_dir exists and is not a directory: {}",
                    local_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CrodefError::from_io_classified(
                err,
                format!("stat mirror local_dir {}", local_dir.display()),
            ));
        }
    }

    // Validate the lexical path string first.
    check_normalized_path_safety(raw)?;

    // Also resolve the deepest existing ancestor to catch symlinked roots (e.g. `/sdcard` -> `/storage/emulated/0`).
    if let Some(resolved) = resolve_with_existing_ancestor(local_dir)? {
        if let Some(resolved_str) = resolved.to_str() {
            check_normalized_path_safety(resolved_str)?;
        }
    }

    Ok(())
}

fn resolve_with_existing_ancestor(path: &Path) -> Result<Option<PathBuf>> {
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(_) => {
                let mut canon = fs::canonicalize(&cur).map_err(|e| {
                    CrodefError::from_io_classified(e, format!("canonicalize {}", cur.display()))
                })?;
                for part in missing_tail.into_iter().rev() {
                    canon.push(part);
                }
                return Ok(Some(canon));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = cur.file_name().map(|n| n.to_os_string()) else {
                    return Ok(None);
                };
                missing_tail.push(name);
                if !cur.pop() {
                    return Ok(None);
                }
            }
            Err(err) => {
                return Err(CrodefError::from_io_classified(
                    err,
                    format!("inspect ancestor {}", cur.display()),
                ));
            }
        }
    }
}

fn check_normalized_path_safety(raw: &str) -> Result<()> {
    // Strip Windows extended-length prefix (`\\?\`) if canonicalize produced one.
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| raw.to_string());

    if is_windows_style_abs(&stripped) {
        return check_windows_path_safety(&stripped);
    }

    check_posix_path_safety(&stripped)
}

fn is_windows_style_abs(s: &str) -> bool {
    let bytes = s.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || s.starts_with(r"\\")
}

fn check_windows_path_safety(raw: &str) -> Result<()> {
    if raw.starts_with(r"\\") {
        let parts: Vec<&str> = raw
            .trim_start_matches('\\')
            .split(['\\', '/'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        // UNC root (`\\server` or `\\server\share`) must not be a mirror dir.
        if parts.len() <= 2 {
            return Err(CrodefError::InvalidInput(format!(
                "refusing UNC root as mirror directory: {raw}"
            )));
        }
        return Ok(());
    }

    let bytes = raw.as_bytes();
    if bytes.len() < 3 || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return Err(CrodefError::InvalidInput(format!(
            "drive-relative path is not permitted as mirror directory: {raw}"
        )));
    }

    let rest = &raw[3..];
    let segs: Vec<String> = rest
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if segs.is_empty() {
        return Err(CrodefError::InvalidInput(format!(
            "refusing drive root as mirror directory: {raw}"
        )));
    }

    let first = segs[0].as_str();
    if matches!(
        first,
        "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "system volume information"
            | "$recycle.bin"
            | "recovery"
            | "perflogs"
            | "boot"
            | "msocache"
    ) {
        return Err(CrodefError::InvalidInput(format!(
            "refusing Windows system directory as mirror directory: {raw}"
        )));
    }

    if first == "users" && segs.len() <= 2 {
        return Err(CrodefError::InvalidInput(format!(
            "refusing Windows users/profile root as mirror directory: {raw}"
        )));
    }

    Ok(())
}

fn check_posix_path_safety(raw: &str) -> Result<()> {
    if !raw.starts_with('/') {
        return Err(CrodefError::InvalidInput(format!(
            "mirror local_dir must be an absolute path: {raw}"
        )));
    }

    let segs: Vec<&str> = raw
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();

    if segs.is_empty() {
        return Err(CrodefError::InvalidInput(
            "refusing filesystem root '/' as mirror directory".into(),
        ));
    }

    let first = segs[0];
    let first_lower = first.to_ascii_lowercase();

    // System OS trees blocked at any depth.
    if matches!(
        first,
        "bin"
            | "boot"
            | "dev"
            | "etc"
            | "lib"
            | "lib64"
            | "proc"
            | "root"
            | "sbin"
            | "sys"
            | "usr"
            | "system"
            | "vendor"
            | "apex"
            | "oem"
            | "product"
    ) {
        return Err(CrodefError::InvalidInput(format!(
            "refusing system directory as mirror directory: {raw}"
        )));
    }

    // Top-level mount/container directories blocked at depth 1.
    if segs.len() == 1
        && matches!(
            first_lower.as_str(),
            "tmp" | "var" | "run" | "private" | "opt" | "srv" | "home" | "users" | "storage"
                | "sdcard" | "mnt" | "media" | "data" | "volumes"
        )
    {
        return Err(CrodefError::InvalidInput(format!(
            "refusing root/storage directory as mirror directory: {raw}"
        )));
    }

    // macOS `/private/tmp` and `/private/var` roots.
    if first == "private" && segs.len() == 2 && matches!(segs[1], "tmp" | "var") {
        return Err(CrodefError::InvalidInput(format!(
            "refusing macOS system root as mirror directory: {raw}"
        )));
    }

    // User home roots (`/home/<user>`, `/Users/<user>`) and mount roots (`/mnt/<vol>`, `/media/<vol>`, `/Volumes/<vol>`).
    if segs.len() == 2
        && matches!(
            first_lower.as_str(),
            "home" | "users" | "mnt" | "media" | "volumes"
        )
    {
        return Err(CrodefError::InvalidInput(format!(
            "refusing user home or volume root as mirror directory: {raw}"
        )));
    }

    // Android external/emulated storage roots.
    if first == "storage" {
        if segs.len() <= 2 {
            // `/storage`, `/storage/emulated`, `/storage/self`, `/storage/<uuid>`
            return Err(CrodefError::InvalidInput(format!(
                "refusing Android storage root as mirror directory: {raw}"
            )));
        }
        if segs.len() == 3 && matches!(segs[1], "emulated" | "self") {
            // `/storage/emulated/0`, `/storage/self/primary`
            return Err(CrodefError::InvalidInput(format!(
                "refusing Android primary storage root as mirror directory: {raw}"
            )));
        }
    }

    if first == "mnt" && segs.len() >= 2 && segs[1] == "user" && segs.len() <= 4 {
        // `/mnt/user`, `/mnt/user/0`, `/mnt/user/0/primary`
        if segs.len() <= 3 || segs[3] == "primary" {
            return Err(CrodefError::InvalidInput(format!(
                "refusing Android mount root as mirror directory: {raw}"
            )));
        }
    }

    if first == "data" {
        if segs.len() == 2 && matches!(segs[1], "data" | "user" | "local") {
            return Err(CrodefError::InvalidInput(format!(
                "refusing Android data root as mirror directory: {raw}"
            )));
        }
        if segs.len() == 3
            && ((segs[1] == "user") || (segs[1] == "local" && segs[2] == "tmp"))
        {
            return Err(CrodefError::InvalidInput(format!(
                "refusing Android data/tmp root as mirror directory: {raw}"
            )));
        }
    }

    Ok(())
}

/// Returns the private manifest JSON path (`<manifest_dir>/<sanitized_device_id>.json`).
pub fn manifest_path_for(manifest_dir: &Path, device_id: &str) -> PathBuf {
    manifest_dir.join(format!("{}.json", sanitize_device_id(device_id)))
}

fn sanitize_device_id(device_id: &str) -> String {
    let mut sanitized = String::with_capacity(device_id.len());
    let mut modified = false;
    for ch in device_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
            modified = true;
        }
    }

    while sanitized.ends_with(' ') || sanitized.ends_with('.') {
        sanitized.pop();
        modified = true;
    }

    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        sanitized = "device".to_string();
        modified = true;
    }

    let upper = sanitized.to_ascii_uppercase();
    if WINDOWS_RESERVED_STEMS.contains(&upper.as_str()) {
        sanitized.insert(0, '_');
        modified = true;
    }

    if modified {
        let hash = fnv1a_64(device_id.as_bytes());
        format!("{sanitized}_{hash:08x}")
    } else {
        sanitized
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Generates a non-colliding conflict copy path `<stem>.conflict-<unix>.<ext>` in the same folder.
pub(crate) fn conflict_path_for(local_path: &Path, unix_ts: u64) -> PathBuf {
    let stem = local_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "file".to_string());
    let ext = local_path
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .filter(|e| !e.is_empty());

    let format_name = |suffix: Option<u32>| -> String {
        match (suffix, &ext) {
            (None, Some(e)) => format!("{stem}.conflict-{unix_ts}.{e}"),
            (None, None) => format!("{stem}.conflict-{unix_ts}"),
            (Some(n), Some(e)) => format!("{stem}.conflict-{unix_ts}-{n}.{e}"),
            (Some(n), None) => format!("{stem}.conflict-{unix_ts}-{n}"),
        }
    };

    let candidate = local_path.with_file_name(format_name(None));
    if fs::symlink_metadata(&candidate).is_err() {
        return candidate;
    }

    let mut idx = 1u32;
    loop {
        let next = local_path.with_file_name(format_name(Some(idx)));
        if fs::symlink_metadata(&next).is_err() {
            return next;
        }
        idx = idx.saturating_add(1);
    }
}

/// Safely removes `local_dir` (if present) and the private `manifest_path` after validating
/// `local_dir` via [`validate_safe_mirror_dir`].
pub fn clear_mirror_local_dir(local_dir: &Path, manifest_path: &Path) -> Result<()> {
    validate_safe_mirror_dir(local_dir)?;

    match fs::remove_dir_all(local_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CrodefError::from_io_classified(
                err,
                format!("remove mirror directory {}", local_dir.display()),
            ));
        }
    }

    match fs::symlink_metadata(manifest_path) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return Err(CrodefError::IsADirectory(format!(
                    "manifest_path points to a directory: {}",
                    manifest_path.display()
                )));
            }
            match fs::remove_file(manifest_path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(CrodefError::from_io_classified(
                        err,
                        format!("remove mirror manifest {}", manifest_path.display()),
                    ));
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CrodefError::from_io_classified(
                err,
                format!("stat mirror manifest {}", manifest_path.display()),
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_safe_mirror_dir_rejects_dangerous_and_relative_paths() {
        for bad in [
            "",
            ".",
            "relative/path",
            "crodef_mirror",
            "/",
            "/etc",
            "/etc/crodef",
            "/usr",
            "/usr/local/share",
            "/var",
            "/tmp",
            "/home",
            "/home/alice",
            "/Users",
            "/Users/alice",
            "/storage",
            "/storage/emulated",
            "/storage/emulated/0",
            "/storage/emulated/10",
            "/storage/self",
            "/storage/self/primary",
            "/storage/ABCD-1234",
            "/sdcard",
            "/data",
            "/data/user",
            "/data/user/0",
            "/data/local/tmp",
            "/system",
            "/tmp/../etc",
            "/tmp/crodef/../escape",
            r"C:\",
            r"C:\Users",
            r"C:\Users\Alice",
            r"C:\Windows",
            r"C:\Program Files\Crodef",
            r"\\server\share",
        ] {
            assert!(
                validate_safe_mirror_dir(Path::new(bad)).is_err(),
                "expected validate_safe_mirror_dir to refuse: {bad}"
            );
        }
    }

    #[test]
    fn validate_safe_mirror_dir_accepts_legitimate_subdirectories() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("Crodef").join("Desktop");
        validate_safe_mirror_dir(dir.path()).unwrap();
        validate_safe_mirror_dir(&nested).unwrap();

        #[cfg(not(windows))]
        {
            validate_safe_mirror_dir(Path::new("/storage/emulated/0/Crodef")).unwrap();
            validate_safe_mirror_dir(Path::new("/storage/emulated/0/Crodef/MyPC")).unwrap();
            validate_safe_mirror_dir(Path::new("/home/alice/Crodef/Phone")).unwrap();
        }
        #[cfg(windows)]
        {
            validate_safe_mirror_dir(Path::new(r"C:\Users\Alice\Crodef\Phone")).unwrap();
            validate_safe_mirror_dir(Path::new(r"D:\Crodef\Mirror")).unwrap();
        }
    }

    #[test]
    fn validate_segment_blocks_traversal_and_separators() {
        assert!(validate_segment("notes.txt").is_ok());
        assert!(validate_segment("a..b.txt").is_ok());
        for bad in ["", ".", "..", "a/b", r"a\b", "bad\0name"] {
            assert!(
                validate_segment(bad).is_err(),
                "expected segment rejection: {bad:?}"
            );
        }
    }

    #[test]
    fn manifest_path_sanitizes_and_avoids_collisions() {
        let dir = Path::new("/tmp/manifests");
        let clean = manifest_path_for(dir, "ABCD-1234-EFGH-5678");
        assert_eq!(clean, dir.join("ABCD-1234-EFGH-5678.json"));

        let a = manifest_path_for(dir, "peer/one");
        let b = manifest_path_for(dir, "peer:one");
        assert_ne!(a, b);
        assert!(a.file_name().unwrap().to_str().unwrap().ends_with(".json"));
    }

    #[test]
    fn conflict_path_preserves_extension_and_deduplicates() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("report.txt");
        let c1 = conflict_path_for(&file, 1_700_000_000);
        assert_eq!(c1, dir.path().join("report.conflict-1700000000.txt"));
        fs::write(&c1, b"first").unwrap();
        let c2 = conflict_path_for(&file, 1_700_000_000);
        assert_eq!(c2, dir.path().join("report.conflict-1700000000-1.txt"));

        let no_ext = dir.path().join("README");
        assert_eq!(
            conflict_path_for(&no_ext, 1_700_000_000),
            dir.path().join("README.conflict-1700000000")
        );
    }

    #[cfg(unix)]
    #[test]
    fn validate_safe_mirror_dir_rejects_symlink_target() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link_mirror");
        symlink(dir.path(), &link).unwrap();
        assert!(validate_safe_mirror_dir(&link).is_err());
    }
}
