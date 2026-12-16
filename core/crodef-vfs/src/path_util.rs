use crodef_types::{CrodefError, Result};
use std::path::{Component, Path, PathBuf};

/// Characters forbidden in Windows filenames and path components.
pub const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

/// Case-insensitive Windows reserved DOS device base names.
pub const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Parsed virtual path within the Crodef VFS hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtualPath {
    /// Virtual read-only root (`/`).
    Root,
    /// A path targeting a specific share (`/<share_name>` or `/<share_name>/<rel_path>`).
    Share {
        share_name: String,
        rel_path: PathBuf,
    },
}

/// Normalizes and validates a virtual POSIX path (`/`, `/Share`, `/Share/a/b.txt`).
///
/// Rejects NUL bytes, Windows backslashes (`\`), and any `..` traversal components.
pub fn normalize_virtual_path(virtual_path: &str) -> Result<VirtualPath> {
    if virtual_path.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "virtual path must not contain NUL bytes".into(),
        ));
    }
    if virtual_path.contains('\\') {
        return Err(CrodefError::PathTraversal(
            "backslashes are not permitted in virtual paths".into(),
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in virtual_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CrodefError::PathTraversal(format!(
                "path traversal ('..') blocked in virtual path: {virtual_path}"
            )));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok(VirtualPath::Root);
    }

    let share_name = segments[0].to_owned();
    let rel_path = if segments.len() > 1 {
        PathBuf::from(segments[1..].join("/"))
    } else {
        PathBuf::new()
    };

    Ok(VirtualPath::Share {
        share_name,
        rel_path,
    })
}

/// Validates a relative filesystem path passed to a `HostStorageBackend`.
///
/// Rejects NUL bytes, backslashes (`\`), absolute paths, drive prefixes, and `..` traversal.
/// Returns the clean individual path segment strings.
pub fn validate_relative_path(rel_path: &Path) -> Result<Vec<String>> {
    let Some(raw_str) = rel_path.to_str() else {
        return Err(CrodefError::InvalidInput(
            "path must be valid UTF-8".into(),
        ));
    };
    if raw_str.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "path must not contain NUL bytes".into(),
        ));
    }
    if raw_str.contains('\\') {
        return Err(CrodefError::PathTraversal(
            "backslashes are not permitted in relative storage paths".into(),
        ));
    }

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| {
                    CrodefError::InvalidInput("path component must be valid UTF-8".into())
                })?;
                if s.is_empty() || s.contains('\0') || s.contains('/') || s.contains('\\') {
                    return Err(CrodefError::InvalidInput(format!(
                        "invalid path component: {s}"
                    )));
                }
                if s == ".." {
                    return Err(CrodefError::PathTraversal(
                        "parent directory ('..') traversal blocked".into(),
                    ));
                }
                segments.push(s.to_owned());
            }
            Component::ParentDir => {
                return Err(CrodefError::PathTraversal(
                    "parent directory ('..') traversal blocked".into(),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CrodefError::PathTraversal(
                    "absolute paths are not permitted inside share backend".into(),
                ));
            }
        }
    }

    Ok(segments)
}

/// Validates that a single filename or directory component is legal on Windows filesystems.
///
/// Checks:
/// - Not empty, `.`, or `..`
/// - No ASCII control chars (`0x00..=0x1F`) or forbidden chars `< > : " / \ | ? *`
/// - No trailing space (` `) or period (`.`)
/// - Not a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`),
///   including with extensions (e.g. `CON.txt`, `nul.log`)
/// - At most 255 UTF-16 code units
pub fn validate_windows_component(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(CrodefError::InvalidInput(
            "Windows filename component must not be empty".into(),
        ));
    }
    if name == "." || name == ".." {
        return Err(CrodefError::InvalidInput(format!(
            "Windows filename component cannot be '{name}'"
        )));
    }
    if name.encode_utf16().count() > 255 {
        return Err(CrodefError::InvalidInput(
            "Windows filename component exceeds 255 UTF-16 code units".into(),
        ));
    }
    for ch in name.chars() {
        if (ch as u32) <= 0x1F {
            return Err(CrodefError::InvalidInput(
                "Windows filename contains ASCII control character".into(),
            ));
        }
        if WINDOWS_FORBIDDEN_CHARS.contains(&ch) {
            return Err(CrodefError::InvalidInput(format!(
                "Windows filename contains forbidden character '{ch}'"
            )));
        }
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(CrodefError::InvalidInput(format!(
            "Windows filename '{name}' cannot end with a space or period"
        )));
    }

    let base_stem = name.split('.').next().unwrap_or(name).trim_end();
    if is_windows_reserved_stem(base_stem) {
        return Err(CrodefError::InvalidInput(format!(
            "Windows filename '{name}' uses reserved device name '{base_stem}'"
        )));
    }

    Ok(())
}

/// Returns `true` if `name` is a valid Windows filename or directory component.
pub fn is_valid_windows_component(name: &str) -> bool {
    validate_windows_component(name).is_ok()
}

/// Validates every component of a relative path (separated by `/` or `\`) for Windows safety.
pub fn validate_windows_rel_path(rel_path: &str) -> Result<()> {
    if rel_path.is_empty() {
        return Err(CrodefError::InvalidInput(
            "Windows relative path must not be empty".into(),
        ));
    }
    for seg in rel_path.split(['/', '\\']) {
        validate_windows_component(seg)?;
    }
    Ok(())
}

/// Sanitizes an arbitrary filename or folder name into a valid Windows-safe component.
///
/// - Replaces control chars (`0x00..=0x1F`) and `< > : " / \ | ? *` with `_`.
/// - Trims trailing spaces and periods (replacing/falling back to `"_"` if empty).
/// - Prefixes `_` when the base stem matches a Windows reserved device name (`CON`, `NUL`, etc.).
/// - Truncates safely to at most 255 UTF-16 code units.
pub fn sanitize_windows_component(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if (ch as u32) <= 0x1F || WINDOWS_FORBIDDEN_CHARS.contains(&ch) {
            out.push('_');
        } else {
            out.push(ch);
        }
    }

    while out.ends_with(' ') || out.ends_with('.') {
        out.pop();
    }

    if out.is_empty() || out == "." || out == ".." {
        return "unnamed".to_owned();
    }

    let stem = out.split('.').next().unwrap_or(&out).trim_end();
    if is_windows_reserved_stem(stem) {
        out.insert(0, '_');
    }

    // Ensure <= 255 UTF-16 code units while not ending in '.' or ' '.
    if out.encode_utf16().count() > 255 {
        let mut truncated = String::new();
        let mut utf16_len = 0usize;
        for ch in out.chars() {
            let need = ch.len_utf16();
            if utf16_len + need > 255 {
                break;
            }
            truncated.push(ch);
            utf16_len += need;
        }
        while truncated.ends_with(' ') || truncated.ends_with('.') {
            truncated.pop();
        }
        if truncated.is_empty() {
            return "unnamed".to_owned();
        }
        return truncated;
    }

    out
}

/// Sanitizes a peer or share display name for use as a cross-OS mount directory name
/// (e.g., `~/Crodef/<DeviceName>` on Linux or `\\crodef\<DeviceName>` on Windows).
pub fn sanitize_mount_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "device".to_owned();
    }
    let sanitized = sanitize_windows_component(trimmed);
    if sanitized == "unnamed" {
        "device".to_owned()
    } else {
        sanitized
    }
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    WINDOWS_RESERVED_NAMES.contains(&upper.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_path_normalization_and_traversal_blocking() {
        assert_eq!(normalize_virtual_path("").unwrap(), VirtualPath::Root);
        assert_eq!(normalize_virtual_path("/").unwrap(), VirtualPath::Root);
        assert_eq!(normalize_virtual_path("///./").unwrap(), VirtualPath::Root);

        assert_eq!(
            normalize_virtual_path("/Docs").unwrap(),
            VirtualPath::Share {
                share_name: "Docs".into(),
                rel_path: PathBuf::new(),
            }
        );
        let parsed = normalize_virtual_path("/Docs/sub/file.txt").unwrap();
        assert_eq!(
            parsed,
            VirtualPath::Share {
                share_name: "Docs".into(),
                rel_path: PathBuf::from("sub/file.txt"),
            }
        );
        if let VirtualPath::Share { rel_path, .. } = parsed {
            assert_eq!(rel_path.to_str(), Some("sub/file.txt"));
            assert_eq!(
                validate_relative_path(&rel_path).unwrap(),
                vec!["sub".to_string(), "file.txt".to_string()]
            );
        }

        // Traversal, NUL, and backslashes must all be blocked.
        for bad in [
            "../../etc/passwd",
            "/Docs/../../etc/passwd",
            "/../secret",
            "/Docs/sub/..",
            "/Docs/file\0.txt",
            "/Docs\\file.txt",
        ] {
            assert!(
                normalize_virtual_path(bad).is_err(),
                "expected rejection for virtual path: {bad}"
            );
        }
    }

    #[test]
    fn windows_filename_validation_and_sanitization() {
        assert!(validate_windows_component("hello world.txt").is_ok());
        assert!(validate_windows_component("archive.tar.gz").is_ok());

        // Reserved names (case-insensitive, with or without extension)
        for reserved in [
            "CON", "con", "Prn", "AUX", "nul", "CON.txt", "nul.tar.gz", "COM1", "com9.bin",
            "LPT1", "lpt9.log", "CON .txt",
        ] {
            assert!(
                !is_valid_windows_component(reserved),
                "expected reserved rejection: {reserved}"
            );
            let sanitized = sanitize_windows_component(reserved);
            assert!(
                is_valid_windows_component(&sanitized),
                "sanitized '{sanitized}' from '{reserved}' must be valid"
            );
        }

        // Forbidden characters & control bytes
        for bad in [
            "a:b",
            "a*b",
            "a?b",
            "a\"b",
            "a<b",
            "a>b",
            "a|b",
            "a/b",
            "a\\b",
            "bad\0name",
            "ctrl\x07",
            "trail.",
            "trail ",
            "   ",
            ".",
            "..",
            "",
        ] {
            assert!(
                !is_valid_windows_component(bad),
                "expected invalid rejection: {bad:?}"
            );
            let sanitized = sanitize_windows_component(bad);
            assert!(
                is_valid_windows_component(&sanitized),
                "sanitized '{sanitized}' from {bad:?} must be valid"
            );
        }

        assert_eq!(sanitize_windows_component("CON"), "_CON");
        assert_eq!(sanitize_windows_component("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_windows_component("a:b*c?"), "a_b_c_");
        assert_eq!(sanitize_windows_component("report. "), "report");
        assert_eq!(sanitize_mount_name("  My:Phone? "), "My_Phone_");
        assert_eq!(sanitize_mount_name("   "), "device");
    }
}
