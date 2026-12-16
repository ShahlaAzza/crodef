use crodef_types::{CrodefError, Result};
use serde::Serialize;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Serialize)]
struct OkEnvelope<T: Serialize> {
    ok: bool,
    data: T,
}

#[derive(Serialize)]
struct ErrEnvelope<'a> {
    ok: bool,
    error: ErrDetail<'a>,
}

#[derive(Serialize)]
struct ErrDetail<'a> {
    code: &'a str,
    message: &'a str,
}

/// Maps a [`CrodefError`] to a stable machine-readable error code string.
pub fn error_code(err: &CrodefError) -> &'static str {
    match err {
        CrodefError::NotFound(_) => "ENOENT",
        CrodefError::PermissionDenied(_) => "EACCES",
        CrodefError::PathTraversal(_) => "PathTraversal",
        CrodefError::SymlinkEscape(_) => "SymlinkEscape",
        CrodefError::AlreadyExists(_) => "EEXIST",
        CrodefError::NotADirectory(_) => "ENOTDIR",
        CrodefError::IsADirectory(_) => "EISDIR",
        CrodefError::DirectoryNotEmpty(_) => "ENOTEMPTY",
        CrodefError::InvalidInput(_) | CrodefError::Serialization(_) => "EINVAL",
        CrodefError::Timeout(_) => "ETIMEDOUT",
        CrodefError::Disconnected(_) => "ECONNRESET",
        CrodefError::Unsupported(_) => "ENOSYS",
        CrodefError::UntrustedPeer(_) => "UntrustedPeer",
        CrodefError::HostKeyMismatch { .. } => "HostKeyMismatch",
        CrodefError::PairingExpired => "PairingExpired",
        CrodefError::PairingRejected(_) => "PairingRejected",
        CrodefError::Crypto(_) => "Crypto",
        CrodefError::Network(_) => "Network",
        CrodefError::Protocol(_) => "Protocol",
        CrodefError::Backend(_) => "Backend",
        CrodefError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound => "ENOENT",
            std::io::ErrorKind::PermissionDenied => "EACCES",
            std::io::ErrorKind::AlreadyExists => "EEXIST",
            std::io::ErrorKind::NotADirectory => "ENOTDIR",
            std::io::ErrorKind::IsADirectory => "EISDIR",
            std::io::ErrorKind::DirectoryNotEmpty => "ENOTEMPTY",
            std::io::ErrorKind::InvalidInput => "EINVAL",
            std::io::ErrorKind::TimedOut => "ETIMEDOUT",
            std::io::ErrorKind::ConnectionReset => "ECONNRESET",
            std::io::ErrorKind::Unsupported => "ENOSYS",
            _ => "EIO",
        },
    }
}

/// Formats a success JSON envelope `{"ok":true,"data":...}`.
pub fn ok_json<T: Serialize>(data: T) -> String {
    serde_json::to_string(&OkEnvelope { ok: true, data }).unwrap_or_else(|e| {
        err_json("EIO", format!("failed to serialize FFI response: {e}"))
    })
}

/// Formats a failure JSON envelope `{"ok":false,"error":{"code":...,"message":...}}`.
pub fn err_json(code: &str, message: impl AsRef<str>) -> String {
    serde_json::to_string(&ErrEnvelope {
        ok: false,
        error: ErrDetail {
            code,
            message: message.as_ref(),
        },
    })
    .unwrap_or_else(|_| {
        "{\"ok\":false,\"error\":{\"code\":\"EIO\",\"message\":\"JSON serialization failed\"}}"
            .to_string()
    })
}

/// Formats a [`CrodefError`] into the standard JSON error envelope.
pub fn crodef_err_json(err: &CrodefError) -> String {
    err_json(error_code(err), err.to_string())
}

/// Formats a `Result<T>` into the standard JSON envelope.
pub fn result_to_json<T: Serialize>(res: Result<T>) -> String {
    match res {
        Ok(data) => ok_json(data),
        Err(err) => crodef_err_json(&err),
    }
}

/// Converts a Rust `String` into a heap-allocated C string owned by the caller
/// (to be freed with `crodef_string_free`). Strips interior NUL bytes defensively.
pub fn into_c_string(mut s: String) -> *mut c_char {
    if s.as_bytes().contains(&0) {
        s = s.replace('\0', "");
    }
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => CString::new(
            "{\"ok\":false,\"error\":{\"code\":\"EIO\",\"message\":\"CString encoding failed\"}}",
        )
        .expect("static CString is valid")
        .into_raw(),
    }
}

/// Runs an FFI closure safely, catching panics and returning a JSON envelope `char*`.
pub fn catch_ffi_json<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> Result<String>,
{
    let out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(json)) => json,
        Ok(Err(err)) => crodef_err_json(&err),
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic inside crodef-ffi".to_string()
            };
            err_json("PANIC", msg)
        }
    };
    into_c_string(out)
}

/// Safely reads a required non-null UTF-8 C string pointer.
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated C string.
pub unsafe fn c_str_required(ptr: *const c_char, param: &str) -> Result<String> {
    if ptr.is_null() {
        return Err(CrodefError::InvalidInput(format!(
            "FFI argument '{param}' must not be null"
        )));
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map(ToOwned::to_owned)
        .map_err(|e| CrodefError::InvalidInput(format!("FFI argument '{param}' is invalid UTF-8: {e}")))
}

/// Safely reads an optional UTF-8 C string pointer (`NULL` -> `Ok(None)`).
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated C string.
pub unsafe fn c_str_optional(ptr: *const c_char, param: &str) -> Result<Option<String>> {
    if ptr.is_null() {
        return Ok(None);
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|e| CrodefError::InvalidInput(format!("FFI argument '{param}' is invalid UTF-8: {e}")))
}

/// Maps a Kotlin/SAF JSON error code back into the most accurate [`CrodefError`].
pub fn code_to_crodef_error(code: &str, message: String) -> CrodefError {
    match code {
        "ENOENT" => CrodefError::NotFound(message),
        "EACCES" | "EPERM" => CrodefError::PermissionDenied(message),
        "EEXIST" => CrodefError::AlreadyExists(message),
        "ENOTDIR" => CrodefError::NotADirectory(message),
        "EISDIR" => CrodefError::IsADirectory(message),
        "ENOTEMPTY" => CrodefError::DirectoryNotEmpty(message),
        "EINVAL" => CrodefError::InvalidInput(message),
        "ETIMEDOUT" => CrodefError::Timeout(message),
        "ECONNRESET" => CrodefError::Disconnected(message),
        "ENOSYS" => CrodefError::Unsupported(message),
        "UntrustedPeer" => CrodefError::UntrustedPeer(message),
        "SymlinkEscape" => CrodefError::SymlinkEscape(message),
        "PathTraversal" => CrodefError::PathTraversal(message),
        _ => CrodefError::Backend(message),
    }
}
