//! Windows environment detection, WinFsp mount options, and Private-profile firewall rule helpers.

use crodef_types::{CrodefError, Result};
use crodef_vfs::{sanitize_mount_name, validate_windows_component};
use serde::{Deserialize, Serialize};

/// Default Crodef SSH2/SFTP + `crodef-ctrl` TCP port.
pub const DEFAULT_SFTP_PORT: u16 = 22440;

/// Default Crodef ephemeral pairing TCP port.
pub const DEFAULT_PAIRING_PORT: u16 = 22441;

/// Maximum UTF-16 code units allowed in `FSP_FSCTL_VOLUME_PARAMS.Prefix` (excluding NUL terminator).
pub const MAX_WINFSP_PREFIX_UTF16: usize = 191;

/// Fixed UNC server segment used for Crodef WinFsp network drives (`\\crodef\<SanitizedDeviceName>`).
pub const CRODEF_UNC_SERVER: &str = "crodef";

/// Mount configuration for exposing a trusted Crodef peer on Windows via WinFsp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinFspMountOptions {
    /// Sanitized share/device segment (e.g. `My_Phone`).
    pub share_name: String,
    /// Optional Windows drive letter (`A..=Z`), e.g. `Some('Z')`.
    pub drive_letter: Option<char>,
    /// UNC network prefix (`\\crodef\<SanitizedDeviceName>`).
    pub volume_prefix: String,
}

impl Default for WinFspMountOptions {
    fn default() -> Self {
        Self::for_device(CRODEF_UNC_SERVER)
    }
}

impl WinFspMountOptions {
    /// Creates default mount options for a peer `device_name`, setting `volume_prefix` to
    /// `\\crodef\<SanitizedDeviceName>` with no forced drive letter.
    pub fn for_device(device_name: &str) -> Self {
        let sanitized = sanitize_unc_device_segment(device_name);
        let volume_prefix = format!(r"\\{CRODEF_UNC_SERVER}\{sanitized}");
        Self {
            share_name: sanitized,
            drive_letter: None,
            volume_prefix,
        }
    }

    /// Alias for [`WinFspMountOptions::for_device`].
    pub fn new(device_name: &str) -> Self {
        Self::for_device(device_name)
    }

    /// Assigns and validates an optional Windows drive letter (`A..=Z`, case-insensitive).
    pub fn with_drive_letter(mut self, letter: char) -> Result<Self> {
        let upper = validate_drive_letter(letter)?;
        self.drive_letter = Some(upper);
        Ok(self)
    }

    /// Assigns or clears an optional Windows drive letter (`A..=Z`, case-insensitive).
    pub fn with_optional_drive_letter(mut self, letter: Option<char>) -> Result<Self> {
        self.drive_letter = match letter {
            Some(c) => Some(validate_drive_letter(c)?),
            None => None,
        };
        Ok(self)
    }

    /// Sets and validates an explicit UNC volume prefix (`\\server\share` or `\server\share`),
    /// normalizing it to `\\server\share` and updating `share_name`.
    pub fn with_volume_prefix(mut self, prefix: impl Into<String>) -> Result<Self> {
        let raw = prefix.into();
        let (server, share) = parse_unc_prefix(&raw)?;
        self.share_name = share.clone();
        self.volume_prefix = format!(r"\\{server}\{share}");
        Ok(self)
    }

    /// Validates `share_name`, `drive_letter`, and `volume_prefix`.
    pub fn validate(&self) -> Result<()> {
        validate_windows_component(&self.share_name)?;
        if let Some(letter) = self.drive_letter {
            let _ = validate_drive_letter(letter)?;
        }
        let _ = parse_unc_prefix(&self.volume_prefix)?;
        Ok(())
    }

    /// Returns the normalized Windows Explorer UNC path (`\\server\share`, e.g. `\\crodef\MyPhone`).
    pub fn unc_path(&self) -> Result<String> {
        let (server, share) = parse_unc_prefix(&self.volume_prefix)?;
        Ok(format!(r"\\{server}\{share}"))
    }

    /// Returns the single-leading-backslash prefix expected by WinFsp `FSP_FSCTL_VOLUME_PARAMS.Prefix`
    /// (`\server\share`, e.g. `\crodef\MyPhone`).
    pub fn kernel_volume_prefix(&self) -> Result<String> {
        let (server, share) = parse_unc_prefix(&self.volume_prefix)?;
        Ok(format!(r"\{server}\{share}"))
    }
}

/// Validates a Windows drive letter (`A..=Z`, accepting lowercase `a..=z` and returning uppercase).
pub fn validate_drive_letter(letter: char) -> Result<char> {
    if !letter.is_ascii_alphabetic() {
        return Err(CrodefError::InvalidInput(format!(
            "Windows drive letter must be A..=Z, got '{letter}'"
        )));
    }
    Ok(letter.to_ascii_uppercase())
}

fn sanitize_unc_device_segment(device_name: &str) -> String {
    let mut sanitized = sanitize_mount_name(device_name);
    // Reserve space for `\crodef\` (8 UTF-16 units) inside WinFsp's 191-unit `Prefix` field.
    let prefix_overhead = 2 + CRODEF_UNC_SERVER.encode_utf16().count();
    let max_share_units = MAX_WINFSP_PREFIX_UTF16.saturating_sub(prefix_overhead);
    if sanitized.encode_utf16().count() > max_share_units {
        let mut truncated = String::new();
        let mut units = 0usize;
        for ch in sanitized.chars() {
            let need = ch.len_utf16();
            if units + need > max_share_units {
                break;
            }
            truncated.push(ch);
            units += need;
        }
        while truncated.ends_with(' ') || truncated.ends_with('.') {
            truncated.pop();
        }
        sanitized = if truncated.is_empty() || truncated == "." || truncated == ".." {
            "device".to_owned()
        } else {
            truncated
        };
    }
    sanitized
}

fn parse_unc_prefix(raw: &str) -> Result<(String, String)> {
    if raw.is_empty() {
        return Err(CrodefError::InvalidInput(
            "WinFsp volume_prefix must not be empty".into(),
        ));
    }
    if raw.contains('\0') {
        return Err(CrodefError::InvalidInput(
            "WinFsp volume_prefix must not contain NUL bytes".into(),
        ));
    }
    if raw.contains('/') {
        return Err(CrodefError::InvalidInput(
            "WinFsp volume_prefix must use backslashes ('\\'), not '/'".into(),
        ));
    }

    let stripped = if let Some(rest) = raw.strip_prefix(r"\\") {
        rest
    } else if let Some(rest) = raw.strip_prefix('\\') {
        rest
    } else {
        return Err(CrodefError::InvalidInput(format!(
            "WinFsp volume_prefix must start with '\\\\' or '\\': {raw}"
        )));
    };

    let mut parts = stripped.split('\\');
    let server = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    if server.is_empty() || share.is_empty() || parts.next().is_some() {
        return Err(CrodefError::InvalidInput(format!(
            "WinFsp volume_prefix must have exact form '\\\\server\\share': {raw}"
        )));
    }

    validate_windows_component(server)?;
    validate_windows_component(share)?;

    let kernel_len = 2 + server.encode_utf16().count() + share.encode_utf16().count();
    if kernel_len > MAX_WINFSP_PREFIX_UTF16 {
        return Err(CrodefError::InvalidInput(format!(
            "WinFsp volume_prefix exceeds {MAX_WINFSP_PREFIX_UTF16} UTF-16 code units: {raw}"
        )));
    }

    Ok((server.to_owned(), share.to_owned()))
}

/// Diagnostic snapshot of the host Windows environment for WinFsp and firewall readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsEnvironmentStatus {
    /// Whether WinFsp is installed and loadable on this machine.
    pub winfsp_installed: bool,
    /// Detected WinFsp version string (e.g. `"2.1"`), when available.
    pub winfsp_version: Option<String>,
    /// Elevated PowerShell command that opens the Crodef Private-profile firewall rule.
    pub firewall_rule_command: String,
}

/// Generates an elevated PowerShell `New-NetFirewallRule` command allowing inbound TCP traffic on
/// `port` strictly on the Windows **`Private`** network profile (never `Public` or `Any`).
pub fn private_firewall_rule_powershell(port: u16) -> String {
    format!(
        "New-NetFirewallRule -DisplayName \"Crodef P2P Filesystem (Port {port})\" -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -Profile Private"
    )
}

/// Generates an elevated PowerShell `New-NetFirewallRule` command allowing inbound TCP traffic on
/// multiple `ports` strictly on the Windows **`Private`** network profile.
pub fn private_firewall_rules_powershell(ports: &[u16]) -> String {
    if ports.is_empty() {
        return private_firewall_rule_powershell(DEFAULT_SFTP_PORT);
    }
    if ports.len() == 1 {
        return private_firewall_rule_powershell(ports[0]);
    }
    let port_list = ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "New-NetFirewallRule -DisplayName \"Crodef P2P Filesystem (Private LAN)\" -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port_list} -Profile Private"
    )
}

/// Inspects the host environment for WinFsp availability and builds the recommended Private-profile
/// firewall PowerShell command.
pub fn check_windows_environment() -> WindowsEnvironmentStatus {
    #[cfg(windows)]
    let (winfsp_installed, winfsp_version) = windows_probe::probe_winfsp();
    #[cfg(not(windows))]
    let (winfsp_installed, winfsp_version) = (false, None);

    WindowsEnvironmentStatus {
        winfsp_installed,
        winfsp_version,
        firewall_rule_command: private_firewall_rule_powershell(DEFAULT_SFTP_PORT),
    }
}

/// Ensures the WinFsp runtime DLL is loaded into the current process on Windows, probing the
/// standard WinFsp registry keys (`InstallDir`) when not on `PATH`.
#[cfg(windows)]
pub(crate) fn ensure_winfsp_dll_loaded() -> Result<()> {
    windows_probe::ensure_winfsp_loaded()
}

#[cfg(windows)]
mod windows_probe {
    use crodef_types::{CrodefError, Result};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    const HKEY_LOCAL_MACHINE: *mut c_void = (-2147483646i32 as isize) as *mut c_void;
    const RRF_RT_REG_SZ: u32 = 2;

    static WINFSP_DLL_LOADED: OnceLock<()> = OnceLock::new();

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *mut c_void;
        fn FreeLibrary(lib_module: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: *mut c_void,
            subkey: *const u16,
            value: *const u16,
            flags: u32,
            out_type: *mut u32,
            data: *mut c_void,
            data_size: *mut u32,
        ) -> i32;
    }

    fn to_wide_nul(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn winfsp_dll_name() -> &'static str {
        if cfg!(target_arch = "x86_64") {
            "winfsp-x64.dll"
        } else if cfg!(target_arch = "x86") {
            "winfsp-x86.dll"
        } else if cfg!(target_arch = "aarch64") {
            "winfsp-a64.dll"
        } else {
            "winfsp-x64.dll"
        }
    }

    fn read_registry_install_dir(subkey: &str) -> Option<PathBuf> {
        let subkey_w = to_wide_nul(std::ffi::OsStr::new(subkey));
        let value_w = to_wide_nul(std::ffi::OsStr::new("InstallDir"));
        let mut buf = [0u16; 520];
        let mut byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        if status != 0 {
            return None;
        }
        let u16_len = (byte_len as usize) / std::mem::size_of::<u16>();
        let slice = &buf[..u16_len.min(buf.len())];
        let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let s = String::from_utf16(&slice[..trimmed_len]).ok()?;
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }

    fn candidate_dll_paths() -> Vec<PathBuf> {
        let dll = winfsp_dll_name();
        let mut candidates = Vec::new();
        candidates.push(PathBuf::from(dll));
        for reg_key in [r"SOFTWARE\WOW6432Node\WinFsp", r"SOFTWARE\WinFsp"] {
            if let Some(dir) = read_registry_install_dir(reg_key) {
                candidates.push(dir.join("bin").join(dll));
            }
        }
        for fallback_dir in [r"C:\Program Files (x86)\WinFsp", r"C:\Program Files\WinFsp"] {
            let p = Path::new(fallback_dir).join("bin").join(dll);
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
        candidates
    }

    fn query_fsp_version(module: *mut c_void) -> Option<String> {
        type FspVersionFn = unsafe extern "C" fn(*mut u32) -> i32;
        let proc = unsafe { GetProcAddress(module, b"FspVersion\0".as_ptr()) };
        if proc.is_null() {
            return None;
        }
        let fsp_version: FspVersionFn = unsafe { std::mem::transmute::<*mut c_void, FspVersionFn>(proc) };
        let mut raw_ver: u32 = 0;
        let status = unsafe { fsp_version(&mut raw_ver) };
        if status == 0 && raw_ver != 0 {
            let major = (raw_ver >> 16) & 0xFFFF;
            let minor = raw_ver & 0xFFFF;
            Some(format!("{major}.{minor}"))
        } else {
            None
        }
    }

    pub(crate) fn probe_winfsp() -> (bool, Option<String>) {
        for path in candidate_dll_paths() {
            let wide = to_wide_nul(path.as_os_str());
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !module.is_null() {
                let version = query_fsp_version(module);
                unsafe {
                    let _ = FreeLibrary(module);
                }
                return (true, version);
            }
        }
        (false, None)
    }

    pub(crate) fn ensure_winfsp_loaded() -> Result<()> {
        if WINFSP_DLL_LOADED.get().is_some() {
            return Ok(());
        }
        for path in candidate_dll_paths() {
            let wide = to_wide_nul(path.as_os_str());
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !module.is_null() {
                let _ = WINFSP_DLL_LOADED.set(());
                return Ok(());
            }
        }
        Err(CrodefError::Backend(
            "WinFsp runtime DLL could not be loaded; ensure WinFsp 2.1+ is installed".into(),
        ))
    }
}
