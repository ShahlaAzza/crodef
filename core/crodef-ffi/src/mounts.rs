#[cfg(any(
    target_os = "windows",
    not(any(target_os = "linux", target_os = "windows", target_os = "android"))
))]
use crodef_types::CrodefError;
use crodef_types::{RemoteFsClient, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MountOptionsInput {
    #[serde(default)]
    pub mountpoint: Option<String>,
    #[serde(default)]
    pub fs_name: Option<String>,
    #[serde(default)]
    pub drive_letter: Option<String>,
    #[serde(default)]
    pub volume_prefix: Option<String>,
    #[serde(default)]
    pub webdav_port: Option<u16>,
    #[serde(default)]
    pub webdav_auth_required: Option<bool>,
    #[serde(default)]
    pub webdav_password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebDavHubInfo {
    pub active: bool,
    pub url: String,
    pub port: u16,
    pub auth_required: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub mounted_devices: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MountInfo {
    pub device_id: String,
    pub device_name: String,
    pub location: String,
    pub mounted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_letter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_password: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesktopEnvStatus {
    pub os: String,
    pub fuse_supported: bool,
    pub dev_fuse_available: bool,
    pub fusermount3_available: bool,
    pub fusermount3_path: Option<String>,
    pub winfsp_supported: bool,
    pub winfsp_installed: bool,
    pub winfsp_version: Option<String>,
    pub firewall_rule_command: String,
}

pub enum ActiveMount {
    #[cfg(target_os = "linux")]
    Linux {
        device_name: String,
        mount: crodef_linux_fuse::LinuxFuseMount,
    },
    #[cfg(target_os = "windows")]
    Windows {
        device_name: String,
        mount: crodef_win_winfsp::WinFspMountHandle,
    },
    #[cfg(target_os = "android")]
    AndroidWebDavHub {
        device_name: String,
        peer_url: String,
    },
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    #[allow(dead_code)]
    Unsupported {
        device_name: String,
        location: String,
    },
}

pub fn webdav_mount_info(
    device_id: &str,
    device_name: &str,
    mount: &crodef_webdav::WebDavMountHandle,
) -> MountInfo {
    MountInfo {
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        location: mount.url().to_string(),
        mounted: mount.is_mounted(),
        drive_letter: None,
        mount_kind: Some("android_webdav".to_string()),
        webdav_url: Some(mount.url().to_string()),
        webdav_username: mount.username().map(ToOwned::to_owned),
        webdav_password: mount.password().map(ToOwned::to_owned),
    }
}

#[cfg(target_os = "android")]
pub fn webdav_hub_mount_info(
    device_id: &str,
    device_name: &str,
    peer_url: &str,
    username: Option<String>,
    password: Option<String>,
    mounted: bool,
) -> MountInfo {
    MountInfo {
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        location: peer_url.to_string(),
        mounted,
        drive_letter: None,
        mount_kind: Some("android_webdav".to_string()),
        webdav_url: Some(peer_url.to_string()),
        webdav_username: username,
        webdav_password: password,
    }
}

impl ActiveMount {
    pub fn info(&self, device_id: &str) -> MountInfo {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux { device_name, mount } => MountInfo {
                device_id: device_id.to_string(),
                device_name: device_name.clone(),
                location: mount.mountpoint().display().to_string(),
                mounted: mount.is_mounted(),
                drive_letter: None,
                mount_kind: Some("fuse3".to_string()),
                webdav_url: None,
                webdav_username: None,
                webdav_password: None,
            },
            #[cfg(target_os = "windows")]
            Self::Windows { device_name, mount } => MountInfo {
                device_id: device_id.to_string(),
                device_name: device_name.clone(),
                location: mount.unc_path().to_string(),
                mounted: mount.is_mounted(),
                drive_letter: mount.drive_letter().map(|c| format!("{c}:")),
                mount_kind: Some("winfsp".to_string()),
                webdav_url: None,
                webdav_username: None,
                webdav_password: None,
            },
            #[cfg(target_os = "android")]
            Self::AndroidWebDavHub {
                device_name,
                peer_url,
            } => webdav_hub_mount_info(device_id, device_name, peer_url, None, None, true),
            #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
            Self::Unsupported {
                device_name,
                location,
            } => MountInfo {
                device_id: device_id.to_string(),
                device_name: device_name.clone(),
                location: location.clone(),
                mounted: false,
                drive_letter: None,
                mount_kind: None,
                webdav_url: None,
                webdav_username: None,
                webdav_password: None,
            },
        }
    }

    pub async fn unmount(self) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux { mount, .. } => mount.unmount().await,
            #[cfg(target_os = "windows")]
            Self::Windows { mount, .. } => mount.unmount(),
            #[cfg(target_os = "android")]
            Self::AndroidWebDavHub { .. } => Ok(()),
            #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
            Self::Unsupported { .. } => Ok(()),
        }
    }
}

pub async fn mount_peer_webdav(
    client: Arc<dyn RemoteFsClient>,
    device_name: &str,
    opts: MountOptionsInput,
) -> Result<crodef_webdav::WebDavMountHandle> {
    let webdav_opts = crodef_webdav::WebDavMountOptions {
        port: opts.webdav_port,
        auth_required: opts.webdav_auth_required.unwrap_or(true),
        password: opts.webdav_password,
    };
    crodef_webdav::mount_webdav(client, device_name, webdav_opts).await
}

#[cfg(not(target_os = "android"))]
pub async fn mount_peer(
    client: Arc<dyn RemoteFsClient>,
    device_name: &str,
    opts: MountOptionsInput,
) -> Result<ActiveMount> {
    #[cfg(target_os = "linux")]
    {
        let mountpoint = match opts.mountpoint {
            Some(ref raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
            _ => crodef_linux_fuse::default_device_mountpoint(device_name),
        };
        let fs_name = opts.fs_name.or_else(|| {
            Some(format!(
                "crodef-{}",
                crodef_linux_fuse::sanitize_device_mount_name(device_name)
            ))
        });
        let mount = crodef_linux_fuse::mount_remote_fs(client, mountpoint, fs_name).await?;
        Ok(ActiveMount::Linux {
            device_name: device_name.to_string(),
            mount,
        })
    }

    #[cfg(target_os = "windows")]
    {
        let mut win_opts = crodef_win_winfsp::WinFspMountOptions::for_device(device_name);
        if let Some(ref prefix) = opts.volume_prefix {
            if !prefix.trim().is_empty() {
                win_opts = win_opts.with_volume_prefix(prefix.trim())?;
            }
        }
        if let Some(ref raw_drive) = opts.drive_letter {
            let trimmed = raw_drive.trim().trim_end_matches(':');
            if !trimmed.is_empty() {
                let mut chars = trimmed.chars();
                let ch = chars.next().ok_or_else(|| {
                    CrodefError::InvalidInput("drive_letter must be a single letter A..=Z".into())
                })?;
                if chars.next().is_some() {
                    return Err(CrodefError::InvalidInput(format!(
                        "invalid Windows drive_letter '{raw_drive}'; expected e.g. 'Z' or 'Z:'"
                    )));
                }
                win_opts = win_opts.with_drive_letter(ch)?;
            }
        }
        let mount = crodef_win_winfsp::mount_network_drive(client, win_opts).await?;
        Ok(ActiveMount::Windows {
            device_name: device_name.to_string(),
            mount,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    {
        let _ = (client, device_name, opts);
        Err(CrodefError::Unsupported(
            "Desktop FUSE/WinFsp mount is not supported on this OS target".into(),
        ))
    }
}

pub fn query_desktop_env_status() -> DesktopEnvStatus {
    let fuse = crodef_linux_fuse::check_linux_fuse_environment();
    let win = crodef_win_winfsp::check_windows_environment();
    DesktopEnvStatus {
        os: std::env::consts::OS.to_string(),
        fuse_supported: fuse.supported_os,
        dev_fuse_available: fuse.dev_fuse_available,
        fusermount3_available: fuse.fusermount3_available,
        fusermount3_path: fuse.fusermount3_path.map(|p| p.display().to_string()),
        winfsp_supported: cfg!(target_os = "windows"),
        winfsp_installed: win.winfsp_installed,
        winfsp_version: win.winfsp_version,
        firewall_rule_command: win.firewall_rule_command,
    }
}
