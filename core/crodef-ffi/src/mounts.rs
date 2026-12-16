#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use crodef_types::CrodefError;
#[cfg(target_os = "windows")]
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
}

#[derive(Debug, Clone, Serialize)]
pub struct MountInfo {
    pub device_id: String,
    pub device_name: String,
    pub location: String,
    pub mounted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_letter: Option<String>,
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
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    #[allow(dead_code)]
    Unsupported {
        device_name: String,
        location: String,
    },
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
            },
            #[cfg(target_os = "windows")]
            Self::Windows { device_name, mount } => MountInfo {
                device_id: device_id.to_string(),
                device_name: device_name.clone(),
                location: mount.unc_path().to_string(),
                mounted: mount.is_mounted(),
                drive_letter: mount.drive_letter().map(|c| format!("{c}:")),
            },
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            Self::Unsupported {
                device_name,
                location,
            } => MountInfo {
                device_id: device_id.to_string(),
                device_name: device_name.clone(),
                location: location.clone(),
                mounted: false,
                drive_letter: None,
            },
        }
    }

    pub async fn unmount(self) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux { mount, .. } => mount.unmount().await,
            #[cfg(target_os = "windows")]
            Self::Windows { mount, .. } => mount.unmount(),
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            Self::Unsupported { .. } => Ok(()),
        }
    }
}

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

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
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
