//! Cross-platform WinFsp network drive mount API (`mount_network_drive` & `WinFspMountHandle`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crodef_types::{RemoteFsClient, Result};

use crate::env::WinFspMountOptions;

#[cfg(not(windows))]
use crodef_types::CrodefError;

#[cfg(windows)]
use std::sync::Mutex;

#[cfg(windows)]
use crate::winfsp_fs::{CrodefWinFspContext, mount_windows_drive};

/// Active WinFsp network mount handle exposing lifecycle and path accessors.
pub struct WinFspMountHandle {
    unc_path: String,
    drive_letter: Option<char>,
    mounted: AtomicBool,
    #[cfg(windows)]
    host: Mutex<Option<winfsp::host::FileSystemHost<CrodefWinFspContext>>>,
}

impl std::fmt::Debug for WinFspMountHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinFspMountHandle")
            .field("unc_path", &self.unc_path)
            .field("drive_letter", &self.drive_letter)
            .field("mounted", &self.is_mounted())
            .finish()
    }
}

impl WinFspMountHandle {
    /// Returns the mounted UNC network path (`\\crodef\<SanitizedDeviceName>`).
    pub fn unc_path(&self) -> &str {
        &self.unc_path
    }

    /// Returns the optional bound Windows drive letter (`A..=Z`), if configured.
    pub fn drive_letter(&self) -> Option<char> {
        self.drive_letter
    }

    /// Returns `true` if this handle currently represents an active mount.
    pub fn is_mounted(&self) -> bool {
        self.mounted.load(Ordering::Acquire)
    }

    /// Cleanly unmounts the WinFsp network drive and stops the dispatcher.
    pub fn unmount(self) -> Result<()> {
        self.unmount_inner();
        Ok(())
    }

    fn unmount_inner(&self) {
        if !self.mounted.swap(false, Ordering::AcqRel) {
            return;
        }
        #[cfg(windows)]
        {
            if let Ok(mut guard) = self.host.lock() {
                if let Some(mut host) = guard.take() {
                    host.unmount();
                    host.stop();
                }
            }
        }
    }
}

impl Drop for WinFspMountHandle {
    fn drop(&mut self) {
        self.unmount_inner();
    }
}

/// Mounts a remote Crodef peer (`RemoteFsClient`) as a Windows WinFsp network drive at
/// `\\crodef\<SanitizedDeviceName>` (and optionally an explicit drive letter `A..=Z`).
///
/// On non-Windows platforms (`#[cfg(not(windows))]`), validates `options` and cleanly returns
/// [`CrodefError::Unsupported`].
pub async fn mount_network_drive(
    client: Arc<dyn RemoteFsClient>,
    options: WinFspMountOptions,
) -> Result<WinFspMountHandle> {
    options.validate()?;

    #[cfg(not(windows))]
    {
        let _ = client;
        tracing::debug!(
            unc = %options.volume_prefix,
            "mount_network_drive called on non-Windows platform; returning Unsupported"
        );
        Err(CrodefError::Unsupported(
            "WinFsp network drive mounting is only supported on Windows".into(),
        ))
    }

    #[cfg(windows)]
    {
        let unc_path = options.unc_path()?;
        let drive_letter = options.drive_letter.map(|c| c.to_ascii_uppercase());
        let host = mount_windows_drive(client, options).await?;
        Ok(WinFspMountHandle {
            unc_path,
            drive_letter,
            mounted: AtomicBool::new(true),
            host: Mutex::new(Some(host)),
        })
    }
}
