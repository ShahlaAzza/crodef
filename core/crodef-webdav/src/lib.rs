//! Loopback HTTP/1.1 WebDAV server bridging [`crodef_types::RemoteFsClient`] sessions.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};

use crodef_types::{CrodefError, RemoteFsClient, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

mod auth;
mod dav;
mod http;
mod hub;
mod path;
mod xml;

use crate::auth::WebDavAuth;
use crate::dav::{LockManager, ServerState, handle_connection};

pub use crate::auth::generate_webdav_password;
pub use crate::hub::{
    DEFAULT_WEBDAV_HUB_PORT, HubRouterFs, WebDavHub, WebDavHubOptions, WebDavPeerMount,
    start_webdav_hub,
};

/// Configuration options for mounting a remote Crodef peer as a local HTTP/1.1 WebDAV server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavMountOptions {
    /// Optional preferred loopback TCP port (`127.0.0.1:<port>`).
    ///
    /// When `None` or `Some(0)`, an ephemeral loopback port (`127.0.0.1:0`) is selected.
    /// If a requested non-zero port is busy, mounting falls back to `127.0.0.1:0`.
    pub port: Option<u16>,
    /// Whether HTTP Basic Authentication (`crodef` + password) is enforced on
    /// every request (`401 Unauthorized` on missing/invalid credentials). Defaults to `true`.
    pub auth_required: bool,
    /// Optional supplied HTTP Basic password used when `auth_required` is `true`.
    ///
    /// When `None`, a 16-character URL-safe alphanumeric CSPRNG password is generated.
    pub password: Option<String>,
}

impl Default for WebDavMountOptions {
    fn default() -> Self {
        Self {
            port: None,
            auth_required: true,
            password: None,
        }
    }
}

/// Active loopback WebDAV mount handle.
///
/// Call [`WebDavMountHandle::unmount`] for clean asynchronous shutdown and socket closure, or drop
/// the handle to trigger immediate shutdown signaling.
pub struct WebDavMountHandle {
    url: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    mounted: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    server_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for WebDavMountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavMountHandle")
            .field("url", &self.url)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("mounted", &self.is_mounted())
            .finish()
    }
}

impl WebDavMountHandle {
    /// Returns the base loopback WebDAV URL (e.g. `http://127.0.0.1:12345/`).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the bound loopback TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the HTTP Basic username (`Some("crodef")`) when `auth_required` is `true`.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// Returns the active 16-character / supplied password when `auth_required` is `true`.
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    /// Returns `true` while the loopback WebDAV listener is actively mounted and serving.
    pub fn is_mounted(&self) -> bool {
        self.mounted.load(Ordering::Acquire)
    }

    /// Cleanly stops the WebDAV server, closes the listener socket, and awaits connection cleanup.
    pub async fn unmount(mut self) -> Result<()> {
        self.mounted.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
        Ok(())
    }
}

impl Drop for WebDavMountHandle {
    fn drop(&mut self) {
        self.mounted.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(task) = self.server_task.take() {
            drop(task);
        }
    }
}

/// Starts a pure-Tokio loopback HTTP/1.1 + RFC 4918 WebDAV server exposing `client`.
///
/// Strictly binds to `127.0.0.1:<port>` (never `0.0.0.0`).
pub async fn mount_webdav(
    client: Arc<dyn RemoteFsClient>,
    device_name: &str,
    opts: WebDavMountOptions,
) -> Result<WebDavMountHandle> {
    let listener = bind_loopback(opts.port).await?;
    let local_addr = listener.local_addr().map_err(|e| {
        CrodefError::from_io_classified(e, "query local address of WebDAV listener")
    })?;
    if !local_addr.ip().is_loopback() {
        return Err(CrodefError::PermissionDenied(
            "WebDAV listener must bind strictly to 127.0.0.1".into(),
        ));
    }

    let port = local_addr.port();
    let url = format!("http://127.0.0.1:{port}/");
    let auth = WebDavAuth::with_password(opts.auth_required, opts.password);
    let username = auth.username().map(ToOwned::to_owned);
    let password = auth.password().map(ToOwned::to_owned);

    let display_device = if device_name.trim().is_empty() {
        "Crodef".to_string()
    } else {
        device_name.trim().to_string()
    };

    let state = Arc::new(ServerState {
        client,
        device_name: display_device,
        port,
        auth: Arc::new(StdRwLock::new(auth)),
        locks: Arc::new(LockManager::default()),
        is_hub: false,
    });

    let mounted = Arc::new(AtomicBool::new(true));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task_mounted = mounted.clone();

    let server_task = tokio::spawn(async move {
        run_accept_loop(listener, state, shutdown_rx, task_mounted).await;
    });

    debug!(url = %url, auth_required = opts.auth_required, "started loopback WebDAV server");

    Ok(WebDavMountHandle {
        url,
        port,
        username,
        password,
        mounted,
        shutdown_tx,
        server_task: Some(server_task),
    })
}

pub(crate) async fn bind_loopback(requested_port: Option<u16>) -> Result<TcpListener> {
    let ephemeral = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    match requested_port {
        Some(port) if port > 0 => {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            match TcpListener::bind(addr).await {
                Ok(listener) => Ok(listener),
                Err(err) => {
                    warn!(
                        port,
                        error = %err,
                        "requested WebDAV loopback port busy; falling back to 127.0.0.1:0"
                    );
                    TcpListener::bind(ephemeral).await.map_err(|e| {
                        CrodefError::from_io_classified(e, "bind loopback WebDAV 127.0.0.1:0")
                    })
                }
            }
        }
        _ => TcpListener::bind(ephemeral).await.map_err(|e| {
            CrodefError::from_io_classified(e, "bind loopback WebDAV 127.0.0.1:0")
        }),
    }
}

pub(crate) async fn run_accept_loop(
    listener: TcpListener,
    state: Arc<ServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
    mounted: Arc<AtomicBool>,
) {
    let mut conns = JoinSet::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        while conns.try_join_next().is_some() {}
                        let st = state.clone();
                        let rx = shutdown_rx.clone();
                        conns.spawn(async move {
                            handle_connection(stream, st, rx).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "WebDAV accept error; shutting down listener");
                        break;
                    }
                }
            }
        }
    }

    drop(listener);
    mounted.store(false, Ordering::SeqCst);
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_defaults_to_ephemeral_port_and_auth_required() {
        let opts = WebDavMountOptions::default();
        assert_eq!(opts.port, None);
        assert!(opts.auth_required);
        assert_eq!(opts.password, None);
    }

    #[test]
    fn mount_handle_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<WebDavMountHandle>();
    }
}
