use std::sync::Arc;

use crodef_types::{
    ControlMessage, CrodefError, DeviceId, OsType, PROTOCOL_VERSION, RemoteShareInfo, Result,
    TrustStoreBackend, VfsRouter,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Maximum `crodef-ctrl` frame payload size in bytes (`64 KiB`).
pub const MAX_CTRL_FRAME_BYTES: usize = 64 * 1024;

/// Local host metadata returned in `ControlMessage::DeviceInfo`.
#[derive(Debug, Clone)]
pub struct HostControlInfo {
    pub device_id: DeviceId,
    pub name: String,
    pub os: OsType,
    pub protocol_version: u16,
}

impl HostControlInfo {
    pub fn new(device_id: DeviceId, name: impl Into<String>, os: OsType) -> Self {
        Self {
            device_id,
            name: name.into(),
            os,
            protocol_version: PROTOCOL_VERSION,
        }
    }
}

/// Serializes and writes a single newline-delimited `ControlMessage` frame (max 64 KiB).
pub async fn write_control_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMessage,
) -> Result<()> {
    let mut json = serde_json::to_vec(msg)?;
    if json.len() + 1 > MAX_CTRL_FRAME_BYTES {
        return Err(CrodefError::Protocol(format!(
            "crodef-ctrl message size {} exceeds {} byte limit",
            json.len() + 1,
            MAX_CTRL_FRAME_BYTES
        )));
    }
    json.push(b'\n');
    writer.write_all(&json).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads and deserializes a single newline-delimited `ControlMessage` frame (max 64 KiB).
///
/// Returns `Ok(None)` on clean EOF.
pub async fn read_control_message<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ControlMessage>> {
    loop {
        let mut buf = Vec::new();
        let mut limited = reader.take((MAX_CTRL_FRAME_BYTES + 1) as u64);
        let n = limited.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        if buf.len() > MAX_CTRL_FRAME_BYTES {
            return Err(CrodefError::Protocol(format!(
                "crodef-ctrl incoming frame exceeds {} byte limit",
                MAX_CTRL_FRAME_BYTES
            )));
        }
        if !buf.ends_with(b"\n") {
            return Err(CrodefError::Protocol(
                "unexpected EOF inside crodef-ctrl frame".into(),
            ));
        }

        let trimmed = trim_ascii_whitespace(&buf);
        if trimmed.is_empty() {
            continue;
        }
        let msg: ControlMessage = serde_json::from_slice(trimmed)?;
        return Ok(Some(msg));
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Runs the server-side `crodef-ctrl` subsystem loop over an authenticated SSH session channel stream.
pub async fn serve_ctrl_channel<S>(
    stream: S,
    peer_id: DeviceId,
    host_info: HostControlInfo,
    trust_store: Arc<dyn TrustStoreBackend>,
    vfs: Arc<dyn VfsRouter>,
    mut updates_rx: mpsc::Receiver<Vec<RemoteShareInfo>>,
    mut shutdown_rx: mpsc::Receiver<()>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = BufReader::new(rd);

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                debug!(peer = %peer_id, "crodef-ctrl shutting down");
                break;
            }
            maybe_shares = updates_rx.recv() => {
                match maybe_shares {
                    Some(shares) => {
                        let msg = ControlMessage::SharesUpdated { shares };
                        if let Err(err) = write_control_message(&mut wr, &msg).await {
                            warn!(peer = %peer_id, error = %err, "failed to push SharesUpdated");
                            break;
                        }
                    }
                    None => break,
                }
            }
            read_res = read_control_message(&mut reader) => {
                match read_res {
                    Ok(None) => {
                        debug!(peer = %peer_id, "crodef-ctrl EOF");
                        break;
                    }
                    Ok(Some(msg)) => {
                        let (reply, should_close) = handle_ctrl_request(
                            msg,
                            &peer_id,
                            &host_info,
                            &*trust_store,
                            &*vfs,
                        ).await;
                        if let Some(reply_msg) = reply {
                            if let Err(err) = write_control_message(&mut wr, &reply_msg).await {
                                warn!(peer = %peer_id, error = %err, "failed to write ctrl reply");
                                break;
                            }
                        }
                        if should_close {
                            break;
                        }
                    }
                    Err(err) => {
                        warn!(peer = %peer_id, error = %err, "crodef-ctrl read error");
                        let _ = write_control_message(&mut wr, &ControlMessage::Error {
                            code: "-32600".into(),
                            message: err.to_string(),
                        }).await;
                        break;
                    }
                }
            }
        }
    }
}

async fn handle_ctrl_request(
    msg: ControlMessage,
    peer_id: &DeviceId,
    host_info: &HostControlInfo,
    trust_store: &dyn TrustStoreBackend,
    vfs: &dyn VfsRouter,
) -> (Option<ControlMessage>, bool) {
    // Re-check trust store on every control RPC so revoked peers are blocked promptly.
    match trust_store.get_device(peer_id).await {
        Ok(Some(dev)) if !dev.revoked => {}
        _ => {
            return (
                Some(ControlMessage::Error {
                    code: "-32001".into(),
                    message: "peer is unknown or revoked".into(),
                }),
                true,
            );
        }
    }

    match msg {
        ControlMessage::Ping { timestamp_ms } => {
            (Some(ControlMessage::Pong { timestamp_ms }), false)
        }
        ControlMessage::DeviceInfoRequest => (
            Some(ControlMessage::DeviceInfo {
                device_id: host_info.device_id.clone(),
                name: host_info.name.clone(),
                os: host_info.os,
                protocol_version: host_info.protocol_version,
            }),
            false,
        ),
        ControlMessage::ListSharesRequest => match vfs.list_shares(peer_id).await {
            Ok(shares) => (Some(ControlMessage::ListSharesResponse { shares }), false),
            Err(err) => (
                Some(ControlMessage::Error {
                    code: "-32002".into(),
                    message: err.to_string(),
                }),
                false,
            ),
        },
        other => (
            Some(ControlMessage::Error {
                code: "-32601".into(),
                message: format!("unexpected control message on server: {other:?}"),
            }),
            false,
        ),
    }
}
