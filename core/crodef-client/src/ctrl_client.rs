use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crodef_types::{ControlMessage, CrodefError, DeviceId, OsType, RemoteShareInfo, Result};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf,
};
use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::{debug, warn};

/// Maximum `crodef-ctrl` frame size (`64 KiB`), matching `crodef-protocol`.
pub const MAX_CTRL_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct RemoteDeviceInfo {
    pub device_id: DeviceId,
    pub name: String,
    pub os: OsType,
    pub protocol_version: u16,
}

/// Multiplexed client handle to the remote peer's `"crodef-ctrl"` SSH subsystem channel.
pub struct CtrlClient {
    writer: Mutex<WriteHalf<russh::ChannelStream<russh::client::Msg>>>,
    rpc_lock: Mutex<()>,
    pending_reply: Arc<Mutex<Option<oneshot::Sender<ControlMessage>>>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl CtrlClient {
    pub fn start(
        stream: russh::ChannelStream<russh::client::Msg>,
        on_shares_updated: mpsc::Sender<Vec<RemoteShareInfo>>,
        on_disconnect: mpsc::Sender<()>,
    ) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        let pending_reply: Arc<Mutex<Option<oneshot::Sender<ControlMessage>>>> =
            Arc::new(Mutex::new(None));
        let pending_clone = pending_reply.clone();

        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::new(rd);
            loop {
                match read_control_message(&mut reader).await {
                    Ok(None) => {
                        debug!("crodef-ctrl client channel reached EOF");
                        break;
                    }
                    Ok(Some(ControlMessage::SharesUpdated { shares })) => {
                        let _ = on_shares_updated.try_send(shares);
                    }
                    Ok(Some(msg)) => {
                        if let Some(tx) = pending_clone.lock().await.take() {
                            let _ = tx.send(msg);
                        } else {
                            debug!(?msg, "unsolicited crodef-ctrl reply ignored");
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "crodef-ctrl client read error");
                        break;
                    }
                }
            }
            let _ = pending_clone.lock().await.take();
            let _ = on_disconnect.try_send(());
        });

        Self {
            writer: Mutex::new(wr),
            rpc_lock: Mutex::new(()),
            pending_reply,
            reader_task,
        }
    }

    pub async fn ping(&self, timeout: Duration) -> Result<Duration> {
        let start = tokio::time::Instant::now();
        let ts = now_millis();
        let reply = self
            .call(ControlMessage::Ping { timestamp_ms: ts }, timeout)
            .await?;
        match reply {
            ControlMessage::Pong { timestamp_ms } if timestamp_ms == ts => Ok(start.elapsed()),
            ControlMessage::Pong { .. } => Ok(start.elapsed()),
            ControlMessage::Error { code, message } => {
                Err(map_ctrl_error(&code, &message))
            }
            other => Err(CrodefError::Protocol(format!(
                "unexpected reply to Ping: {other:?}"
            ))),
        }
    }

    pub async fn device_info(&self, timeout: Duration) -> Result<RemoteDeviceInfo> {
        let reply = self
            .call(ControlMessage::DeviceInfoRequest, timeout)
            .await?;
        match reply {
            ControlMessage::DeviceInfo {
                device_id,
                name,
                os,
                protocol_version,
            } => Ok(RemoteDeviceInfo {
                device_id,
                name,
                os,
                protocol_version,
            }),
            ControlMessage::Error { code, message } => Err(map_ctrl_error(&code, &message)),
            other => Err(CrodefError::Protocol(format!(
                "unexpected reply to DeviceInfoRequest: {other:?}"
            ))),
        }
    }

    pub async fn list_shares(&self, timeout: Duration) -> Result<Vec<RemoteShareInfo>> {
        let reply = self
            .call(ControlMessage::ListSharesRequest, timeout)
            .await?;
        match reply {
            ControlMessage::ListSharesResponse { shares } => Ok(shares),
            ControlMessage::Error { code, message } => Err(map_ctrl_error(&code, &message)),
            other => Err(CrodefError::Protocol(format!(
                "unexpected reply to ListSharesRequest: {other:?}"
            ))),
        }
    }

    async fn call(&self, msg: ControlMessage, timeout: Duration) -> Result<ControlMessage> {
        let _rpc_guard = self.rpc_lock.lock().await;
        let (tx, rx) = oneshot::channel();
        {
            let mut slot = self.pending_reply.lock().await;
            *slot = Some(tx);
        }

        let send_res = {
            let mut wr = self.writer.lock().await;
            tokio::time::timeout(timeout, write_control_message(&mut *wr, &msg)).await
        };

        match send_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = self.pending_reply.lock().await.take();
                return Err(err);
            }
            Err(_) => {
                let _ = self.pending_reply.lock().await.take();
                return Err(CrodefError::Timeout("crodef-ctrl write timed out".into()));
            }
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(CrodefError::Disconnected(
                "crodef-ctrl channel closed".into(),
            )),
            Err(_) => {
                let _ = self.pending_reply.lock().await.take();
                Err(CrodefError::Timeout("crodef-ctrl response timed out".into()))
            }
        }
    }

    pub fn shutdown(&self) {
        self.reader_task.abort();
    }
}

impl Drop for CtrlClient {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

fn map_ctrl_error(code: &str, message: &str) -> CrodefError {
    match code {
        "-32001" => CrodefError::UntrustedPeer(message.to_string()),
        _ => CrodefError::Protocol(format!("ctrl error {code}: {message}")),
    }
}

async fn write_control_message<W: AsyncWrite + Unpin>(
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

async fn read_control_message<R: AsyncBufRead + Unpin>(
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
                "crodef-ctrl frame exceeds {} byte limit",
                MAX_CTRL_FRAME_BYTES
            )));
        }
        if !buf.ends_with(b"\n") {
            return Err(CrodefError::Protocol(
                "unexpected EOF inside crodef-ctrl frame".into(),
            ));
        }

        let mut trimmed = buf.as_slice();
        while let Some((&first, rest)) = trimmed.split_first() {
            if first.is_ascii_whitespace() {
                trimmed = rest;
            } else {
                break;
            }
        }
        while let Some((&last, rest)) = trimmed.split_last() {
            if last.is_ascii_whitespace() {
                trimmed = rest;
            } else {
                break;
            }
        }
        if trimmed.is_empty() {
            continue;
        }
        let msg: ControlMessage = serde_json::from_slice(trimmed)?;
        return Ok(Some(msg));
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
