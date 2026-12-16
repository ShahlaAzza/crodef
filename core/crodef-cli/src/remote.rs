use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crodef_client::{join_client_path, CrodefClientConfig, CrodefSftpClient};
use crodef_types::{CrodefError, RemoteFsClient, Result, TrustedDevice, VfsNodeKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::CliState;

const TRANSFER_CHUNK_BYTES: usize = 256 * 1024;

/// Connects a short-lived pinned SFTP client to `peer`.
pub async fn connect_client(
    state: &CliState,
    peer_query: &str,
    addr_override: Option<SocketAddr>,
) -> Result<(TrustedDevice, CrodefSftpClient)> {
    let peer = state.resolve_trusted_peer(peer_query).await?;
    if peer.revoked {
        return Err(CrodefError::UntrustedPeer(format!(
            "peer '{}' ({}) is revoked",
            peer.name, peer.id
        )));
    }
    let addrs = state.peer_sftp_addrs(&peer, addr_override)?;
    let mut cfg = CrodefClientConfig::from_identity(
        peer.id.clone(),
        addrs,
        &state.identity,
        state.trust_store.clone(),
    );
    // One-shot CLI file commands disable background reconnect loops after explicit connect errors.
    cfg.auto_reconnect = false;
    cfg.heartbeat_interval = Duration::from_secs(30);

    let client = CrodefSftpClient::connect(cfg).await?;
    Ok((peer, client))
}

pub async fn remote_ls(
    state: &CliState,
    peer_query: &str,
    path: &str,
    addr_override: Option<SocketAddr>,
) -> Result<()> {
    let (_peer, client) = connect_client(state, peer_query, addr_override).await?;
    let res = client.readdir(path).await;
    client.close().await;
    let mut entries = res?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    for entry in entries {
        let kind_ch = match entry.metadata.kind {
            VfsNodeKind::Directory => 'd',
            VfsNodeKind::File => '-',
            VfsNodeKind::Symlink => 'l',
        };
        println!(
            "{} {:>10} {:04o} {}",
            kind_ch, entry.metadata.size, entry.metadata.permissions, entry.name
        );
    }
    Ok(())
}

pub async fn remote_cat(
    state: &CliState,
    peer_query: &str,
    path: &str,
    offset: u64,
    max_len: Option<u64>,
    addr_override: Option<SocketAddr>,
) -> Result<()> {
    let (_peer, client) = connect_client(state, peer_query, addr_override).await?;
    let res = stream_cat(&client, path, offset, max_len).await;
    client.close().await;
    res
}

async fn stream_cat(
    client: &CrodefSftpClient,
    path: &str,
    offset: u64,
    max_len: Option<u64>,
) -> Result<()> {
    let mut stdout = tokio::io::stdout();
    let mut cur_offset = offset;
    let mut remaining = max_len.unwrap_or(u64::MAX);

    while remaining > 0 {
        let ask = remaining.min(TRANSFER_CHUNK_BYTES as u64) as u32;
        let data = client.read_at(path, cur_offset, ask).await?;
        if data.is_empty() {
            break;
        }
        stdout.write_all(&data).await?;
        cur_offset = cur_offset.saturating_add(data.len() as u64);
        remaining = remaining.saturating_sub(data.len() as u64);
    }
    stdout.flush().await?;
    Ok(())
}

pub async fn remote_put(
    state: &CliState,
    peer_query: &str,
    local_path: &Path,
    remote_path: &str,
    addr_override: Option<SocketAddr>,
) -> Result<()> {
    let mut file = tokio::fs::File::open(local_path).await?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(CrodefError::InvalidInput(format!(
            "local path '{}' is not a regular file",
            local_path.display()
        )));
    }

    #[cfg(unix)]
    let perms = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let perms = 0o644u32;

    let (_peer, client) = connect_client(state, peer_query, addr_override).await?;
    let res = upload_file(&client, &mut file, remote_path, perms).await;
    client.close().await;
    let total = res?;
    println!(
        "Uploaded {} bytes from {} to {}",
        total,
        local_path.display(),
        remote_path
    );
    Ok(())
}

async fn upload_file(
    client: &CrodefSftpClient,
    file: &mut tokio::fs::File,
    remote_path: &str,
    perms: u32,
) -> Result<u64> {
    client.create(remote_path, perms, true).await?;

    let mut offset = 0u64;
    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut written = 0usize;
        while written < n {
            let chunk = client
                .write_at(remote_path, offset + written as u64, &buf[written..n])
                .await?;
            if chunk == 0 {
                return Err(CrodefError::Io(std::io::Error::other(
                    "remote write_at wrote 0 bytes",
                )));
            }
            written += chunk as usize;
        }
        offset += n as u64;
    }
    Ok(offset)
}

pub async fn remote_mkdir(
    state: &CliState,
    peer_query: &str,
    path: &str,
    addr_override: Option<SocketAddr>,
) -> Result<()> {
    let (_peer, client) = connect_client(state, peer_query, addr_override).await?;
    let res = client.mkdir(path, 0o755).await;
    client.close().await;
    res
}

pub async fn remote_rm(
    state: &CliState,
    peer_query: &str,
    path: &str,
    recursive: bool,
    addr_override: Option<SocketAddr>,
) -> Result<()> {
    let (_peer, client) = connect_client(state, peer_query, addr_override).await?;
    let res = remove_remote_path(&client, path, recursive).await;
    client.close().await;
    res
}

fn remove_remote_path<'a>(
    client: &'a CrodefSftpClient,
    path: &'a str,
    recursive: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let meta = client.stat(path).await?;
        match meta.kind {
            VfsNodeKind::Directory => {
                if recursive {
                    let entries = client.readdir(path).await?;
                    for entry in entries {
                        let child = join_client_path(path, &entry.name);
                        remove_remote_path(client, &child, true).await?;
                    }
                }
                client.rmdir(path).await
            }
            VfsNodeKind::File | VfsNodeKind::Symlink => client.unlink(path).await,
        }
    })
}
