use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use crodef_crypto::parse_pairing_uri_checked;
use crodef_protocol::{
    CrodefServer, CrodefServerConfig, CrodefServerHandle, FnSasApprovalHandler,
    LocalServiceAnnouncement, MdnsDiscoveryService, PairingClient, PairingIdentity, PairingServer,
    PairingWindowConfig, PairingWindowHandle, SasApprovalHandler, SasPrompt,
};
use crodef_types::{
    AccessLevel, CrodefError, Result, ShareBackend, ShareId, SharedFolder, TrustStoreBackend,
    DEFAULT_PAIRING_PORT, PAIRING_TTL_SECS,
};
use crodef_vfs::ShareRegistry;
use serde::Serialize;
use tracing::{info, warn};

use crate::config::{
    default_config_dir, parse_access_level, parse_manual_peer_spec, CliSettings, CliState,
};
use crate::remote::{remote_cat, remote_ls, remote_mkdir, remote_put, remote_rm};

#[derive(Debug, Parser)]
#[command(
    name = "crodef-cli",
    version,
    about = "Crodef headless P2P cross-device filesystem CLI and daemon"
)]
pub struct Cli {
    /// Override Crodef configuration directory (default: OS config dir + /crodef).
    #[arg(long, global = true, value_name = "DIR")]
    pub config_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize device Ed25519 identity, trust store, shares, and settings.
    Init(InitArgs),
    /// Show node identity, trusted peers, and shares (or revoke a trusted peer).
    Status(StatusArgs),
    /// Manage shared folders and per-device permissions.
    Share(ShareArgs),
    /// Pair with another Crodef device via QR URI or 6-digit SAS code.
    Pair(PairArgs),
    /// Run the Crodef SSH2/SFTP server, crodef-ctrl subsystem, and mDNS responder.
    Serve(ServeArgs),
    /// Discover Crodef peers on the local network (plus manual IP:Port targets).
    Discover(DiscoverArgs),
    /// List shares or directory contents on a paired peer.
    Ls(LsArgs),
    /// Stream a remote file from a paired peer to stdout.
    Cat(CatArgs),
    /// Upload a local file to a paired peer.
    Put(PutArgs),
    /// Create a directory on a paired peer.
    Mkdir(MkdirArgs),
    /// Remove a file or directory on a paired peer.
    Rm(RmArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Human-readable device name shown to peers.
    #[arg(long)]
    pub name: Option<String>,
    /// Default SSH/SFTP port.
    #[arg(long)]
    pub sftp_port: Option<u16>,
    /// Default ephemeral pairing port.
    #[arg(long)]
    pub pair_port: Option<u16>,
    /// Default bind IP address.
    #[arg(long)]
    pub bind_ip: Option<String>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
    /// Revoke trust and clear per-device ACLs for a paired peer (DeviceId or name).
    #[arg(long, value_name = "PEER")]
    pub revoke: Option<String>,
}

#[derive(Debug, Args)]
pub struct ShareArgs {
    #[command(subcommand)]
    pub action: ShareCommand,
}

#[derive(Debug, Subcommand)]
pub enum ShareCommand {
    /// Add a local directory as a Crodef share.
    Add {
        /// Share alias exposed under `/<name>`.
        name: String,
        /// Local filesystem path to share.
        path: PathBuf,
        /// Grant ReadOnly default access (default if neither flag is passed).
        #[arg(long, conflicts_with = "read_write")]
        read_only: bool,
        /// Grant ReadWrite default access.
        #[arg(long, conflicts_with = "read_only")]
        read_write: bool,
        /// Explicit default access level (`none`, `ro`, `rw`).
        #[arg(long, value_name = "LEVEL")]
        access: Option<String>,
        /// Create the share in disabled state.
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a share by name or ShareId.
    Remove {
        name_or_id: String,
    },
    /// List configured shares.
    List,
    /// Enable an existing share.
    Enable {
        name_or_id: String,
    },
    /// Disable an existing share.
    Disable {
        name_or_id: String,
    },
    /// Set per-device access override (`none`, `ro`, `rw`) on a share.
    Acl {
        name_or_id: String,
        peer: String,
        level: String,
    },
}

#[derive(Debug, Args)]
pub struct PairArgs {
    /// Open an ephemeral QR pairing listener and print the `crodef://pair?...` URI.
    #[arg(long, conflicts_with_all = ["uri", "listen_sas", "sas"])]
    pub listen_qr: bool,
    /// Pair as initiator using a `crodef://pair?...` URI scanned from a peer.
    #[arg(long, value_name = "URI", conflicts_with_all = ["listen_qr", "listen_sas", "sas"])]
    pub uri: Option<String>,
    /// Open an ephemeral 6-digit SAS pairing listener.
    #[arg(long, conflicts_with_all = ["listen_qr", "uri", "sas"])]
    pub listen_sas: bool,
    /// Pair as initiator using 6-digit SAS against `<IP:PORT>`.
    #[arg(long, value_name = "IP:PORT", conflicts_with_all = ["listen_qr", "uri", "listen_sas"])]
    pub sas: Option<SocketAddr>,
    /// Bind address for listener modes (`--listen-qr` / `--listen-sas`).
    #[arg(long)]
    pub bind: Option<SocketAddr>,
    /// Explicit IP to advertise inside a QR URI.
    #[arg(long)]
    pub advertise_ip: Option<IpAddr>,
    /// Ephemeral pairing window TTL in seconds.
    #[arg(long, default_value_t = PAIRING_TTL_SECS)]
    pub ttl: u64,
    /// Automatically approve SAS comparison prompts (for scripting/CI).
    #[arg(long)]
    pub auto_approve: bool,
    /// Override peer SFTP port recorded locally after pairing (when non-default).
    #[arg(long)]
    pub peer_sftp_port: Option<u16>,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Override SFTP/SSH bind address (`IP:PORT`).
    #[arg(long)]
    pub bind: Option<SocketAddr>,
    /// Open a temporary QR pairing window on startup.
    #[arg(long, conflicts_with = "pair_sas")]
    pub pair_qr: bool,
    /// Open a temporary 6-digit SAS pairing window on startup.
    #[arg(long, conflicts_with = "pair_qr")]
    pub pair_sas: bool,
    /// Bind address for optional pairing listener.
    #[arg(long)]
    pub pair_bind: Option<SocketAddr>,
    /// Explicit IP to advertise in mDNS / QR URI.
    #[arg(long)]
    pub advertise_ip: Option<IpAddr>,
    /// Ephemeral pairing window TTL in seconds.
    #[arg(long, default_value_t = PAIRING_TTL_SECS)]
    pub pair_ttl: u64,
    /// Automatically approve SAS pairing requests while serving.
    #[arg(long)]
    pub auto_approve: bool,
    /// Disable mDNS LAN broadcasting/browsing.
    #[arg(long)]
    pub no_mdns: bool,
}

#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Browse duration in seconds.
    #[arg(long, default_value_t = 2)]
    pub timeout_secs: u64,
    /// Skip mDNS multicast browsing and inspect manual entries only.
    #[arg(long)]
    pub no_mdns: bool,
    /// Manual peers to include (`<DEVICE_ID>@<IP:PORT>`).
    #[arg(long = "manual", value_name = "ID@IP:PORT")]
    pub manual_peers: Vec<String>,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    pub peer: String,
    #[arg(default_value = "/")]
    pub path: String,
    #[arg(long)]
    pub addr: Option<SocketAddr>,
}

#[derive(Debug, Args)]
pub struct CatArgs {
    pub peer: String,
    pub path: String,
    #[arg(long, default_value_t = 0)]
    pub offset: u64,
    #[arg(long)]
    pub len: Option<u64>,
    #[arg(long)]
    pub addr: Option<SocketAddr>,
}

#[derive(Debug, Args)]
pub struct PutArgs {
    pub peer: String,
    pub local_path: PathBuf,
    pub remote_path: String,
    #[arg(long)]
    pub addr: Option<SocketAddr>,
}

#[derive(Debug, Args)]
pub struct MkdirArgs {
    pub peer: String,
    pub path: String,
    #[arg(long)]
    pub addr: Option<SocketAddr>,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    pub peer: String,
    pub path: String,
    #[arg(short, long)]
    pub recursive: bool,
    #[arg(long)]
    pub addr: Option<SocketAddr>,
}

/// Top-level CLI dispatcher.
pub async fn run_cli(cli: Cli) -> Result<()> {
    let config_dir = cli.config_dir.unwrap_or_else(default_config_dir);
    match cli.command {
        Command::Init(args) => cmd_init(config_dir, args).await,
        Command::Status(args) => cmd_status(config_dir, args).await,
        Command::Share(args) => cmd_share(config_dir, args).await,
        Command::Pair(args) => cmd_pair(config_dir, args).await,
        Command::Serve(args) => cmd_serve(config_dir, args).await,
        Command::Discover(args) => cmd_discover(config_dir, args).await,
        Command::Ls(args) => {
            let state = CliState::load(config_dir).await?;
            remote_ls(&state, &args.peer, &args.path, args.addr).await
        }
        Command::Cat(args) => {
            let state = CliState::load(config_dir).await?;
            remote_cat(&state, &args.peer, &args.path, args.offset, args.len, args.addr).await
        }
        Command::Put(args) => {
            let state = CliState::load(config_dir).await?;
            remote_put(&state, &args.peer, &args.local_path, &args.remote_path, args.addr).await
        }
        Command::Mkdir(args) => {
            let state = CliState::load(config_dir).await?;
            remote_mkdir(&state, &args.peer, &args.path, args.addr).await
        }
        Command::Rm(args) => {
            let state = CliState::load(config_dir).await?;
            remote_rm(&state, &args.peer, &args.path, args.recursive, args.addr).await
        }
    }
}

async fn cmd_init(config_dir: PathBuf, args: InitArgs) -> Result<()> {
    let state = CliState::init(
        config_dir,
        args.name,
        args.sftp_port,
        args.pair_port,
        args.bind_ip,
    )
    .await?;

    println!("Initialized Crodef node:");
    println!("  Config dir  : {}", state.config_dir.display());
    println!("  Device name : {}", state.settings.device_name);
    println!("  OS          : {}", state.settings.os);
    println!("  Device ID   : {}", state.identity.device_id());
    println!("  Fingerprint : {}", state.identity.fingerprint());
    println!(
        "  Bind / Ports: {} (sftp={}, pair={})",
        state.settings.bind_ip, state.settings.sftp_port, state.settings.pair_port
    );
    Ok(())
}

#[derive(Serialize)]
struct StatusReport {
    config_dir: PathBuf,
    device_id: String,
    fingerprint: String,
    settings: CliSettings,
    trusted_devices: Vec<crodef_types::TrustedDevice>,
    shares: Vec<SharedFolder>,
}

async fn cmd_status(config_dir: PathBuf, args: StatusArgs) -> Result<()> {
    let state = CliState::load(config_dir).await?;

    if let Some(ref peer_query) = args.revoke {
        let dev = state.resolve_trusted_peer(peer_query).await?;
        let changed = state.trust_store.revoke_device(&dev.id).await?;
        state.share_registry.clear_device_access(&dev.id).await?;
        if changed {
            println!("Revoked peer '{}' ({})", dev.name, dev.id);
        } else {
            println!("Peer '{}' ({}) not found", dev.name, dev.id);
        }
        return Ok(());
    }

    let trusted_devices = state.trust_store.list_devices().await?;
    let shares = state.share_registry.list_shares().await?;

    if args.json {
        let report = StatusReport {
            config_dir: state.config_dir.clone(),
            device_id: state.identity.device_id().to_string(),
            fingerprint: state.identity.fingerprint().to_string(),
            settings: state.settings.clone(),
            trusted_devices,
            shares,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Crodef Status");
    println!("  Config dir  : {}", state.config_dir.display());
    println!("  Device name : {}", state.settings.device_name);
    println!("  OS          : {}", state.settings.os);
    println!("  Device ID   : {}", state.identity.device_id());
    println!("  Fingerprint : {}", state.identity.fingerprint());
    println!(
        "  SFTP / Pair : {}:{} / :{}",
        state.settings.bind_ip, state.settings.sftp_port, state.settings.pair_port
    );

    println!("\nTrusted Peers ({}):", trusted_devices.len());
    if trusted_devices.is_empty() {
        println!("  (none)");
    } else {
        for dev in trusted_devices {
            let status = if dev.revoked { "REVOKED" } else { "active" };
            let port = state
                .settings
                .peer_sftp_ports
                .get(dev.id.as_str())
                .copied();
            println!(
                "  - {} ({}, {}, {}, addrs={:?}, custom_port={:?})",
                dev.name, dev.id, dev.os, status, dev.last_addrs, port
            );
        }
    }

    println!("\nShared Folders ({}):", shares.len());
    if shares.is_empty() {
        println!("  (none)");
    } else {
        for sh in shares {
            println!(
                "  - /{} [{}] enabled={} default={:?} backend={:?} acl={:?}",
                sh.name, sh.id, sh.enabled, sh.default_access, sh.backend, sh.per_device_access
            );
        }
    }

    Ok(())
}

async fn cmd_share(config_dir: PathBuf, args: ShareArgs) -> Result<()> {
    let state = CliState::load(config_dir).await?;
    match args.action {
        ShareCommand::Add {
            name,
            path,
            read_only,
            read_write,
            access,
            disabled,
        } => {
            let canonical = std::fs::canonicalize(&path).map_err(|e| {
                CrodefError::InvalidInput(format!(
                    "cannot access share path '{}': {e}",
                    path.display()
                ))
            })?;
            if !canonical.is_dir() {
                return Err(CrodefError::InvalidInput(format!(
                    "share path '{}' is not a directory",
                    canonical.display()
                )));
            }
            let default_access = if let Some(raw) = access {
                parse_access_level(&raw)?
            } else if read_write {
                AccessLevel::ReadWrite
            } else {
                let _ = read_only;
                AccessLevel::ReadOnly
            };
            let share = SharedFolder {
                id: generate_share_id(&name),
                name: name.clone(),
                backend: ShareBackend::PosixPath(canonical.clone()),
                default_access,
                per_device_access: BTreeMap::new(),
                enabled: !disabled,
            };
            state.share_registry.add_share(share.clone()).await?;
            println!(
                "Added share /{} -> {} (id={}, access={:?}, enabled={})",
                share.name,
                canonical.display(),
                share.id,
                share.default_access,
                share.enabled
            );
            Ok(())
        }
        ShareCommand::Remove { name_or_id } => {
            let id = resolve_share_id(&state.share_registry, &name_or_id).await?;
            state.share_registry.remove_share(&id).await?;
            println!("Removed share {id}");
            Ok(())
        }
        ShareCommand::List => {
            let shares = state.share_registry.list_shares().await?;
            if shares.is_empty() {
                println!("No shares configured.");
                return Ok(());
            }
            for sh in shares {
                println!(
                    "/{} id={} enabled={} default={:?} backend={:?}",
                    sh.name, sh.id, sh.enabled, sh.default_access, sh.backend
                );
            }
            Ok(())
        }
        ShareCommand::Enable { name_or_id } => {
            let id = resolve_share_id(&state.share_registry, &name_or_id).await?;
            state.share_registry.set_enabled(&id, true).await?;
            println!("Enabled share {id}");
            Ok(())
        }
        ShareCommand::Disable { name_or_id } => {
            let id = resolve_share_id(&state.share_registry, &name_or_id).await?;
            state.share_registry.set_enabled(&id, false).await?;
            println!("Disabled share {id}");
            Ok(())
        }
        ShareCommand::Acl {
            name_or_id,
            peer,
            level,
        } => {
            let id = resolve_share_id(&state.share_registry, &name_or_id).await?;
            let dev = state.resolve_trusted_peer(&peer).await?;
            let access = parse_access_level(&level)?;
            state
                .share_registry
                .set_device_access(&id, dev.id.clone(), access)
                .await?;
            println!("Set ACL on share {id} for {} ({}) -> {:?}", dev.name, dev.id, access);
            Ok(())
        }
    }
}

async fn resolve_share_id(registry: &ShareRegistry, name_or_id: &str) -> Result<ShareId> {
    if let Some(sh) = registry.get_share_by_name(name_or_id).await? {
        return Ok(sh.id);
    }
    let candidate = ShareId::new(name_or_id);
    if registry.get_share(&candidate).await?.is_some() {
        return Ok(candidate);
    }
    Err(CrodefError::NotFound(format!(
        "no share matching '{name_or_id}'"
    )))
}

fn generate_share_id(name: &str) -> ShareId {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    ShareId::new(format!("share-{slug}-{nanos:x}"))
}

async fn cmd_pair(config_dir: PathBuf, args: PairArgs) -> Result<()> {
    let mut state = CliState::load(config_dir).await?;
    let pair_id = PairingIdentity::from_device_identity(
        &state.identity,
        &state.settings.device_name,
        state.settings.os,
        state.settings.sftp_port,
    );

    if args.listen_qr {
        let bind_addr = match args.bind {
            Some(a) => a,
            None => state.settings.pair_bind_addr()?,
        };
        let mut cfg = PairingWindowConfig::new(bind_addr);
        cfg.advertise_ip = args.advertise_ip;
        cfg.ttl = Duration::from_secs(args.ttl.max(1));

        let (mut handle, payload) =
            PairingServer::open_qr(pair_id, state.trust_store.clone(), cfg).await?;
        println!("QR Pairing Window Open (expires in {}s):", args.ttl);
        println!("  Listen : {}", handle.local_addr());
        println!("  URI    : {}", payload.to_uri());
        io::stdout().flush().ok();

        wait_for_one_pairing_outcome(&mut handle).await?;
        return Ok(());
    }

    if args.listen_sas {
        let bind_addr = match args.bind {
            Some(a) => a,
            None => state.settings.pair_bind_addr()?,
        };
        let mut cfg = PairingWindowConfig::new(bind_addr);
        cfg.advertise_ip = args.advertise_ip;
        cfg.ttl = Duration::from_secs(args.ttl.max(1));

        let handler = sas_handler(args.auto_approve);
        let mut handle =
            PairingServer::open_sas(pair_id, state.trust_store.clone(), cfg, handler).await?;
        println!(
            "SAS Pairing Window Open on {} (expires in {}s)...",
            handle.local_addr(),
            args.ttl
        );
        wait_for_one_pairing_outcome(&mut handle).await?;
        return Ok(());
    }

    if let Some(uri) = args.uri {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let payload = parse_pairing_uri_checked(&uri, now_unix)?;
        let trusted = PairingClient::pair_qr(pair_id, state.trust_store.clone(), &payload).await?;
        if let Some(port) = args.peer_sftp_port {
            state
                .settings
                .peer_sftp_ports
                .insert(trusted.id.as_str().to_string(), port);
            state.save_settings()?;
        }
        println!(
            "Paired via QR with '{}' ({}, {}, addrs={:?})",
            trusted.name, trusted.id, trusted.os, trusted.last_addrs
        );
        return Ok(());
    }

    if let Some(target) = args.sas {
        let handler = sas_handler(args.auto_approve);
        let trusted =
            PairingClient::pair_sas(pair_id, state.trust_store.clone(), target, handler).await?;
        if let Some(port) = args.peer_sftp_port {
            state
                .settings
                .peer_sftp_ports
                .insert(trusted.id.as_str().to_string(), port);
            state.save_settings()?;
        }
        println!(
            "Paired via SAS with '{}' ({}, {}, addrs={:?})",
            trusted.name, trusted.id, trusted.os, trusted.last_addrs
        );
        return Ok(());
    }

    Err(CrodefError::InvalidInput(
        "specify one of --listen-qr, --uri, --listen-sas, or --sas".into(),
    ))
}

async fn wait_for_one_pairing_outcome(handle: &mut PairingWindowHandle) -> Result<()> {
    tokio::select! {
        res = handle.next_outcome() => {
            match res {
                Some(Ok(dev)) => {
                    println!("Paired successfully with '{}' ({}, addrs={:?})", dev.name, dev.id, dev.last_addrs);
                    handle.cancel();
                    Ok(())
                }
                Some(Err(err)) => {
                    handle.cancel();
                    Err(err)
                }
                None => Err(CrodefError::Timeout("pairing window expired without a paired peer".into())),
            }
        }
        _ = tokio::signal::ctrl_c() => {
            handle.cancel();
            println!("Pairing cancelled.");
            Ok(())
        }
    }
}

fn sas_handler(auto_approve: bool) -> Arc<dyn SasApprovalHandler> {
    Arc::new(FnSasApprovalHandler(move |prompt: SasPrompt| async move {
        if auto_approve {
            println!(
                "[SAS {:?}] Auto-approved code {} for '{}' ({})",
                prompt.role, prompt.sas_code, prompt.peer_name, prompt.peer_device_id
            );
            return true;
        }
        tokio::task::spawn_blocking(move || {
            println!("\n=== Crodef SAS Pairing Verification ({:?}) ===", prompt.role);
            println!("  Peer : {} ({}, {})", prompt.peer_name, prompt.peer_device_id, prompt.peer_os);
            println!("  FP   : {}", prompt.peer_fingerprint);
            println!("  CODE : {}", prompt.sas_code);
            print!("Does this 6-digit code match on the other device? [y/N]: ");
            let _ = io::stdout().flush();

            let mut line = String::new();
            if io::stdin().read_line(&mut line).is_err() {
                return false;
            }
            matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        })
        .await
        .unwrap_or(false)
    }))
}

async fn cmd_serve(config_dir: PathBuf, args: ServeArgs) -> Result<()> {
    let mut state = CliState::load(config_dir).await?;
    let bind_addr = match args.bind {
        Some(a) => a,
        None => state.settings.sftp_bind_addr()?,
    };

    let srv_cfg = CrodefServerConfig::new(
        bind_addr,
        &state.settings.device_name,
        state.settings.os,
        *state.identity.seed_bytes(),
        state.trust_store.clone(),
        state.vfs.clone(),
    );
    let server = CrodefServer::start(srv_cfg).await?;
    let actual_sftp_addr = server.local_addr();

    let mut ann = LocalServiceAnnouncement::new(
        state.identity.device_id().clone(),
        &state.settings.device_name,
        state.settings.os,
        actual_sftp_addr.port(),
    );
    if let Some(ip) = args.advertise_ip {
        ann.explicit_addrs.push(ip);
    }

    let mut pairing_handle: Option<PairingWindowHandle> = None;
    if args.pair_qr || args.pair_sas {
        let pair_bind = match args.pair_bind {
            Some(a) => a,
            None => SocketAddr::new(actual_sftp_addr.ip(), state.settings.pair_port),
        };
        let mut p_cfg = PairingWindowConfig::new(pair_bind);
        p_cfg.advertise_ip = args.advertise_ip;
        p_cfg.ttl = Duration::from_secs(args.pair_ttl.max(1));

        let pair_id = PairingIdentity::from_device_identity(
            &state.identity,
            &state.settings.device_name,
            state.settings.os,
            actual_sftp_addr.port(),
        );
        if args.pair_qr {
            let (handle, payload) =
                PairingServer::open_qr(pair_id, state.trust_store.clone(), p_cfg).await?;
            ann.pair_port = Some(handle.local_addr().port());
            println!("QR pairing URI (valid {}s): {}", args.pair_ttl, payload.to_uri());
            pairing_handle = Some(handle);
        } else {
            let handle = PairingServer::open_sas(
                pair_id,
                state.trust_store.clone(),
                p_cfg,
                sas_handler(args.auto_approve),
            )
            .await?;
            ann.pair_port = Some(handle.local_addr().port());
            println!("SAS pairing listening on {}", handle.local_addr());
            pairing_handle = Some(handle);
        }
    }

    let discovery = if args.no_mdns {
        MdnsDiscoveryService::start(ann, false)?
    } else {
        match MdnsDiscoveryService::start(ann.clone(), true) {
            Ok(d) => d,
            Err(err) => {
                warn!(error = %err, "mDNS multicast unavailable; continuing without mDNS");
                eprintln!("Warning: mDNS multicast unavailable ({err}); serving without mDNS.");
                MdnsDiscoveryService::start(ann, false)?
            }
        }
    };

    println!(
        "Serving Crodef node '{}' ({}) on {}",
        state.settings.device_name,
        state.identity.device_id(),
        actual_sftp_addr
    );
    info!(%actual_sftp_addr, "crodef serve ready");

    if let Some(mut p_handle) = pairing_handle {
        tokio::spawn(async move {
            while let Some(res) = p_handle.next_outcome().await {
                match res {
                    Ok(dev) => println!("Paired peer: '{}' ({})", dev.name, dev.id),
                    Err(err) => eprintln!("Pairing attempt failed: {err}"),
                }
            }
        });
    }

    wait_for_shutdown_or_reload(&mut state, &server, &discovery).await;
    println!("\nShutting down Crodef server...");
    discovery.shutdown();
    server.shutdown();
    Ok(())
}

/// Reloads `trusted_devices.json`, `shares.json`, and `settings.json` in-place without
/// dropping active SFTP connections for still-trusted peers.
pub async fn reload_serve_state(
    state: &mut CliState,
    server: &CrodefServerHandle,
    discovery: &MdnsDiscoveryService,
) {
    info!("SIGHUP received; reloading Crodef configuration");

    match state.trust_store.reload_from_disk().await {
        Ok(count) => {
            info!(trusted_devices = count, "reloaded trusted_devices.json");
            for dev_id in server.connected_devices().await {
                match state.trust_store.get_active_device(&dev_id).await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        let closed = server.disconnect_device(&dev_id).await;
                        info!(
                            device_id = %dev_id,
                            closed,
                            "disconnected revoked or removed peer after reload"
                        );
                    }
                    Err(err) => {
                        warn!(
                            device_id = %dev_id,
                            error = %err,
                            "failed to verify active peer after trust store reload"
                        );
                    }
                }
            }
        }
        Err(err) => {
            warn!(
                error = %err,
                "failed to reload trusted_devices.json; keeping existing trust store"
            );
        }
    }

    match state.share_registry.reload_from_disk().await {
        Ok(count) => {
            info!(shares = count, "reloaded shares.json");
            if let Err(err) = server.notify_all_shares_updated().await {
                warn!(
                    error = %err,
                    "failed to push SharesUpdated notification to connected peers"
                );
            }
        }
        Err(err) => {
            warn!(
                error = %err,
                "failed to reload shares.json; keeping existing shares"
            );
        }
    }

    let prev_name = state.settings.device_name.clone();
    match state.reload_settings() {
        Ok(()) => {
            info!(device_name = %state.settings.device_name, "reloaded settings.json");
            if state.settings.device_name != prev_name {
                if let Err(err) = discovery.update_device_name(&state.settings.device_name) {
                    warn!(
                        error = %err,
                        "failed to update mDNS device name after settings reload"
                    );
                }
            }
        }
        Err(err) => {
            warn!(
                error = %err,
                "failed to reload settings.json; keeping existing settings"
            );
        }
    }
}

async fn wait_for_shutdown_or_reload(
    state: &mut CliState,
    server: &CrodefServerHandle,
    discovery: &MdnsDiscoveryService,
) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return,
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await
                    } else {
                        std::future::pending::<Option<()>>().await
                    }
                } => return,
                res = async {
                    if let Some(ref mut s) = sighup {
                        s.recv().await
                    } else {
                        std::future::pending::<Option<()>>().await
                    }
                } => {
                    if res.is_none() {
                        sighup = None;
                    } else {
                        reload_serve_state(state, server, discovery).await;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (state, server, discovery);
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn cmd_discover(config_dir: PathBuf, args: DiscoverArgs) -> Result<()> {
    let state = CliState::load(config_dir).await?;
    let ann = LocalServiceAnnouncement::new(
        state.identity.device_id().clone(),
        &state.settings.device_name,
        state.settings.os,
        state.settings.sftp_port,
    );

    let discovery = if args.no_mdns {
        MdnsDiscoveryService::start(ann, false)?
    } else {
        match MdnsDiscoveryService::start(ann.clone(), true) {
            Ok(d) => d,
            Err(err) => {
                warn!(error = %err, "mDNS browse failed; falling back to manual/registry");
                eprintln!("Warning: mDNS multicast unavailable ({err}); using manual registry only.");
                MdnsDiscoveryService::start(ann, false)?
            }
        }
    };

    for spec in &args.manual_peers {
        let (dev_id, addr) = parse_manual_peer_spec(spec)?;
        discovery.registry().add_manual_addr(
            dev_id.clone(),
            format!("manual-{}", &dev_id.as_str()[..8.min(dev_id.as_str().len())]),
            crodef_types::OsType::Unknown,
            addr,
            Some(DEFAULT_PAIRING_PORT),
        );
    }

    if !args.no_mdns && args.timeout_secs > 0 {
        tokio::time::sleep(Duration::from_secs(args.timeout_secs)).await;
    }

    let peers = discovery.registry().list_peers();
    let trusted = state.trust_store.list_devices().await?;
    discovery.shutdown();

    if peers.is_empty() {
        println!("No Crodef peers discovered.");
        return Ok(());
    }

    for peer in peers {
        let trust_label = match trusted.iter().find(|t| t.id == peer.device_id) {
            Some(t) if t.revoked => "revoked",
            Some(_) => "trusted",
            None => "unpaired",
        };
        println!(
            "{}  {}  os={}  sftp_port={}  pair_port={:?}  addrs={:?}  [{}]",
            peer.device_id,
            peer.name,
            peer.os,
            peer.sftp_port,
            peer.pair_port,
            peer.addrs,
            trust_label
        );
    }

    Ok(())
}
