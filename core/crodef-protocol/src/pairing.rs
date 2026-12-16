use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use crodef_crypto::{
    compute_qr_tok_mac, compute_sas_confirm_mac, decode_base64_array, derive_device_id,
    derive_fingerprint, derive_sas, encode_base64, qr_client_sig_digest, qr_transcript_bytes,
    qr_transcript_hash, random_nonce_16, sas_confirm_sig_payload, validate_fingerprint,
    validate_token_hex, verify_ed25519_signature, verify_sas_confirm_mac,
    verify_sas_confirm_signature, DeviceIdentity, EphemeralX25519, PairingTokenManager,
    SasPeerInput, SAS_CONTEXT_V1,
};
use crodef_types::{
    AccessLevel, CrodefError, DeviceId, OsType, PairingQrPayload, TrustStoreBackend,
    TrustedDevice, PAIRING_TTL_SECS, PROTOCOL_VERSION, Result,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use zeroize::Zeroize;

/// Maximum length-prefixed JSON frame allowed on the pairing port (`64 KiB`).
pub const MAX_PAIR_FRAME_BYTES: usize = 64 * 1024;

/// Default unauthenticated idle timeout per pairing step (`15s`).
pub const DEFAULT_PAIR_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingMode {
    Qr,
    Sas,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone)]
pub struct SasPrompt {
    pub sas_code: String,
    pub peer_device_id: DeviceId,
    pub peer_name: String,
    pub peer_os: OsType,
    pub peer_fingerprint: String,
    pub role: SasRole,
}

/// Interactive user approval callback for 6-digit SAS pairing.
#[async_trait]
pub trait SasApprovalHandler: Send + Sync {
    async fn confirm_sas(&self, prompt: SasPrompt) -> bool;
}

/// Convenience `SasApprovalHandler` backed by an async decision closure.
pub struct FnSasApprovalHandler<F>(pub F);

#[async_trait]
impl<F, Fut> SasApprovalHandler for FnSasApprovalHandler<F>
where
    F: Fn(SasPrompt) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = bool> + Send,
{
    async fn confirm_sas(&self, prompt: SasPrompt) -> bool {
        (self.0)(prompt).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PairStatus {
    Accepted,
    Rejected,
    Expired,
    Error,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
enum PairWireMessage {
    PairHello {
        version: u16,
        mode: PairingMode,
        device_id: DeviceId,
        name: String,
        os: OsType,
        ed25519_pubkey: String,
        x25519_pubkey: String,
        nonce: String,
    },
    PairServerHello {
        version: u16,
        device_id: DeviceId,
        name: String,
        os: OsType,
        ed25519_pubkey: String,
        x25519_pubkey: String,
        nonce: String,
        sftp_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_sig: Option<String>,
    },
    PairQrAuth {
        tok_mac: String,
        client_sig: String,
    },
    PairSasConfirm {
        mac: String,
        ed25519_sig: String,
    },
    PairResult {
        status: PairStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Local identity & configuration required to host or initiate pairing.
#[derive(Clone)]
pub struct PairingIdentity {
    pub device_name: String,
    pub os: OsType,
    pub ed25519_seed: [u8; 32],
    pub sftp_port: u16,
    pub default_device_access: AccessLevel,
}

impl Drop for PairingIdentity {
    fn drop(&mut self) {
        self.ed25519_seed.zeroize();
    }
}

impl PairingIdentity {
    pub fn new(
        device_name: impl Into<String>,
        os: OsType,
        ed25519_seed: [u8; 32],
        sftp_port: u16,
    ) -> Self {
        Self {
            device_name: device_name.into(),
            os,
            ed25519_seed,
            sftp_port,
            default_device_access: AccessLevel::ReadWrite,
        }
    }

    pub fn from_device_identity(
        identity: &DeviceIdentity,
        device_name: impl Into<String>,
        os: OsType,
        sftp_port: u16,
    ) -> Self {
        Self::new(device_name, os, *identity.seed_bytes(), sftp_port)
    }

    pub fn to_device_identity(&self) -> DeviceIdentity {
        DeviceIdentity::from_seed(&self.ed25519_seed)
    }

    pub fn ed25519_pubkey(&self) -> [u8; 32] {
        self.to_device_identity().public_key_bytes()
    }

    pub fn device_id(&self) -> DeviceId {
        self.to_device_identity().device_id().clone()
    }

    pub fn fingerprint(&self) -> String {
        self.to_device_identity().fingerprint().to_owned()
    }
}

/// Options for opening an ephemeral pairing window on TCP port `22441` (or configured port).
#[derive(Clone)]
pub struct PairingWindowConfig {
    pub bind_addr: SocketAddr,
    pub advertise_ip: Option<IpAddr>,
    pub ttl: Duration,
    pub idle_timeout: Duration,
}

impl PairingWindowConfig {
    pub fn new(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            advertise_ip: None,
            ttl: Duration::from_secs(PAIRING_TTL_SECS),
            idle_timeout: DEFAULT_PAIR_IDLE_TIMEOUT,
        }
    }
}

/// What pairing modes an active ephemeral listener accepts.
#[derive(Clone)]
pub enum PairingAcceptPolicy {
    QrOnly,
    SasOnly {
        approval: Arc<dyn SasApprovalHandler>,
    },
    QrAndSas {
        approval: Arc<dyn SasApprovalHandler>,
    },
}

/// Handle to an active ephemeral pairing TCP listener.
pub struct PairingWindowHandle {
    local_addr: SocketAddr,
    qr_payload: Option<PairingQrPayload>,
    expires_at_unix: u64,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    outcome_rx: mpsc::Receiver<Result<TrustedDevice>>,
}

impl PairingWindowHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn qr_payload(&self) -> Option<&PairingQrPayload> {
        self.qr_payload.as_ref()
    }

    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Awaits the next pairing attempt outcome (or `None` when the window closes).
    pub async fn next_outcome(&mut self) -> Option<Result<TrustedDevice>> {
        self.outcome_rx.recv().await
    }

    /// Immediately closes the ephemeral pairing listener.
    pub fn cancel(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for PairingWindowHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Ephemeral pairing TCP server (closed by default; binds only during an active window).
pub struct PairingServer;

impl PairingServer {
    /// Opens an ephemeral QR-only pairing window, returning the handle + generated `PairingQrPayload`.
    pub async fn open_qr(
        identity: PairingIdentity,
        trust_store: Arc<dyn TrustStoreBackend>,
        config: PairingWindowConfig,
    ) -> Result<(PairingWindowHandle, PairingQrPayload)> {
        let handle = Self::open_window(
            identity,
            trust_store,
            config,
            PairingAcceptPolicy::QrOnly,
        )
        .await?;
        let qr = handle
            .qr_payload()
            .cloned()
            .ok_or_else(|| CrodefError::Protocol("missing QR payload".into()))?;
        Ok((handle, qr))
    }

    /// Opens an ephemeral 6-digit SAS pairing window.
    pub async fn open_sas(
        identity: PairingIdentity,
        trust_store: Arc<dyn TrustStoreBackend>,
        config: PairingWindowConfig,
        approval: Arc<dyn SasApprovalHandler>,
    ) -> Result<PairingWindowHandle> {
        Self::open_window(
            identity,
            trust_store,
            config,
            PairingAcceptPolicy::SasOnly { approval },
        )
        .await
    }

    /// Opens an ephemeral pairing window according to `policy`.
    pub async fn open_window(
        identity: PairingIdentity,
        trust_store: Arc<dyn TrustStoreBackend>,
        config: PairingWindowConfig,
        policy: PairingAcceptPolicy,
    ) -> Result<PairingWindowHandle> {
        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let ttl = config.ttl.max(Duration::from_secs(1));
        let deadline = tokio::time::Instant::now() + ttl;
        let token_manager = Arc::new(PairingTokenManager::new(ttl));

        let (qr_payload, expires_at_unix) = match policy {
            PairingAcceptPolicy::QrOnly | PairingAcceptPolicy::QrAndSas { .. } => {
                let dev_identity = identity.to_device_identity();
                let issued = token_manager.issue_with_ttl(ttl);
                let adv_ip = config.advertise_ip.unwrap_or(local_addr.ip());
                let payload = token_manager.build_qr_payload(
                    adv_ip,
                    local_addr.port(),
                    &dev_identity,
                    &identity.device_name,
                    Some(identity.os),
                    &issued,
                )?;
                let exp = issued.expires_at_unix();
                (Some(payload), exp)
            }
            PairingAcceptPolicy::SasOnly { .. } => (None, now_unix().saturating_add(ttl.as_secs())),
        };

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let (outcome_tx, outcome_rx) = mpsc::channel::<Result<TrustedDevice>>(8);
        let (window_close_tx, mut window_close_rx) = mpsc::channel::<()>(2);

        info!(%local_addr, ttl_secs = ttl.as_secs(), "Ephemeral pairing listener opened");

        tokio::spawn(async move {
            let sleep_until_expiry = tokio::time::sleep_until(deadline);
            tokio::pin!(sleep_until_expiry);

            loop {
                tokio::select! {
                    _ = &mut sleep_until_expiry => {
                        debug!(%local_addr, "pairing window TTL expired");
                        break;
                    }
                    _ = &mut shutdown_rx => {
                        debug!(%local_addr, "pairing window cancelled");
                        break;
                    }
                    _ = window_close_rx.recv() => {
                        debug!(%local_addr, "pairing window completed; closing");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer_addr)) => {
                                let identity = identity.clone();
                                let trust_store = trust_store.clone();
                                let policy = policy.clone();
                                let token_manager = token_manager.clone();
                                let outcome_tx = outcome_tx.clone();
                                let window_close_tx = window_close_tx.clone();
                                let idle_timeout = config.idle_timeout;

                                tokio::spawn(async move {
                                    let res = handle_pairing_connection(
                                        stream,
                                        peer_addr,
                                        identity,
                                        trust_store,
                                        policy,
                                        token_manager,
                                        deadline,
                                        idle_timeout,
                                    ).await;
                                    let succeeded = res.is_ok();
                                    let _ = outcome_tx.send(res).await;
                                    if succeeded {
                                        let _ = window_close_tx.try_send(());
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%local_addr, error = %err, "pairing listener accept error");
                                break;
                            }
                        }
                    }
                }
            }
            token_manager.invalidate_all();
            info!(%local_addr, "Ephemeral pairing listener closed");
        });

        Ok(PairingWindowHandle {
            local_addr,
            qr_payload,
            expires_at_unix,
            shutdown_tx: Some(shutdown_tx),
            outcome_rx,
        })
    }
}

/// Client-side pairing initiator supporting QR token pairing and 6-digit SAS pairing.
pub struct PairingClient;

impl PairingClient {
    /// Initiates QR token pairing against `payload`, authenticating host fingerprint and proving
    /// possession of the 128-bit single-use token without sending the raw token over the wire.
    pub async fn pair_qr(
        identity: PairingIdentity,
        trust_store: Arc<dyn TrustStoreBackend>,
        payload: &PairingQrPayload,
    ) -> Result<TrustedDevice> {
        if payload.version != PROTOCOL_VERSION {
            return Err(CrodefError::InvalidInput(format!(
                "unsupported QR pairing version {}",
                payload.version
            )));
        }
        if let Some(exp) = payload.expires_at_unix {
            if now_unix() > exp {
                return Err(CrodefError::PairingExpired);
            }
        }
        let mut raw_token = validate_token_hex(&payload.token)?;
        validate_fingerprint(&payload.fingerprint)?;

        let target = SocketAddr::new(payload.ip, payload.port);
        let mut stream = tokio::time::timeout(DEFAULT_PAIR_IDLE_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| CrodefError::Timeout("pairing TCP connect timed out".into()))?
            .map_err(|e| CrodefError::Network(format!("pairing connect failed: {e}")))?;

        let outcome = run_qr_client(
            &mut stream,
            target.ip(),
            &identity,
            &*trust_store,
            payload,
            &raw_token,
        )
        .await;
        raw_token.zeroize();
        outcome
    }

    /// Initiates 6-digit SAS pairing (`X25519 + HKDF-SHA256`) with `target`, prompting `approval`
    /// with the derived `XXX-XXX` code and peer identity before committing mutual trust.
    pub async fn pair_sas(
        identity: PairingIdentity,
        trust_store: Arc<dyn TrustStoreBackend>,
        target: SocketAddr,
        approval: Arc<dyn SasApprovalHandler>,
    ) -> Result<TrustedDevice> {
        let mut stream = tokio::time::timeout(DEFAULT_PAIR_IDLE_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| CrodefError::Timeout("pairing TCP connect timed out".into()))?
            .map_err(|e| CrodefError::Network(format!("pairing connect failed: {e}")))?;

        run_sas_client(
            &mut stream,
            target.ip(),
            &identity,
            &*trust_store,
            &*approval,
        )
        .await
    }
}

async fn run_qr_client(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    identity: &PairingIdentity,
    trust_store: &dyn TrustStoreBackend,
    qr: &PairingQrPayload,
    raw_token: &[u8; 16],
) -> Result<TrustedDevice> {
    let client_dev_id = identity.to_device_identity();
    let client_ed_pk = client_dev_id.public_key_bytes();
    let client_id = client_dev_id.device_id().clone();

    let eph = EphemeralX25519::generate();
    let eph_pk = eph.public_key_bytes();
    let nonce_c = random_nonce_16();

    send_pair_frame(
        stream,
        &PairWireMessage::PairHello {
            version: PROTOCOL_VERSION,
            mode: PairingMode::Qr,
            device_id: client_id,
            name: identity.device_name.clone(),
            os: identity.os,
            ed25519_pubkey: encode_base64(&client_ed_pk),
            x25519_pubkey: encode_base64(&eph_pk),
            nonce: encode_base64(&nonce_c),
        },
    )
    .await?;

    let server_hello = recv_pair_frame(stream, DEFAULT_PAIR_IDLE_TIMEOUT).await?;
    let (host_id, host_name, host_os, host_ed_pk, host_x_pk, nonce_h, host_sig_b64) =
        match server_hello {
            PairWireMessage::PairServerHello {
                version,
                device_id,
                name,
                os,
                ed25519_pubkey,
                x25519_pubkey,
                nonce,
                sftp_port: _,
                host_sig,
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(CrodefError::Protocol(format!(
                        "unsupported server pairing version {version}"
                    )));
                }
                let ed_pk = decode_base64_array::<32>(&ed25519_pubkey)?;
                let x_pk = decode_base64_array::<32>(&x25519_pubkey)?;
                let nonce_h = decode_base64_array::<16>(&nonce)?;
                let sig_b64 = host_sig.ok_or_else(|| {
                    CrodefError::Protocol("missing host_sig in QR PairServerHello".into())
                })?;
                (device_id, name, os, ed_pk, x_pk, nonce_h, sig_b64)
            }
            PairWireMessage::PairResult { status, reason } => {
                return Err(map_rejected_result(status, reason));
            }
            other => {
                return Err(CrodefError::Protocol(format!(
                    "expected PairServerHello, got {other:?}"
                )));
            }
        };

    let actual_fp = derive_fingerprint(&host_ed_pk);
    if actual_fp != qr.fingerprint {
        return Err(CrodefError::HostKeyMismatch {
            expected: qr.fingerprint.clone(),
            actual: actual_fp,
        });
    }
    if derive_device_id(&host_ed_pk) != host_id {
        return Err(CrodefError::Crypto(
            "host device_id does not match ed25519 public key".into(),
        ));
    }

    let shared_secret = eph.diffie_hellman(&host_x_pk)?;
    let transcript = qr_transcript_bytes(
        &client_ed_pk,
        &host_ed_pk,
        &eph_pk,
        &host_x_pk,
        &nonce_c,
        &nonce_h,
    );
    let transcript_hash = qr_transcript_hash(
        &client_ed_pk,
        &host_ed_pk,
        &eph_pk,
        &host_x_pk,
        &nonce_c,
        &nonce_h,
    );

    let host_sig_bytes = decode_base64_array::<64>(&host_sig_b64)?;
    verify_ed25519_signature(&host_ed_pk, &transcript_hash, &host_sig_bytes)?;

    let tok_mac = compute_qr_tok_mac(raw_token, &shared_secret, &transcript_hash);
    let client_sig_digest = qr_client_sig_digest(&transcript, &tok_mac);
    let client_sig = client_dev_id.sign(&client_sig_digest);

    send_pair_frame(
        stream,
        &PairWireMessage::PairQrAuth {
            tok_mac: encode_base64(&tok_mac),
            client_sig: encode_base64(&client_sig),
        },
    )
    .await?;

    let result_msg = recv_pair_frame(stream, DEFAULT_PAIR_IDLE_TIMEOUT).await?;
    match result_msg {
        PairWireMessage::PairResult {
            status: PairStatus::Accepted,
            ..
        } => {
            let trusted = TrustedDevice {
                id: host_id,
                name: host_name,
                os: host_os,
                ed25519_pubkey: host_ed_pk,
                fingerprint: actual_fp,
                paired_at_unix: now_unix(),
                last_seen_unix: Some(now_unix()),
                last_addrs: vec![peer_ip],
                default_access: identity.default_device_access,
                revoked: false,
            };
            trust_store.upsert_device(trusted.clone()).await?;
            Ok(trusted)
        }
        PairWireMessage::PairResult { status, reason } => Err(map_rejected_result(status, reason)),
        other => Err(CrodefError::Protocol(format!(
            "expected PairResult, got {other:?}"
        ))),
    }
}

async fn run_sas_client(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    identity: &PairingIdentity,
    trust_store: &dyn TrustStoreBackend,
    approval: &dyn SasApprovalHandler,
) -> Result<TrustedDevice> {
    let client_dev_id = identity.to_device_identity();
    let client_ed_pk = client_dev_id.public_key_bytes();
    let client_id = client_dev_id.device_id().clone();

    let eph = EphemeralX25519::generate();
    let eph_pk = eph.public_key_bytes();
    let nonce_i = random_nonce_16();

    send_pair_frame(
        stream,
        &PairWireMessage::PairHello {
            version: PROTOCOL_VERSION,
            mode: PairingMode::Sas,
            device_id: client_id,
            name: identity.device_name.clone(),
            os: identity.os,
            ed25519_pubkey: encode_base64(&client_ed_pk),
            x25519_pubkey: encode_base64(&eph_pk),
            nonce: encode_base64(&nonce_i),
        },
    )
    .await?;

    let server_hello = recv_pair_frame(stream, DEFAULT_PAIR_IDLE_TIMEOUT).await?;
    let (resp_id, resp_name, resp_os, resp_ed_pk, resp_x_pk, nonce_r) = match server_hello {
        PairWireMessage::PairServerHello {
            version,
            device_id,
            name,
            os,
            ed25519_pubkey,
            x25519_pubkey,
            nonce,
            sftp_port: _,
            host_sig: _,
        } => {
            if version != PROTOCOL_VERSION {
                return Err(CrodefError::Protocol(format!(
                    "unsupported server pairing version {version}"
                )));
            }
            let ed_pk = decode_base64_array::<32>(&ed25519_pubkey)?;
            let x_pk = decode_base64_array::<32>(&x25519_pubkey)?;
            let nonce_r = decode_base64_array::<16>(&nonce)?;
            (device_id, name, os, ed_pk, x_pk, nonce_r)
        }
        PairWireMessage::PairResult { status, reason } => {
            return Err(map_rejected_result(status, reason));
        }
        other => {
            return Err(CrodefError::Protocol(format!(
                "expected PairServerHello, got {other:?}"
            )));
        }
    };

    if derive_device_id(&resp_ed_pk) != resp_id {
        return Err(CrodefError::Crypto(
            "responder device_id does not match ed25519 public key".into(),
        ));
    }

    let shared_secret = eph.diffie_hellman(&resp_x_pk)?;
    let init_input = SasPeerInput {
        ed25519_pubkey: client_ed_pk,
        x25519_pubkey: eph_pk,
        nonce: nonce_i,
    };
    let resp_input = SasPeerInput {
        ed25519_pubkey: resp_ed_pk,
        x25519_pubkey: resp_x_pk,
        nonce: nonce_r,
    };
    let sas = derive_sas(&shared_secret, SAS_CONTEXT_V1, &init_input, &resp_input)?;

    let resp_fp = derive_fingerprint(&resp_ed_pk);
    let approved = approval
        .confirm_sas(SasPrompt {
            sas_code: sas.code.clone(),
            peer_device_id: resp_id.clone(),
            peer_name: resp_name.clone(),
            peer_os: resp_os,
            peer_fingerprint: resp_fp.clone(),
            role: SasRole::Initiator,
        })
        .await;

    if !approved {
        let _ = send_pair_frame(
            stream,
            &PairWireMessage::PairResult {
                status: PairStatus::Rejected,
                reason: Some("SAS rejected by initiator".into()),
            },
        )
        .await;
        return Err(CrodefError::PairingRejected(
            "SAS pairing rejected by local user".into(),
        ));
    }

    let mac_i = compute_sas_confirm_mac(&sas.auth_key, b"init", &sas.transcript_hash);
    let sig_i = client_dev_id.sign(&sas_confirm_sig_payload(b"init", &sas.transcript_hash));
    if let Err(send_err) = send_pair_frame(
        stream,
        &PairWireMessage::PairSasConfirm {
            mac: encode_base64(&mac_i),
            ed25519_sig: encode_base64(&sig_i),
        },
    )
    .await
    {
        // Responder may have already rejected and sent PairResult before closing.
        if let Ok(PairWireMessage::PairResult { status, reason }) =
            recv_pair_frame(stream, Duration::from_millis(500)).await
        {
            return Err(map_rejected_result(status, reason));
        }
        return Err(send_err);
    }

    let sas_wait_timeout = Duration::from_secs(PAIRING_TTL_SECS);
    let peer_confirm = recv_pair_frame(stream, sas_wait_timeout).await?;
    let (resp_mac_b64, resp_sig_b64) = match peer_confirm {
        PairWireMessage::PairSasConfirm { mac, ed25519_sig } => (mac, ed25519_sig),
        PairWireMessage::PairResult { status, reason } => {
            return Err(map_rejected_result(status, reason));
        }
        other => {
            return Err(CrodefError::Protocol(format!(
                "expected PairSasConfirm or PairResult, got {other:?}"
            )));
        }
    };

    let resp_mac = decode_base64_array::<32>(&resp_mac_b64)?;
    let resp_sig = decode_base64_array::<64>(&resp_sig_b64)?;
    verify_sas_confirm_mac(&sas.auth_key, b"resp", &sas.transcript_hash, &resp_mac)?;
    verify_sas_confirm_signature(&resp_ed_pk, b"resp", &sas.transcript_hash, &resp_sig)?;

    let result_msg = recv_pair_frame(stream, DEFAULT_PAIR_IDLE_TIMEOUT).await?;
    match result_msg {
        PairWireMessage::PairResult {
            status: PairStatus::Accepted,
            ..
        } => {
            let trusted = TrustedDevice {
                id: resp_id,
                name: resp_name,
                os: resp_os,
                ed25519_pubkey: resp_ed_pk,
                fingerprint: resp_fp,
                paired_at_unix: now_unix(),
                last_seen_unix: Some(now_unix()),
                last_addrs: vec![peer_ip],
                default_access: identity.default_device_access,
                revoked: false,
            };
            trust_store.upsert_device(trusted.clone()).await?;
            Ok(trusted)
        }
        PairWireMessage::PairResult { status, reason } => Err(map_rejected_result(status, reason)),
        other => Err(CrodefError::Protocol(format!(
            "expected PairResult, got {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_pairing_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    identity: PairingIdentity,
    trust_store: Arc<dyn TrustStoreBackend>,
    policy: PairingAcceptPolicy,
    token_manager: Arc<PairingTokenManager>,
    deadline: tokio::time::Instant,
    idle_timeout: Duration,
) -> Result<TrustedDevice> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Err(CrodefError::PairingExpired);
    }
    let hello = recv_pair_frame(&mut stream, idle_timeout.min(deadline - now)).await?;
    let (mode, peer_id, peer_name, peer_os, peer_ed_pk, peer_x_pk, peer_nonce) = match hello {
        PairWireMessage::PairHello {
            version,
            mode,
            device_id,
            name,
            os,
            ed25519_pubkey,
            x25519_pubkey,
            nonce,
        } => {
            if version != PROTOCOL_VERSION {
                let _ = send_pair_frame(
                    &mut stream,
                    &PairWireMessage::PairResult {
                        status: PairStatus::Error,
                        reason: Some(format!("unsupported version {version}")),
                    },
                )
                .await;
                return Err(CrodefError::Protocol(format!(
                    "unsupported pairing version {version}"
                )));
            }
            let ed_pk = decode_base64_array::<32>(&ed25519_pubkey)?;
            let x_pk = decode_base64_array::<32>(&x25519_pubkey)?;
            let nonce_bytes = decode_base64_array::<16>(&nonce)?;
            if derive_device_id(&ed_pk) != device_id {
                let _ = send_pair_frame(
                    &mut stream,
                    &PairWireMessage::PairResult {
                        status: PairStatus::Rejected,
                        reason: Some("device_id does not match ed25519_pubkey".into()),
                    },
                )
                .await;
                return Err(CrodefError::Crypto("peer device_id mismatch".into()));
            }
            (mode, device_id, name, os, ed_pk, x_pk, nonce_bytes)
        }
        other => {
            let _ = send_pair_frame(
                &mut stream,
                &PairWireMessage::PairResult {
                    status: PairStatus::Error,
                    reason: Some("expected PairHello".into()),
                },
            )
            .await;
            return Err(CrodefError::Protocol(format!(
                "expected PairHello, got {other:?}"
            )));
        }
    };

    match (mode, &policy) {
        (PairingMode::Qr, PairingAcceptPolicy::QrOnly | PairingAcceptPolicy::QrAndSas { .. }) => {
            handle_qr_server(
                &mut stream,
                peer_addr.ip(),
                &identity,
                &*trust_store,
                &*token_manager,
                deadline,
                idle_timeout,
                peer_id,
                peer_name,
                peer_os,
                peer_ed_pk,
                peer_x_pk,
                peer_nonce,
            )
            .await
        }
        (
            PairingMode::Sas,
            PairingAcceptPolicy::SasOnly { approval } | PairingAcceptPolicy::QrAndSas { approval },
        ) => {
            handle_sas_server(
                &mut stream,
                peer_addr.ip(),
                &identity,
                &*trust_store,
                &**approval,
                deadline,
                peer_id,
                peer_name,
                peer_os,
                peer_ed_pk,
                peer_x_pk,
                peer_nonce,
            )
            .await
        }
        _ => {
            let _ = send_pair_frame(
                &mut stream,
                &PairWireMessage::PairResult {
                    status: PairStatus::Rejected,
                    reason: Some("pairing mode not enabled in this window".into()),
                },
            )
            .await;
            Err(CrodefError::PairingRejected(
                "pairing mode not enabled in this window".into(),
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_qr_server(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    identity: &PairingIdentity,
    trust_store: &dyn TrustStoreBackend,
    token_manager: &PairingTokenManager,
    deadline: tokio::time::Instant,
    idle_timeout: Duration,
    client_id: DeviceId,
    client_name: String,
    client_os: OsType,
    client_ed_pk: [u8; 32],
    client_x_pk: [u8; 32],
    nonce_c: [u8; 16],
) -> Result<TrustedDevice> {
    let host_dev_id = identity.to_device_identity();
    let host_ed_pk = host_dev_id.public_key_bytes();
    let host_id = host_dev_id.device_id().clone();

    let eph = EphemeralX25519::generate();
    let eph_pk = eph.public_key_bytes();
    let nonce_h = random_nonce_16();

    let shared_secret = eph.diffie_hellman(&client_x_pk)?;
    let transcript = qr_transcript_bytes(
        &client_ed_pk,
        &host_ed_pk,
        &client_x_pk,
        &eph_pk,
        &nonce_c,
        &nonce_h,
    );
    let transcript_hash = qr_transcript_hash(
        &client_ed_pk,
        &host_ed_pk,
        &client_x_pk,
        &eph_pk,
        &nonce_c,
        &nonce_h,
    );
    let host_sig = host_dev_id.sign(&transcript_hash);

    send_pair_frame(
        stream,
        &PairWireMessage::PairServerHello {
            version: PROTOCOL_VERSION,
            device_id: host_id,
            name: identity.device_name.clone(),
            os: identity.os,
            ed25519_pubkey: encode_base64(&host_ed_pk),
            x25519_pubkey: encode_base64(&eph_pk),
            nonce: encode_base64(&nonce_h),
            sftp_port: identity.sftp_port,
            host_sig: Some(encode_base64(&host_sig)),
        },
    )
    .await?;

    let now = tokio::time::Instant::now();
    if now >= deadline {
        let _ = send_pair_frame(
            stream,
            &PairWireMessage::PairResult {
                status: PairStatus::Expired,
                reason: Some("pairing window expired".into()),
            },
        )
        .await;
        return Err(CrodefError::PairingExpired);
    }
    let auth_msg = recv_pair_frame(stream, idle_timeout.min(deadline - now)).await?;
    let (tok_mac_b64, client_sig_b64) = match auth_msg {
        PairWireMessage::PairQrAuth {
            tok_mac,
            client_sig,
        } => (tok_mac, client_sig),
        PairWireMessage::PairResult { status, reason } => {
            return Err(map_rejected_result(status, reason));
        }
        other => {
            return Err(CrodefError::Protocol(format!(
                "expected PairQrAuth, got {other:?}"
            )));
        }
    };

    let tok_mac = decode_base64_array::<32>(&tok_mac_b64)?;
    let client_sig_bytes = decode_base64_array::<64>(&client_sig_b64)?;

    if let Err(err) =
        token_manager.verify_and_consume_qr_mac(&shared_secret, &transcript_hash, &tok_mac)
    {
        let status = match err {
            CrodefError::PairingExpired => PairStatus::Expired,
            _ => PairStatus::Rejected,
        };
        let _ = send_pair_frame(
            stream,
            &PairWireMessage::PairResult {
                status,
                reason: Some(err.to_string()),
            },
        )
        .await;
        return Err(err);
    }

    let client_sig_digest = qr_client_sig_digest(&transcript, &tok_mac);
    if let Err(err) = verify_ed25519_signature(&client_ed_pk, &client_sig_digest, &client_sig_bytes)
    {
        let _ = send_pair_frame(
            stream,
            &PairWireMessage::PairResult {
                status: PairStatus::Rejected,
                reason: Some("invalid client signature".into()),
            },
        )
        .await;
        return Err(err);
    }

    let trusted = TrustedDevice {
        id: client_id,
        name: client_name,
        os: client_os,
        ed25519_pubkey: client_ed_pk,
        fingerprint: derive_fingerprint(&client_ed_pk),
        paired_at_unix: now_unix(),
        last_seen_unix: Some(now_unix()),
        last_addrs: vec![peer_ip],
        default_access: identity.default_device_access,
        revoked: false,
    };
    trust_store.upsert_device(trusted.clone()).await?;

    send_pair_frame(
        stream,
        &PairWireMessage::PairResult {
            status: PairStatus::Accepted,
            reason: None,
        },
    )
    .await?;

    Ok(trusted)
}

#[allow(clippy::too_many_arguments)]
async fn handle_sas_server(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    identity: &PairingIdentity,
    trust_store: &dyn TrustStoreBackend,
    approval: &dyn SasApprovalHandler,
    deadline: tokio::time::Instant,
    init_id: DeviceId,
    init_name: String,
    init_os: OsType,
    init_ed_pk: [u8; 32],
    init_x_pk: [u8; 32],
    nonce_i: [u8; 16],
) -> Result<TrustedDevice> {
    let resp_dev_id = identity.to_device_identity();
    let resp_ed_pk = resp_dev_id.public_key_bytes();
    let resp_id = resp_dev_id.device_id().clone();

    let eph = EphemeralX25519::generate();
    let eph_pk = eph.public_key_bytes();
    let nonce_r = random_nonce_16();

    let shared_secret = eph.diffie_hellman(&init_x_pk)?;
    let init_input = SasPeerInput {
        ed25519_pubkey: init_ed_pk,
        x25519_pubkey: init_x_pk,
        nonce: nonce_i,
    };
    let resp_input = SasPeerInput {
        ed25519_pubkey: resp_ed_pk,
        x25519_pubkey: eph_pk,
        nonce: nonce_r,
    };
    let sas = derive_sas(&shared_secret, SAS_CONTEXT_V1, &init_input, &resp_input)?;

    send_pair_frame(
        stream,
        &PairWireMessage::PairServerHello {
            version: PROTOCOL_VERSION,
            device_id: resp_id,
            name: identity.device_name.clone(),
            os: identity.os,
            ed25519_pubkey: encode_base64(&resp_ed_pk),
            x25519_pubkey: encode_base64(&eph_pk),
            nonce: encode_base64(&nonce_r),
            sftp_port: identity.sftp_port,
            host_sig: None,
        },
    )
    .await?;

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        let _ = send_pair_frame(
            stream,
            &PairWireMessage::PairResult {
                status: PairStatus::Expired,
                reason: Some("pairing window expired".into()),
            },
        )
        .await;
        return Err(CrodefError::PairingExpired);
    }

    let init_fp = derive_fingerprint(&init_ed_pk);
    let prompt = SasPrompt {
        sas_code: sas.code.clone(),
        peer_device_id: init_id.clone(),
        peer_name: init_name.clone(),
        peer_os: init_os,
        peer_fingerprint: init_fp.clone(),
        role: SasRole::Responder,
    };

    let (mut rd, mut wr) = stream.split();

    let approval_fut = approval.confirm_sas(prompt);
    let recv_fut = recv_pair_frame_no_timeout(&mut rd);
    tokio::pin!(approval_fut);
    tokio::pin!(recv_fut);

    let peer_msg = match tokio::time::timeout(remaining, async {
        let mut approved_done = false;
        let mut peer_msg_opt: Option<PairWireMessage> = None;
        loop {
            if approved_done && peer_msg_opt.is_some() {
                break;
            }
            tokio::select! {
                approved = &mut approval_fut, if !approved_done => {
                    if !approved {
                        return Ok::<Option<PairWireMessage>, CrodefError>(None);
                    }
                    approved_done = true;
                }
                msg_res = &mut recv_fut, if peer_msg_opt.is_none() => {
                    match msg_res {
                        Ok(PairWireMessage::PairResult { status, reason }) => {
                            return Err(map_rejected_result(status, reason));
                        }
                        Ok(msg) => {
                            peer_msg_opt = Some(msg);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        Ok(peer_msg_opt)
    })
    .await
    {
        Ok(Ok(Some(msg))) => msg,
        Ok(Ok(None)) => {
            let _ = send_pair_frame(
                &mut wr,
                &PairWireMessage::PairResult {
                    status: PairStatus::Rejected,
                    reason: Some("SAS rejected by responder".into()),
                },
            )
            .await;
            let _ = wr.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_millis(200), &mut recv_fut).await;
            return Err(CrodefError::PairingRejected(
                "SAS pairing rejected by local user".into(),
            ));
        }
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            let _ = send_pair_frame(
                &mut wr,
                &PairWireMessage::PairResult {
                    status: PairStatus::Expired,
                    reason: Some("pairing window expired".into()),
                },
            )
            .await;
            return Err(CrodefError::PairingExpired);
        }
    };

    let (init_mac_b64, init_sig_b64) = match peer_msg {
        PairWireMessage::PairSasConfirm { mac, ed25519_sig } => (mac, ed25519_sig),
        PairWireMessage::PairResult { status, reason } => {
            return Err(map_rejected_result(status, reason));
        }
        other => {
            let _ = send_pair_frame(
                &mut wr,
                &PairWireMessage::PairResult {
                    status: PairStatus::Error,
                    reason: Some("expected PairSasConfirm".into()),
                },
            )
            .await;
            return Err(CrodefError::Protocol(format!(
                "expected PairSasConfirm, got {other:?}"
            )));
        }
    };

    let init_mac = decode_base64_array::<32>(&init_mac_b64)?;
    let init_sig = decode_base64_array::<64>(&init_sig_b64)?;
    if let Err(err) = verify_sas_confirm_mac(&sas.auth_key, b"init", &sas.transcript_hash, &init_mac)
        .and_then(|()| {
            verify_sas_confirm_signature(&init_ed_pk, b"init", &sas.transcript_hash, &init_sig)
        })
    {
        let _ = send_pair_frame(
            &mut wr,
            &PairWireMessage::PairResult {
                status: PairStatus::Rejected,
                reason: Some(err.to_string()),
            },
        )
        .await;
        return Err(err);
    }

    let mac_r = compute_sas_confirm_mac(&sas.auth_key, b"resp", &sas.transcript_hash);
    let sig_r = resp_dev_id.sign(&sas_confirm_sig_payload(b"resp", &sas.transcript_hash));
    send_pair_frame(
        &mut wr,
        &PairWireMessage::PairSasConfirm {
            mac: encode_base64(&mac_r),
            ed25519_sig: encode_base64(&sig_r),
        },
    )
    .await?;

    let trusted = TrustedDevice {
        id: init_id,
        name: init_name,
        os: init_os,
        ed25519_pubkey: init_ed_pk,
        fingerprint: init_fp,
        paired_at_unix: now_unix(),
        last_seen_unix: Some(now_unix()),
        last_addrs: vec![peer_ip],
        default_access: identity.default_device_access,
        revoked: false,
    };
    trust_store.upsert_device(trusted.clone()).await?;

    send_pair_frame(
        &mut wr,
        &PairWireMessage::PairResult {
            status: PairStatus::Accepted,
            reason: None,
        },
    )
    .await?;

    Ok(trusted)
}

async fn send_pair_frame<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    msg: &PairWireMessage,
) -> Result<()> {
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_PAIR_FRAME_BYTES {
        return Err(CrodefError::Protocol(format!(
            "pairing frame length {} exceeds {} byte limit",
            payload.len(),
            MAX_PAIR_FRAME_BYTES
        )));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn recv_pair_frame<R: AsyncReadExt + Unpin>(
    stream: &mut R,
    timeout: Duration,
) -> Result<PairWireMessage> {
    tokio::time::timeout(timeout, recv_pair_frame_no_timeout(stream))
        .await
        .map_err(|_| CrodefError::Timeout("pairing step timed out".into()))?
}

async fn recv_pair_frame_no_timeout<R: AsyncReadExt + Unpin>(
    stream: &mut R,
) -> Result<PairWireMessage> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            CrodefError::Disconnected("peer closed pairing connection".into())
        } else {
            CrodefError::Io(e)
        }
    })?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PAIR_FRAME_BYTES {
        return Err(CrodefError::Protocol(format!(
            "invalid pairing frame length {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let msg: PairWireMessage = serde_json::from_slice(&buf)?;
    Ok(msg)
}

fn map_rejected_result(status: PairStatus, reason: Option<String>) -> CrodefError {
    let msg = reason.unwrap_or_else(|| format!("pairing failed ({status:?})"));
    match status {
        PairStatus::Expired => CrodefError::PairingExpired,
        PairStatus::Rejected => CrodefError::PairingRejected(msg),
        _ => CrodefError::Protocol(msg),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
