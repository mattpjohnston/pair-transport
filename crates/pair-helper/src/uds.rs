//! Local control and raw stream-bridge server (`0600` UDS on Unix; token-authenticated
//! loopback TCP with `ControlDescriptor` on Windows and cross-platform tests).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use data_encoding::HEXLOWER;
use pair_core::fs_secure::{read_secret_file_0600, write_secret_file_0600};
#[cfg(unix)]
use pair_core::identity::IdentityKeypair;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::endpoint::{HelperCore, HelperError, read_json_line_unbuffered, write_json_line};
use crate::protocol::{
    BaroRpcParams, ConfirmPairingParams, DialParams, JoinParams, OpenPairingParams,
    RejectPairingParams, RetargetServiceParams, RevokePeerParams, ShutdownResult, UdsRequest,
    UdsResponse,
};

const LOOPBACK_READ_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LOOPBACK_CONTROL_CONNS: usize = 64;
const CONTROL_DESCRIPTOR_VERSION: u32 = 1;

/// On-disk descriptor written by [`LoopbackControlServer`] so same-user local clients can
/// discover the ephemeral loopback port and authenticate with the 256-bit bearer token.
///
/// On Windows, place the descriptor in a per-user directory (such as `%LOCALAPPDATA%` or
/// `%TEMP%`) because this crate forbids `unsafe` Win32 DACL FFI calls.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlDescriptor {
    pub version: u32,
    pub addr: String,
    pub token: String,
    pub pid: u32,
}

impl std::fmt::Debug for ControlDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlDescriptor")
            .field("version", &self.version)
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .field("pid", &self.pid)
            .finish()
    }
}

/// Running local loopback TCP control server authenticated by a random 256-bit token.
pub struct LoopbackControlServer {
    descriptor_path: PathBuf,
    owned_pid: u32,
    owned_token: String,
    core: Arc<HelperCore>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for LoopbackControlServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackControlServer")
            .field("descriptor_path", &self.descriptor_path)
            .field("owned_pid", &self.owned_pid)
            .field("owned_token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl LoopbackControlServer {
    /// Binds `127.0.0.1:0` and atomically writes a symlink-safe [`ControlDescriptor`] at
    /// `descriptor_path`. Every accepted connection must come from loopback and present the
    /// matching `auth_token` before any RPC or stream splice executes.
    pub fn bind(
        descriptor_path: impl Into<PathBuf>,
        core: Arc<HelperCore>,
    ) -> Result<Self, HelperError> {
        let descriptor_path = descriptor_path.into();
        if let Ok(meta) = fs::symlink_metadata(&descriptor_path)
            && meta.file_type().is_symlink()
        {
            return Err(HelperError::PermissionDenied(format!(
                "refusing to write control descriptor on symlink {}",
                descriptor_path.display()
            )));
        }

        let mut token_bytes = [0u8; 32];
        getrandom::fill(&mut token_bytes)
            .map_err(|err| HelperError::Transport(format!("generate control token: {err}")))?;
        let token = HEXLOWER.encode(&token_bytes);

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|err| {
            HelperError::Transport(format!("bind loopback control socket: {err}"))
        })?;
        std_listener.set_nonblocking(true).map_err(|err| {
            HelperError::Transport(format!("set nonblocking control socket: {err}"))
        })?;
        let bound_addr = std_listener
            .local_addr()
            .map_err(|err| HelperError::Transport(format!("read loopback control addr: {err}")))?;
        let listener = TcpListener::from_std(std_listener).map_err(|err| {
            HelperError::Transport(format!("register loopback control socket: {err}"))
        })?;

        let owned_pid = std::process::id();
        let descriptor = ControlDescriptor {
            version: CONTROL_DESCRIPTOR_VERSION,
            addr: bound_addr.to_string(),
            token: token.clone(),
            pid: owned_pid,
        };
        let encoded = serde_json::to_vec(&descriptor)
            .map_err(|err| HelperError::Transport(format!("encode control descriptor: {err}")))?;
        write_secret_file_0600(&descriptor_path, &encoded)
            .map_err(|err| HelperError::Transport(format!("write control descriptor: {err}")))?;

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let loop_core = Arc::clone(&core);
        let expected_token = token.clone();
        let conn_slots = Arc::new(Semaphore::new(MAX_LOOPBACK_CONTROL_CONNS));
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                if !peer_addr.ip().is_loopback() {
                                    warn!(%peer_addr, "rejected non-loopback control client");
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&conn_slots).try_acquire_owned() else {
                                    warn!("dropped loopback control client: connection limit reached");
                                    continue;
                                };
                                let handler_core = Arc::clone(&loop_core);
                                let handler_cancel = loop_cancel.clone();
                                let token_clone = expected_token.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    handle_local_stream(
                                        handler_core,
                                        stream,
                                        Some(&token_clone),
                                        true,
                                        handler_cancel,
                                    )
                                    .await;
                                });
                            }
                            Err(err) => {
                                warn!(%err, "transient loopback control accept error; backing off briefly");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            descriptor_path,
            owned_pid,
            owned_token: token,
            core,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the path of the published [`ControlDescriptor`] file.
    pub fn socket_path(&self) -> &Path {
        &self.descriptor_path
    }

    /// Returns a reference to the underlying [`HelperCore`].
    pub fn core(&self) -> &Arc<HelperCore> {
        &self.core
    }

    /// Waits until shutdown is requested (for example via `helper.shutdown`).
    pub async fn wait_for_shutdown(&self) {
        self.cancel.cancelled().await;
    }

    /// Returns true once shutdown has been signaled.
    pub fn is_shutting_down(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Gracefully shuts down the loopback listener, endpoint, and removes the owned descriptor.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.core.shutdown_endpoint().await;
        remove_owned_descriptor(&self.descriptor_path, self.owned_pid, &self.owned_token);
    }
}

impl Drop for LoopbackControlServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn remove_owned_descriptor(path: &Path, owned_pid: u32, owned_token: &str) {
    let Ok(bytes) = read_secret_file_0600(path) else {
        return;
    };
    let Ok(desc) = serde_json::from_slice::<ControlDescriptor>(&bytes) else {
        return;
    };
    if desc.pid == owned_pid && bool::from(desc.token.as_bytes().ct_eq(owned_token.as_bytes())) {
        let _ = fs::remove_file(path);
    }
}

/// Running local `0600` UDS server for `pair-helper`.
#[cfg(unix)]
#[derive(Debug)]
pub struct UdsControlServer {
    socket_path: PathBuf,
    core: Arc<HelperCore>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl UdsControlServer {
    /// Atomically publishes a symlink-safe `0600` Unix domain socket at `socket_path`
    /// and enforces same-UID `SO_PEERCRED` verification on every accepted client.
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        core: Arc<HelperCore>,
    ) -> Result<Self, HelperError> {
        let socket_path = socket_path.into();
        let (listener, expected_uid) = bind_atomic_0600_uds(&socket_path)?;

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let loop_core = Arc::clone(&core);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let handler_core = Arc::clone(&loop_core);
                                let handler_cancel = loop_cancel.clone();
                                tokio::spawn(async move {
                                    handle_uds_client(
                                        handler_core,
                                        stream,
                                        expected_uid,
                                        handler_cancel,
                                    )
                                    .await;
                                });
                            }
                            Err(err) => {
                                warn!(%err, "transient UDS accept error; backing off briefly");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            core,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound UDS socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns a reference to the underlying [`HelperCore`].
    pub fn core(&self) -> &Arc<HelperCore> {
        &self.core
    }

    /// Waits until shutdown is requested (for example via local UDS `helper.shutdown`).
    pub async fn wait_for_shutdown(&self) {
        self.cancel.cancelled().await;
    }

    /// Returns true once shutdown has been signaled.
    pub fn is_shutting_down(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Gracefully shuts down the UDS listener, endpoint, and cleans up the socket file.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.core.shutdown_endpoint().await;
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UdsControlServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// On non-Unix platforms (Windows), wraps [`LoopbackControlServer`] under the same interface.
#[cfg(not(unix))]
#[derive(Debug)]
pub struct UdsControlServer(LoopbackControlServer);

#[cfg(not(unix))]
impl UdsControlServer {
    /// Binds a token-authenticated loopback TCP control server and publishes its descriptor.
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        core: Arc<HelperCore>,
    ) -> Result<Self, HelperError> {
        LoopbackControlServer::bind(socket_path, core).map(Self)
    }

    /// Returns the published control descriptor path.
    pub fn socket_path(&self) -> &Path {
        self.0.socket_path()
    }

    /// Returns a reference to the underlying [`HelperCore`].
    pub fn core(&self) -> &Arc<HelperCore> {
        self.0.core()
    }

    /// Waits until shutdown is requested (for example via `helper.shutdown`).
    pub async fn wait_for_shutdown(&self) {
        self.0.wait_for_shutdown().await;
    }

    /// Returns true once shutdown has been signaled.
    pub fn is_shutting_down(&self) -> bool {
        self.0.is_shutting_down()
    }

    /// Gracefully shuts down the control listener, endpoint, and removes the owned descriptor.
    pub async fn shutdown(self) {
        self.0.shutdown().await;
    }
}

#[cfg(unix)]
fn bind_atomic_0600_uds(path: &Path) -> Result<(UnixListener, u32), HelperError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() && !parent.exists() {
        fs::create_dir_all(parent).map_err(|err| {
            HelperError::Transport(format!("create parent {}: {err}", parent.display()))
        })?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|err| {
            HelperError::Transport(format!("chmod 0700 {}: {err}", parent.display()))
        })?;
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(HelperError::PermissionDenied(format!(
            "refusing to bind UDS on symlink {}",
            path.display()
        )));
    }

    // Bind on a short private temporary name first, apply 0600 permissions, then rename atomically
    // so the socket never appears at `path` with relaxed umask permissions and stays within SUN_LEN.
    let rand_key = IdentityKeypair::generate()?;
    let suffix = HEXLOWER.encode(&rand_key.endpoint_id().as_bytes()[..4]);
    let tmp_path = parent.join(format!(".p.{suffix}"));

    let listener = UnixListener::bind(&tmp_path).map_err(|err| {
        HelperError::Transport(format!("bind temp uds {}: {err}", tmp_path.display()))
    })?;
    if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HelperError::Transport(format!(
            "chmod 0600 {}: {err}",
            tmp_path.display()
        )));
    }
    let owner_uid = fs::symlink_metadata(&tmp_path)
        .map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            HelperError::Transport(format!("stat {}: {err}", tmp_path.display()))
        })?
        .uid();

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HelperError::Transport(format!(
            "publish uds {}: {err}",
            path.display()
        )));
    }

    Ok((listener, owner_uid))
}

#[cfg(unix)]
async fn handle_uds_client(
    core: Arc<HelperCore>,
    mut stream: UnixStream,
    expected_uid: u32,
    shutdown_cancel: CancellationToken,
) {
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == expected_uid => {}
        Ok(cred) => {
            warn!(
                peer_uid = cred.uid(),
                expected_uid, "rejected UDS client with mismatched OS UID"
            );
            let _ = write_json_line(
                &mut stream,
                &UdsResponse::error(403, "permission_denied: UDS caller UID mismatch"),
            )
            .await;
            return;
        }
        Err(err) => {
            warn!(%err, "failed to read UDS peer credentials");
            let _ = write_json_line(
                &mut stream,
                &UdsResponse::error(403, "permission_denied: unable to verify UDS caller"),
            )
            .await;
            return;
        }
    }

    handle_local_stream(core, stream, None, false, shutdown_cancel).await;
}

async fn handle_local_stream<S>(
    core: Arc<HelperCore>,
    mut stream: S,
    expected_token: Option<&str>,
    apply_header_timeout: bool,
    shutdown_cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Use unbuffered line reading so `dial` preserves every byte sent immediately after the header.
    let read_res = if apply_header_timeout {
        if let Ok(res) = tokio::time::timeout(
            LOOPBACK_READ_HEADER_TIMEOUT,
            read_json_line_unbuffered::<S, UdsRequest>(&mut stream),
        )
        .await
        {
            res
        } else {
            let _ = write_json_line(
                &mut stream,
                &UdsResponse::error(408, "request_timeout: missing local control header"),
            )
            .await;
            return;
        }
    } else {
        read_json_line_unbuffered(&mut stream).await
    };

    let req: UdsRequest = match read_res {
        Ok(req) => req,
        Err(err) => {
            let _ = write_json_line(&mut stream, &UdsResponse::error(400, err.to_string())).await;
            return;
        }
    };

    if let Some(expected) = expected_token {
        let valid = req
            .auth_token
            .as_deref()
            .is_some_and(|provided| bool::from(provided.as_bytes().ct_eq(expected.as_bytes())));
        if !valid {
            warn!("rejected local control client with missing or invalid auth token");
            let _ = write_json_line(
                &mut stream,
                &UdsResponse::error(403, "permission_denied: invalid local control token"),
            )
            .await;
            return;
        }
    }

    debug!(method = %req.method, "handling local control request");
    if req.method == "helper.shutdown" {
        let _ = write_json_line(
            &mut stream,
            &UdsResponse::success(ShutdownResult {
                shutting_down: true,
            }),
        )
        .await;
        let _ = stream.shutdown().await;
        shutdown_cancel.cancel();
        return;
    }
    if req.method == "dial" {
        handle_dial_request(&core, &mut stream, req.params).await;
        return;
    }

    let response = dispatch_control_rpc(&core, req).await;
    let _ = write_json_line(&mut stream, &response).await;
}

async fn handle_dial_request<S>(core: &Arc<HelperCore>, stream: &mut S, params: serde_json::Value)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let params: DialParams = match serde_json::from_value(params) {
        Ok(p) => p,
        Err(err) => {
            let _ = write_json_line(
                stream,
                &UdsResponse::error(400, format!("invalid dial params: {err}")),
            )
            .await;
            return;
        }
    };
    match core
        .open_tunnel_with_epoch(params.peer_eid, params.service, &params.direct_addrs)
        .await
    {
        Ok((conn, send, recv, rev_epoch)) => {
            if write_json_line(stream, &UdsResponse::success(serde_json::json!({})))
                .await
                .is_err()
            {
                core.finish_outbound_connection(
                    &params.peer_eid,
                    &conn,
                    rev_epoch,
                    1,
                    b"local write failed",
                );
                return;
            }
            let mut quic_duplex = tokio::io::join(recv, send);
            let _ = tokio::io::copy_bidirectional(stream, &mut quic_duplex).await;
            core.finish_outbound_connection(
                &params.peer_eid,
                &conn,
                rev_epoch,
                0,
                b"tunnel closed",
            );
        }
        Err(err) => {
            let status = error_to_status(&err);
            let _ = write_json_line(stream, &UdsResponse::error(status, err.to_string())).await;
        }
    }
}

async fn dispatch_control_rpc(core: &Arc<HelperCore>, req: UdsRequest) -> UdsResponse {
    match req.method.as_str() {
        "status" => match core.status().await {
            Ok(status) => UdsResponse::success(status),
            Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
        },
        "pairing.open" => match serde_json::from_value::<OpenPairingParams>(req.params) {
            Ok(params) => match core.open_pairing(params).await {
                Ok(res) => UdsResponse::success(res),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid pairing.open params: {err}")),
        },
        "pairing.confirm" => match serde_json::from_value::<ConfirmPairingParams>(req.params) {
            Ok(params) => match core.confirm_pairing_local(params) {
                Ok(grant) => UdsResponse::success(grant),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid pairing.confirm params: {err}")),
        },
        "pairing.reject" => match serde_json::from_value::<RejectPairingParams>(req.params) {
            Ok(params) => match core.reject_pairing_local(params).await {
                Ok(()) => UdsResponse::success(serde_json::json!({ "rejected": true })),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid pairing.reject params: {err}")),
        },
        "pairing.revoke" => match serde_json::from_value::<RevokePeerParams>(req.params) {
            Ok(params) => match core.revoke_peer_local(params.peer_eid).await {
                Ok(revoked) => UdsResponse::success(serde_json::json!({ "revoked": revoked })),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid pairing.revoke params: {err}")),
        },
        "join" => match serde_json::from_value::<JoinParams>(req.params) {
            Ok(params) => match core.join_host(params).await {
                Ok(res) => UdsResponse::success(res),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid join params: {err}")),
        },
        "baro.request" => match serde_json::from_value::<BaroRpcParams>(req.params) {
            Ok(params) => match core
                .send_baro_request(params.peer_eid, params.op, &params.direct_addrs)
                .await
            {
                Ok(res) => UdsResponse::success(res),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid baro.request params: {err}")),
        },
        "service.retarget" => match serde_json::from_value::<RetargetServiceParams>(req.params) {
            Ok(params) => match core.retarget_service(params) {
                Ok(res) => UdsResponse::success(res),
                Err(err) => UdsResponse::error(error_to_status(&err), err.to_string()),
            },
            Err(err) => UdsResponse::error(400, format!("invalid service.retarget params: {err}")),
        },
        "network.change" => {
            core.notify_network_change().await;
            UdsResponse::success(serde_json::json!({ "notified": true }))
        }
        other => UdsResponse::error(404, format!("unknown method `{other}`")),
    }
}

fn error_to_status(err: &HelperError) -> u16 {
    match err {
        HelperError::PolicyDisabled(_) | HelperError::PermissionDenied(_) => 403,
        HelperError::Pending(pair_core::pending::PendingError::InviteAlreadyUsed) => 409,
        HelperError::Pending(pair_core::pending::PendingError::InviteExpired) => 410,
        HelperError::InvalidRequest(_) | HelperError::Invite(_) | HelperError::Pending(_) => 400,
        HelperError::Pq(_)
        | HelperError::Identity(_)
        | HelperError::Grant(_)
        | HelperError::Transport(_) => 500,
    }
}
