//! Local Unix domain socket (`0600`) control and raw stream-bridge server.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use data_encoding::HEXLOWER;
#[cfg(unix)]
use pair_core::identity::IdentityKeypair;
#[cfg(unix)]
use tokio::io::AsyncWriteExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::task::JoinHandle;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::{debug, warn};

#[cfg(unix)]
use crate::endpoint::{HelperCore, HelperError, read_json_line_unbuffered, write_json_line};
#[cfg(unix)]
use crate::protocol::{
    BaroRpcParams, ConfirmPairingParams, DialParams, JoinParams, OpenPairingParams,
    RejectPairingParams, RetargetServiceParams, RevokePeerParams, ShutdownResult, UdsRequest,
    UdsResponse,
};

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

    // Use unbuffered line reading so `dial` preserves every byte sent immediately after the header.
    let req: UdsRequest = match read_json_line_unbuffered(&mut stream).await {
        Ok(req) => req,
        Err(err) => {
            let _ = write_json_line(&mut stream, &UdsResponse::error(400, err.to_string())).await;
            return;
        }
    };

    debug!(method = %req.method, "handling local UDS request");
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
        let params: DialParams = match serde_json::from_value(req.params) {
            Ok(p) => p,
            Err(err) => {
                let _ = write_json_line(
                    &mut stream,
                    &UdsResponse::error(400, format!("invalid dial params: {err}")),
                )
                .await;
                return;
            }
        };
        match core
            .open_tunnel(params.peer_eid, params.service, &params.direct_addrs)
            .await
        {
            Ok((conn, send, recv)) => {
                if write_json_line(&mut stream, &UdsResponse::success(serde_json::json!({})))
                    .await
                    .is_err()
                {
                    conn.close(1u32.into(), b"uds write failed");
                    return;
                }
                let mut quic_duplex = tokio::io::join(recv, send);
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut quic_duplex).await;
                conn.close(0u32.into(), b"tunnel closed");
            }
            Err(err) => {
                let status = error_to_status(&err);
                let _ = write_json_line(&mut stream, &UdsResponse::error(status, err.to_string()))
                    .await;
            }
        }
        return;
    }

    let response = dispatch_control_rpc(&core, req).await;
    let _ = write_json_line(&mut stream, &response).await;
}

#[cfg(unix)]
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

#[cfg(unix)]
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
