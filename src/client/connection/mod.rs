//! TCP connection lifecycle and session binding.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod read;
mod recovery;
pub(crate) use recovery::SnackRejected;
mod state;
mod submission;
mod write;

use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use once_cell::sync::OnceCell;
use tokio::{
    select,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use self::state::ConnectionState;
use crate::{
    cfg::config::Config,
    client::{
        exchange::PendingRequests,
        session::Session,
        transport::{Transport, is_timeout_error},
    },
    models::{
        identifiers::{Cid, Lun},
        nop::request::NopOutRequest,
    },
    state_machine::nop_states::NopCtx,
};

/// Identifies the owning session for keepalives and unsolicited NOP-In
/// auto-replies without keeping the session alive.
#[derive(Debug, Clone)]
struct SessionRef {
    /// Weak reference to the owning session to avoid circular references
    session: Weak<Session>,
    /// Connection ID within the session
    cid: Cid,
}

/// Represents a single iSCSI connection over a TCP stream.
///
/// Routes responses to pending requests and manages connection lifecycle.
/// Socket I/O and PDU framing are delegated to the transport.
#[derive(Debug)]
pub struct ClientConnection {
    /// Socket I/O and complete-PDU framing.
    transport: Transport,
    /// Configuration parameters for this connection
    pub(crate) cfg: Config,
    /// Routes responses from the read loop to the request that owns the ITT.
    pub(super) pending: Arc<PendingRequests>,

    /// Reference to the session this connection belongs to
    session_ref: OnceCell<SessionRef>,

    /// Global "kill now" token: if cancelled, both read and write paths abort
    /// immediately.
    cancel: CancellationToken,
    /// Stop admitting commands while allowing active exchanges to finish.
    pub(crate) stop_writes: CancellationToken,
    command_order: Arc<tokio::sync::Mutex<()>>,
    state: ConnectionState,
    recovery: OnceCell<recovery::StatusWindow>,
    failure: OnceCell<String>,
}

impl ClientConnection {
    /// Establishes a new TCP connection to the given address.
    pub async fn connect(
        mut cfg: Config,
        cancel: CancellationToken,
    ) -> Result<Arc<Self>> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        if cfg.login.identity.session_type.is_discovery() {
            cfg.login.recovery.error_recovery_level = 0;
        }
        cfg.validate_recovery()?;
        let transport = Transport::connect(&cfg, cancel.clone()).await?;
        let pending = PendingRequests::new(cfg.runtime.response_queue_capacity);
        let conn = Arc::new(Self {
            transport,
            cfg,
            pending: Arc::new(pending),
            session_ref: OnceCell::new(),
            cancel,
            stop_writes: CancellationToken::new(),
            command_order: Arc::default(),
            state: ConnectionState::default(),
            recovery: OnceCell::new(),
            failure: OnceCell::new(),
        });

        let reader = Arc::clone(&conn);
        tokio::spawn(async move {
            #[cfg(feature = "profiling-puffin")]
            profiling::register_thread!("iscsi-client-rs::read-loop");
            if let Err(e) = Arc::clone(&reader).read_loop().await {
                if is_timeout_error(&e) {
                    reader.poison(format!("read loop timeout: {e}"));
                } else {
                    reader.poison(format!("read loop exited: {e}"));
                }
            }
        });

        Ok(conn)
    }

    pub(crate) async fn begin_command(
        &self,
        next: &AtomicU32,
    ) -> submission::Submission<impl Send + use<>> {
        submission::Submission::new(self.begin_submission().await, next)
    }

    /// Acquire before allocating CmdSN and hold through registration of the
    /// sent command.
    pub(crate) async fn begin_submission(
        &self,
    ) -> (
        Option<tokio::sync::OwnedRwLockReadGuard<()>>,
        tokio::sync::OwnedMutexGuard<()>,
    ) {
        let order = self.command_order.clone().lock_owned().await;
        let gate = match self.session_ref.get().and_then(|sr| sr.session.upgrade()) {
            Some(session) => Some(session.submission.clone().read_owned().await),
            None => None,
        };
        (gate, order)
    }

    pub(crate) fn bind_session(&self, session: Weak<Session>, cid: Cid) {
        let _ = self.session_ref.set(SessionRef { session, cid });
    }

    #[inline]
    pub(super) fn ensure_active(&self) -> Result<()> {
        if self.is_poisoned() {
            bail!("connection poisoned");
        }
        if self.cancel.is_cancelled() {
            bail!("cancelled");
        }
        Ok(())
    }

    #[inline]
    pub(super) fn ensure_writable(&self) -> Result<()> {
        self.ensure_active()?;
        if self.stop_writes.is_cancelled() {
            bail!("writes are quiesced");
        }
        Ok(())
    }

    /// Stop new commands without interrupting Data-Out or Logout.
    fn quiesce_writes(&self) {
        self.stop_writes.cancel();
    }

    /// Wait until all command owners release their registrations. Does not tear
    /// down TCP. Can be interrupted by the global `cancel` token.
    async fn wait_inflight_drained(&self, max_wait: Duration) -> Result<()> {
        let deadline = Instant::now() + max_wait;

        debug!("in-flight ITTs: {:?}", self.pending.inflight_tags());
        loop {
            if self.pending.is_drained() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "drain timeout: still {} in-flight",
                    self.pending.inflight_count()
                );
            }
            select! {
                _ = self.cancel.cancelled() => return Err(anyhow!("cancelled")),
                _ = sleep(Duration::from_millis(100)) => {},
            }
        }
    }

    /// Stop admitting new commands and wait for active exchanges to finish.
    /// No FIN is sent; use `half_close_writes()` if you also want a write-side
    /// FIN.
    pub async fn graceful_quiesce(&self, max_wait: Duration) -> Result<()> {
        self.quiesce_writes();
        self.wait_inflight_drained(max_wait).await
    }

    /// Hard stop: cancel both read and write paths immediately.
    /// Prefer `graceful_quiesce()` + `half_close_writes()` for graceful
    /// shutdowns.
    pub fn kill_now(&self) {
        self.cancel.cancel();
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }

    pub(crate) fn poison(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let _ = self.failure.set(reason.clone());
        let first_poison = self.state.mark_poisoned();
        self.stop_writes.cancel();
        self.cancel.cancel();
        self.pending.abort_all();

        if first_poison {
            warn!("connection poisoned: {reason}");
        }
    }

    /// Sends a keepalive through the owning session, including its recovery
    /// policy.
    pub async fn send_keepalive(self: &Arc<Self>, lun: Lun) -> Result<()> {
        let sr = self
            .session_ref
            .get()
            .ok_or_else(|| anyhow!("connection is not bound to a pool/session"))?;
        let session = sr
            .session
            .upgrade()
            .ok_or_else(|| anyhow!("session has been dropped"))?;
        let ttt = NopOutRequest::DEFAULT_TAG;

        session
            .execute_with_ctx(sr.cid, move |env| NopCtx::from_execute_env(env, lun, ttt))
            .await?;
        Ok(())
    }

    /// Compatibility entry point for callers using the original pool-based
    /// name.
    pub async fn send_keepalive_via_pool_lun(self: &Arc<Self>, lun: Lun) -> Result<()> {
        self.send_keepalive(lun).await
    }
}
