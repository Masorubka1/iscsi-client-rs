// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use once_cell::race::OnceBox;
use tokio::{
    select,
    time::{Instant, sleep},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::{recovery, state::ConnectionState};
use crate::{
    cfg::config::Config,
    client::{
        cancellation::Cancellation,
        exchange::PendingRequests,
        session::{Admission, Permit, Session},
        transport::{PduReader, Transport, is_timeout_error},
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
pub(super) struct SessionRef {
    /// Weak reference to the owning session to avoid circular references
    pub(super) session: Weak<Session>,
    /// The session's admission gate, held directly so command submission
    /// never has to upgrade `session`.
    pub(super) admission: Arc<Admission>,
    /// Connection ID within the session
    pub(super) cid: Cid,
}

/// Represents a single iSCSI connection over a TCP stream.
///
/// Routes responses to pending requests and manages connection lifecycle.
/// Socket I/O and PDU framing are delegated to the transport.
#[derive(Debug)]
pub struct ClientConnection {
    /// Socket I/O and complete-PDU framing.
    pub(super) transport: Transport,
    /// Configuration parameters for this connection
    pub(crate) cfg: Config,
    /// Routes responses from the read loop to the request that owns the ITT.
    pub(in crate::client) pending: Arc<PendingRequests>,

    /// Reference to the session this connection belongs to
    pub(super) session_ref: OnceBox<SessionRef>,

    /// Global "kill now" token: if cancelled, both read and write paths abort
    /// immediately.
    pub(super) cancel: Arc<Cancellation>,
    parent: CancellationToken,
    /// Stop admitting commands while allowing active exchanges to finish.
    pub(crate) stop_writes: CancellationToken,
    pub(super) quiesced: AtomicBool,
    state: ConnectionState,
    pub(super) recovery: OnceBox<recovery::StatusWindow>,
    pub(super) failure: OnceBox<String>,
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
        let parent = cancel;
        let cancel = Arc::new(Cancellation::default());
        let (transport, reader) = tokio::select! {
            biased;
            _ = parent.cancelled() => bail!("connect cancelled"),
            result = Transport::connect(&cfg, cancel.clone()) => result?,
        };
        let pending = PendingRequests::new(cfg.runtime.response_queue_capacity);
        let conn = Arc::new(Self {
            transport,
            cfg,
            pending: Arc::new(pending),
            session_ref: OnceBox::new(),
            cancel,
            stop_writes: CancellationToken::new(),
            quiesced: AtomicBool::new(false),
            parent,
            state: ConnectionState::default(),
            recovery: OnceBox::new(),
            failure: OnceBox::new(),
        });
        conn.spawn_cancel_bridge();
        conn.spawn_read_loop(reader);
        Ok(conn)
    }

    /// Forward the caller's token to the local flag. The I/O paths then poll
    /// the cheap local flag, never the external token per PDU. The bridge
    /// ends with the connection rather than living until the caller cancels.
    fn spawn_cancel_bridge(&self) {
        let parent = self.parent.clone();
        let local = self.cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = parent.cancelled() => local.cancel(),
                _ = local.cancelled() => {},
            }
        });
    }

    /// The read loop runs until the socket fails or the connection is
    /// cancelled; any exit poisons the connection.
    fn spawn_read_loop(self: &Arc<Self>, reader: PduReader) {
        let connection = Arc::clone(self);
        tokio::spawn(async move {
            #[cfg(feature = "profiling-puffin")]
            profiling::register_thread!("iscsi-client-rs::read-loop");
            if let Err(e) = connection.read_loop(reader).await {
                let cause = if is_timeout_error(&e) {
                    "timeout"
                } else {
                    "exited"
                };
                connection.poison(format!("read loop {cause}: {e}"));
            }
        });
    }

    /// The owning session and this connection's CID within it.
    pub(super) fn bound_session(&self) -> Result<(Cid, Arc<Session>)> {
        let binding = self
            .session_ref
            .get()
            .ok_or_else(|| anyhow!("connection is not bound to a pool/session"))?;
        let session = binding
            .session
            .upgrade()
            .ok_or_else(|| anyhow!("session has been dropped"))?;
        Ok((binding.cid, session))
    }

    pub(super) fn is_bound(&self) -> bool {
        self.session_ref.get().is_some()
    }

    /// Enter the session's admission gate. Unbound connections (login,
    /// discovery) have no gate.
    pub(in crate::client) async fn begin_submission(&self) -> Result<Option<Permit<'_>>> {
        let Some(binding) = self.session_ref.get() else {
            return Ok(None);
        };
        // A plain load, unlike `upgrade`, which would CAS the shared count.
        if binding.session.strong_count() == 0 {
            bail!("session has been dropped");
        }
        select! {
            biased;
            permit = binding.admission.enter() => Ok(Some(permit)),
            _ = self.cancel.cancelled() => bail!("cancelled"),
        }
    }

    pub(crate) fn bind_session(&self, session: &Arc<Session>, cid: Cid) {
        let _ = self.session_ref.set(Box::new(SessionRef {
            session: Arc::downgrade(session),
            admission: session.submission.clone(),
            cid,
        }));
    }

    #[inline]
    pub(in crate::client) fn ensure_active(&self) -> Result<()> {
        if self.is_poisoned() {
            bail!("connection poisoned");
        }
        if self.cancel.is_cancelled() {
            bail!("cancelled");
        }
        Ok(())
    }

    #[inline]
    pub(in crate::client) fn ensure_writable(&self) -> Result<()> {
        self.ensure_active()?;
        if self.quiesced.load(Ordering::Acquire) {
            bail!("writes are quiesced");
        }
        Ok(())
    }

    /// Stop new commands without interrupting Data-Out or Logout.
    pub(super) fn quiesce_writes(&self) {
        if !self.quiesced.swap(true, Ordering::AcqRel) {
            self.stop_writes.cancel();
        }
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
        self.parent.cancel();
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }

    pub(crate) fn poison(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let _ = self.failure.set(Box::new(reason.clone()));
        let first_poison = self.state.mark_poisoned();
        self.quiesce_writes();
        self.kill_now();
        self.pending.abort_all();

        if first_poison {
            warn!("connection poisoned: {reason}");
        }
    }

    /// Sends a keepalive through the owning session, including its recovery
    /// policy.
    pub async fn send_keepalive(self: &Arc<Self>, lun: Lun) -> Result<()> {
        let (cid, session) = self.bound_session()?;
        let ttt = NopOutRequest::DEFAULT_TAG;
        session
            .execute_with_ctx(cid, move |env| NopCtx::from_execute_env(env, lun, ttt))
            .await?;
        Ok(())
    }

    /// Compatibility entry point for callers using the original pool-based
    /// name.
    pub async fn send_keepalive_via_pool_lun(self: &Arc<Self>, lun: Lun) -> Result<()> {
        self.send_keepalive(lun).await
    }
}
