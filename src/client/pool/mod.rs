//! Session registry and command dispatch.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod login;
mod shutdown;

use std::sync::Arc;

use anyhow::{Context, Result};
use dashmap::DashMap;
use tokio_util::sync::CancellationToken;

pub use super::session::{Connection, ExecuteEnv, Session};
use crate::{
    cfg::config::Config,
    client::session::RecoveryExhausted,
    models::identifiers::{Cid, Tsih},
    state_machine::{
        common::StateMachineCtx,
        discovery::{DiscoveredTarget, DiscoveryCtx},
    },
};

/// Pool of iSCSI sessions and connections
///
/// Manages multiple iSCSI sessions and their associated connections. Provides
/// centralized management, resource limits, and graceful shutdown capabilities.
/// Acts as the main orchestrator for all iSCSI communication.
pub struct Pool {
    /// Map of TSIH to session objects - all active sessions
    pub sessions: DashMap<Tsih, Arc<Session>>,
    /// Maximum number of sessions allowed in this pool
    max_sessions: u32,
    /// Maximum number of connections per session
    max_connections: u16,
    /// Retries allowed after the initial connection failure.
    max_connection_recovery_attempts: usize,
    /// Root cancellation token for the entire pool.
    /// Child tokens are passed to connections so we can abort all I/O on full
    /// shutdown.
    cancel: CancellationToken,
}

impl Pool {
    /// Create a pool with its own root cancellation token.
    pub fn new(cfg: &Config) -> Arc<Self> {
        Self::with_cancel(cfg, CancellationToken::new())
    }

    /// Optionally construct with an external root cancellation token.
    pub fn with_cancel(cfg: &Config, cancel: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            sessions: DashMap::with_capacity(cfg.runtime.max_sessions as usize),
            max_sessions: cfg.runtime.max_sessions,
            max_connections: cfg.login.limits.max_connections,
            max_connection_recovery_attempts: cfg
                .runtime
                .max_connection_recovery_attempts,
            cancel,
        })
    }

    /// Expose the root token (e.g., if callers want to create siblings).
    #[inline]
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Returns a session handle without holding a registry lock.
    pub fn session(&self, tsih: Tsih) -> Result<Arc<Session>> {
        self.sessions
            .get(&tsih)
            .map(|entry| entry.clone())
            .with_context(|| format!("unknown TSIH={tsih}"))
    }

    fn remove_if_empty(&self, session: &Arc<Session>) {
        self.sessions.remove_if(&session.tsih, |_, current| {
            Arc::ptr_eq(current, session) && current.conns.is_empty()
        });
    }

    /// Build a state-machine context for (TSIH, CID), inject counters and run
    /// it.
    ///
    /// Usage:
    /// ```ignore
    /// pool.execute_with_ctx(tsih, cid, |env| {
    ///     NopCtx::from_execute_env(env, lun, ttt)
    /// }).await?;
    /// ```
    pub async fn execute_with_ctx<Ctx, Res, Build>(
        &self,
        tsih: Tsih,
        cid: Cid,
        build: Build,
    ) -> Result<Res>
    where
        Build: FnMut(ExecuteEnv) -> Ctx,
        Ctx: StateMachineCtx<Ctx, Res>,
    {
        let session = self.session(tsih)?;
        let result = session.execute_with_ctx(cid, build).await;
        if result
            .as_ref()
            .is_err_and(|error| error.is::<RecoveryExhausted>())
        {
            self.remove_if_empty(&session);
        }
        result
    }

    /// Run SendTargets discovery against a portal using the provided config.
    ///
    /// Opens a Discovery-session to the target portal, issues
    /// `SendTargets=All`, and returns a list of discovered iSCSI target names
    /// along with their portal addresses.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let cfg = Config::load_from_file("./discovery.yaml")?;
    /// let targets = Pool::discover_targets(cfg).await?;
    /// for t in &targets {
    ///     println!("Target: {} -> {:?}", t.target_name, t.target_addresses);
    /// }
    /// ```
    pub async fn discover_targets(cfg: &Config) -> Result<Vec<DiscoveredTarget>> {
        let cancel = CancellationToken::new();
        DiscoveryCtx::discover(cfg.clone(), cancel).await
    }
}
