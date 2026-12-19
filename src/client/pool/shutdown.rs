//! Logout and shutdown of pooled sessions.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::time::Duration;

use anyhow::Result;
use tracing::{info, warn};

use super::Pool;
use crate::models::{
    identifiers::{Cid, Tsih},
    logout::common::LogoutReason,
};

impl Pool {
    /// Logout all connections and remove the session from the pool.
    pub async fn logout_session(&self, tsih: Tsih) -> Result<()> {
        self.logout(tsih, LogoutReason::CloseSession, None).await
    }

    /// CloseSession ignores the CID. Other reasons require a CID.
    /// Recovery keeps the local connection registered for reinstatement.
    pub async fn logout(
        &self,
        tsih: Tsih,
        reason: LogoutReason,
        cid: Option<Cid>,
    ) -> Result<()> {
        let session = self.session(tsih)?;
        let recovery = reason == LogoutReason::RemoveConnectionForRecovery;
        session.logout(reason, cid).await?;
        if !recovery {
            self.remove_if_empty(&session);
        }
        Ok(())
    }

    /// Gracefully shut down the entire pool:
    /// 1) Stop admitting new commands on all connections.
    /// 2) Wait for in-flight requests to drain (bounded by
    ///    `max_wait_per_conn`).
    /// 3) Send exactly one Logout(CloseSession) per session.
    /// 4) Half-close the write side (TCP FIN) on all connections.
    /// 5) Cancel the root token to stop remaining I/O.
    pub async fn shutdown_gracefully(&self, max_wait_per_conn: Duration) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        // Keep the sockets alive through logout without holding a map guard across I/O.
        let sessions: Vec<_> = self.sessions.iter().map(|s| s.value().clone()).collect();
        let mut connections = Vec::new();
        for session in &sessions {
            connections.extend(
                session
                    .conns
                    .iter()
                    .map(|c| (session.tsih, c.value().clone())),
            );
        }

        for (tsih, c) in &connections {
            if let Err(e) = c.conn.graceful_quiesce(max_wait_per_conn).await {
                warn!("drain failed on TSIH={tsih} CID={}: {e}", c.cid);
            }
        }

        for session in sessions {
            if let Err(e) = session.logout(LogoutReason::CloseSession, None).await {
                warn!("shutdown logout failed on TSIH={}: {e}", session.tsih);
                session.conns.clear();
            }
        }
        self.sessions.clear();

        for (tsih, c) in connections {
            if let Err(e) = c.conn.half_close_writes().await {
                warn!("half-close failed on TSIH={tsih} CID={}: {e}", c.cid);
            }
        }

        self.cancel.cancel();
        info!("Pool graceful shutdown completed.");
        Ok(())
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.cancel.cancel();
        for entry in self.sessions.iter() {
            for conn in entry.value().conns.iter() {
                conn.value().conn.kill_now();
            }
        }
    }
}
