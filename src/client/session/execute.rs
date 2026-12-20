//! Command execution, connection recovery, and unsolicited NOP replies.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::Arc;

use anyhow::Result;
use dashmap::mapref::entry::Entry;
use tracing::warn;

use super::{Connection, ExecuteEnv, Session};
use crate::{
    client::connection::ClientConnection,
    models::{
        data_fromat::PduResponse,
        identifiers::{Cid, Tsih},
        nop::response::NopInResponse,
    },
    state_machine::{common::StateMachineCtx, nop_states::NopCtx},
};

/// Lets the pool remove an exhausted session without treating ordinary command
/// errors or a temporarily absent connection as session teardown.
#[derive(Debug, thiserror::Error)]
#[error("connection recovery attempts exhausted for TSIH={tsih}, CID={cid}")]
pub(in crate::client) struct RecoveryExhausted {
    tsih: Tsih,
    cid: Cid,
}

impl Session {
    pub(super) fn execute_env(&self, conn: &Connection) -> ExecuteEnv {
        ExecuteEnv {
            conn: conn.conn.clone(),
            itt_gen: self.itt_gen.clone(),
            cmd_sn: self.cmd_sn.clone(),
            exp_stat_sn: conn.exp_stat_sn.clone(),
        }
    }

    /// Executes a command on a connection, recovering it within the configured
    /// retry limit.
    pub async fn execute_with_ctx<Ctx, Res, Build>(
        self: &Arc<Self>,
        cid: Cid,
        mut build: Build,
    ) -> Result<Res>
    where
        Build: FnMut(ExecuteEnv) -> Ctx,
        Ctx: StateMachineCtx<Ctx, Res>,
    {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let tsih = self.tsih;
        let mut retries = 0;
        loop {
            let conn = self.connection(cid)?;
            if !conn.conn.is_poisoned() {
                let mut ctx = build(self.execute_env(&conn));
                match ctx.execute(&conn.conn.stop_writes).await {
                    Err(error) if error.is::<crate::client::TaskAborted>() => {
                        return Err(error);
                    },
                    // A transport failure leaves command execution uncertain.
                    // Never replay it with a fresh CmdSN on an ERL1 session.
                    Err(error) if self.erl1 => {
                        if conn.conn.is_poisoned() {
                            self.remove_connection(&conn);
                            return Err(error.context(RecoveryExhausted { tsih, cid }));
                        }
                        return Err(error);
                    },
                    Err(error) if conn.conn.is_poisoned() => {
                        warn!("TSIH={tsih} CID={cid} poisoned during command: {error}");
                    },
                    result => return result,
                }
            }

            if self.erl1 || retries == self.max_connection_recovery_attempts {
                self.remove_connection(&conn);
                return Err(RecoveryExhausted { tsih, cid }.into());
            }

            retries += 1;
            if let Err(error) = self.recover_connection(&conn).await {
                warn!("recovery {retries} failed on TSIH={tsih} CID={cid}: {error}");
            }
        }
    }

    async fn recover_connection(
        self: &Arc<Self>,
        expected: &Arc<Connection>,
    ) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let cid = expected.cid;
        let removed = match self.conns.entry(cid) {
            Entry::Occupied(entry) if Arc::ptr_eq(entry.get(), expected) => {
                Some(entry.remove())
            },
            Entry::Occupied(_) => return Ok(()),
            Entry::Vacant(_) => None,
        };

        let recovery = async {
            let conn = ClientConnection::connect(
                expected.conn.cfg.clone(),
                self.cancel.child_token(),
            )
            .await?;
            self.attach(cid, conn).await
        }
        .await;

        // Preserve the failed connection for the next retry unless another task
        // replaced it.
        if recovery.is_err()
            && let Some(previous) = removed
        {
            self.conns.entry(cid).or_insert(previous);
        }
        recovery
    }

    pub(crate) async fn execute_nop_reply(
        &self,
        cid: Cid,
        pdu: PduResponse<NopInResponse>,
    ) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let conn = self.connection(cid)?;
        let env = self.execute_env(&conn);
        let mut ctx =
            NopCtx::for_reply(env.conn, &env.itt_gen, env.cmd_sn, env.exp_stat_sn, pdu)?;
        ctx.execute(&conn.conn.stop_writes).await?;
        Ok(())
    }
}
