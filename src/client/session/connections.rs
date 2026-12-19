//! Attach, remove, and log out session connections.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{Arc, atomic::AtomicU32};

use anyhow::{Context, Result, bail, ensure};
use dashmap::mapref::entry::Entry;

use super::{Connection, Session};
use crate::{
    client::connection::ClientConnection,
    models::{identifiers::Cid, logout::common::LogoutReason},
    state_machine::{
        common::StateMachineCtx, login::common::LoginCtx, logout_states::LogoutCtx,
    },
};

impl Session {
    pub(in crate::client) async fn attach(
        self: &Arc<Self>,
        cid: Cid,
        conn: Arc<ClientConnection>,
    ) -> Result<()> {
        ensure!(
            self.erl1 == conn.erl1(),
            "ErrorRecoveryLevel differs within session"
        );
        let response = LoginCtx::login(&conn, self.isid, cid, self.tsih, &self.cancel)
            .await
            .context("login failed")?;
        let hdr = response.header_view()?;
        ensure!(
            hdr.tsih.get() == self.tsih.get(),
            "expected TSIH={}, received TSIH={} for CID={cid}",
            self.tsih,
            hdr.tsih.get()
        );
        self.insert_connection(cid, conn, hdr.stat_sn.get())
    }

    pub(super) fn remove_connection(&self, conn: &Arc<Connection>) {
        self.conns
            .remove_if(&conn.cid, |_, current| Arc::ptr_eq(current, conn));
    }

    pub(in crate::client) async fn logout(
        &self,
        reason: LogoutReason,
        cid: Option<Cid>,
    ) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let conn = match reason {
            LogoutReason::CloseSession => {
                let Some(conn) = self
                    .conns
                    .iter()
                    .map(|c| c.value().clone())
                    .min_by_key(|c| c.cid)
                else {
                    return Ok(());
                };
                conn
            },
            _ => self.connection(cid.context("logout requires a CID")?)?,
        };
        let mut ctx = LogoutCtx::from_execute_env(
            self.execute_env(&conn),
            conn.cid,
            reason.clone(),
        );
        ctx.execute(&conn.conn.stop_writes)
            .await
            .with_context(|| format!("logout ({reason:?}) failed"))?;
        match reason {
            LogoutReason::CloseSession => self.conns.clear(),
            LogoutReason::CloseConnection => self.remove_connection(&conn),
            LogoutReason::RemoveConnectionForRecovery => (),
        }
        Ok(())
    }

    pub(in crate::client) fn insert_connection(
        self: &Arc<Self>,
        cid: Cid,
        conn: Arc<ClientConnection>,
        stat_sn: u32,
    ) -> Result<()> {
        ensure!(
            self.erl1 == conn.erl1(),
            "ErrorRecoveryLevel differs within session"
        );
        match self.conns.entry(cid) {
            Entry::Occupied(_) => bail!("CID={cid} already exists in TSIH={}", self.tsih),
            Entry::Vacant(entry) => {
                let exp_stat_sn = Arc::new(AtomicU32::new(stat_sn.wrapping_add(1)));
                conn.track_status(&exp_stat_sn);
                conn.bind_session(Arc::downgrade(self), cid);
                entry.insert(Arc::new(Connection {
                    cid,
                    conn,
                    exp_stat_sn,
                }));
            },
        }
        Ok(())
    }
}
