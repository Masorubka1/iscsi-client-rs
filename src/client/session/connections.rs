//! Attach, remove, and log out session connections.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{Arc, atomic::AtomicU32};

use anyhow::{Context, Result, ensure};

use super::{Connection, Session};
use crate::{
    client::connection::ClientConnection,
    models::{
        identifiers::{Cid, IttGen},
        logout::common::LogoutReason,
    },
    state_machine::{
        common::StateMachineCtx, login::common::LoginCtx, logout_states::LogoutCtx,
    },
};

impl Session {
    /// Log `conn` in to this session under `cid` and publish it.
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
        if let Some(entry) = self.conns.get(&conn.cid)
            && Arc::ptr_eq(entry.value(), conn)
        {
            entry.remove();
        }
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
                let Some(conn) =
                    self.conns.front().map(|entry| Arc::clone(entry.value()))
                else {
                    return Ok(());
                };
                conn
            },
            _ => self.connection(cid.context("logout requires a CID")?)?,
        };
        let mut ctx =
            LogoutCtx::from_execute_env(self.execute_env(&conn), conn.cid, reason);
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
        let candidate = Arc::new(Connection {
            cid,
            conn,
            cmd_sn: self.cmd_sn.clone(),
            exp_stat_sn: Arc::new(AtomicU32::new(stat_sn.wrapping_add(1))),
            itt_gen: Arc::new(IttGen::lease(self.itt_gen.clone())),
        });
        ensure!(
            self.publish_connection(candidate, |candidate| {
                candidate.conn.track_status(&candidate.exp_stat_sn);
                candidate.conn.bind_session(self, cid);
            }),
            "CID={cid} already exists in TSIH={}",
            self.tsih
        );
        Ok(())
    }

    /// All publishers, including recovery rollback, reserve the CID before
    /// checking vacancy. No partially bound socket is visible to readers.
    pub(super) fn publish_connection(
        self: &Arc<Self>,
        candidate: Arc<Connection>,
        prepare: impl FnOnce(&Connection),
    ) -> bool {
        let cid = candidate.cid;
        let reservation = self.attaching.get_or_insert(cid, Arc::clone(&candidate));
        if !Arc::ptr_eq(reservation.value(), &candidate) {
            // Another publisher holds the reservation for this CID.
            return false;
        }
        let published = if self.conns.contains_key(&cid) {
            false
        } else {
            prepare(&candidate);
            let entry = self.conns.get_or_insert(cid, Arc::clone(&candidate));
            Arc::ptr_eq(entry.value(), &candidate)
        };
        reservation.remove();
        published
    }
}
