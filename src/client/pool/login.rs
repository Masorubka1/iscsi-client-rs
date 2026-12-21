//! Session creation and additional TCP connections.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::{Arc, atomic::AtomicU32};

use anyhow::{Context, Result, ensure};
use crossbeam_skiplist::SkipMap;

use super::{Pool, Session};
use crate::{
    cfg::config::Config,
    client::connection::ClientConnection,
    models::{
        common::BasicHeaderSegment,
        identifiers::{Cid, Isid, IttGen, Tsih},
    },
    state_machine::login::common::LoginCtx,
};

impl Pool {
    /// Login all sessions sequentially.
    pub async fn login_sessions_from_cfg(&self, cfg: &Config) -> Result<Vec<Tsih>> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        ensure!(self.max_sessions > 0, "max_sessions must be > 0");

        let target_name: Arc<str> = Arc::from(cfg.login.identity.target_name.as_str());
        let mut tsihs = Vec::with_capacity(self.max_sessions as usize);

        for _ in 0..self.max_sessions {
            let child = self.cancel.child_token();
            let conn = ClientConnection::connect(cfg.clone(), child).await?;
            let (isid, _) = Isid::generate();

            let tsih = self
                .login_and_insert(target_name.clone(), isid, Cid::ZERO, conn)
                .await?;

            tsihs.push(tsih);
        }

        Ok(tsihs)
    }

    /// Login via a single TCP connection.
    /// If TSIH is unknown (new session), target will assign a non-zero TSIH.
    pub async fn login_and_insert(
        &self,
        target_name: Arc<str>,
        isid: Isid,
        cid: Cid,
        conn: Arc<ClientConnection>,
    ) -> Result<Tsih> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let login_pdu = LoginCtx::login(&conn, isid, cid, Tsih::NONE, &self.cancel)
            .await
            .context("login failed")?;
        let hdr = login_pdu.header_view()?;

        let tsih = Tsih::new(hdr.tsih.get());
        ensure!(!tsih.is_none(), "TSIH=0 in final Login Response");

        let sess = self
            .sessions
            .get_or_insert_with(tsih, || {
                Arc::new(Session {
                    erl1: conn.erl1(),
                    tsih,
                    isid,
                    target_name,
                    conns: SkipMap::new(),
                    attaching: SkipMap::new(),
                    submission: Default::default(),
                    cmd_sn: Arc::new(AtomicU32::new(hdr.exp_cmd_sn.get())),
                    cancel: self.cancel.clone(),
                    max_connection_recovery_attempts: self
                        .max_connection_recovery_attempts,
                    itt_gen: Arc::new(IttGen::new(
                        hdr.get_initiator_task_tag().get().wrapping_add(1).into(),
                    )),
                })
            })
            .value()
            .clone();

        sess.insert_connection(cid, conn, hdr.stat_sn.get())?;

        Ok(tsih)
    }

    /// Add a TCP connection to an existing session.
    pub async fn add_connection_to_session(
        &self,
        tsih: Tsih,
        cid: Cid,
        conn: Arc<ClientConnection>,
    ) -> Result<()> {
        self.session(tsih)?.attach(cid, conn).await
    }
}
