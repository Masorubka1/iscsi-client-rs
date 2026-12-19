//! Task management requests stay on the original connection and are never
//! replayed.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::sync::atomic::Ordering;

use anyhow::{Result, ensure};

use super::{Connection, Session};
use crate::models::{
    common::HEADER_LEN,
    data_fromat::PduRequest,
    identifiers::{Cid, Itt, Lun},
    task_management::{
        request::{TaskManagementRequest, TaskManagementRequestBuilder},
        response::{TaskManagementResponse, TaskManagementResponseCode},
    },
};

impl Session {
    /// Abort a pending READ, WRITE or TUR on its original CID (RFC 7143 §11.5).
    /// The caller must keep polling the original operation until completion.
    /// A target refusal leaves that operation registered.
    pub async fn abort_task(
        &self,
        cid: Cid,
        referenced_itt: Itt,
    ) -> Result<TaskManagementResponseCode> {
        let connection = self.connection(cid)?;
        let conn = &connection.conn;
        let task = conn.pending.task(referenced_itt)?;
        let itt = self.itt_gen.fetch_inc();
        ensure!(
            itt != referenced_itt,
            "TMF tag conflicts with the original task"
        );
        let request = TaskManagementRequestBuilder::abort_task(
            task.lun,
            itt,
            referenced_itt,
            task.cmd_sn,
        );
        let code = self.send_tmf(&connection, request).await?;
        if code == TaskManagementResponseCode::FunctionComplete {
            conn.pending.complete_abort(task);
        }
        Ok(code)
    }

    /// Reset the logical unit on the target, affecting all initiators.
    /// Keep polling outstanding commands until they finish. Only a successful
    /// reset concludes outstanding tasks on this LUN across the session's CIDs.
    pub async fn logical_unit_reset(
        &self,
        cid: Cid,
        lun: Lun,
    ) -> Result<TaskManagementResponseCode> {
        // Drain command submissions, not commands. Existing writes must still
        // answer R2Ts while the target processes the reset (RFC 7143 §4.2.3.3).
        let _exclusive = self.submission.write().await;
        let connection = self.connection(cid)?;
        let request = TaskManagementRequestBuilder::logical_unit_reset(
            lun,
            self.itt_gen.fetch_inc(),
        );
        let code = self.send_tmf(&connection, request).await?;
        if code == TaskManagementResponseCode::FunctionComplete {
            for entry in self.conns.iter() {
                entry.conn.pending.complete_reset(lun);
            }
        }
        Ok(code)
    }

    async fn send_tmf(
        &self,
        connection: &Connection,
        request: TaskManagementRequestBuilder,
    ) -> Result<TaskManagementResponseCode> {
        let conn = &connection.conn;
        let itt = request.header.initiator_task_tag.get().into();
        let request = request
            .cmd_sn(self.cmd_sn.load(Ordering::SeqCst).into())
            .exp_stat_sn(connection.exp_stat_sn.load(Ordering::SeqCst).into());
        let mut header = [0; HEADER_LEN];
        request.header.to_bhs_bytes(&mut header)?;
        let pdu = PduRequest::<TaskManagementRequest>::new_request(header, &conn.cfg);
        let mut pending = conn.send_request(itt, pdu).await?;
        let response = conn
            .read_response::<TaskManagementResponse>(&mut pending)
            .await?;
        let mut bhs = response.header_buf;
        let header = TaskManagementResponse::from_bhs_bytes(&mut bhs)?;
        let code = header.response_code()?;
        connection
            .exp_stat_sn
            .store(header.stat_sn.get().wrapping_add(1), Ordering::SeqCst);
        Ok(code)
    }
}
