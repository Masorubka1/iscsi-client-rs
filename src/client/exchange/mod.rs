//! Request and response I/O scoped to a single state machine execution.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

mod pending;
use std::{fmt::Debug, sync::Arc};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
pub use pending::TaskAborted;
pub(in crate::client) use pending::{PendingRequest, PendingRequests};

use super::{
    connection::ClientConnection,
    pdu_connection::{FromBytes, ToBytes},
};
use crate::models::{
    command::request::ScsiCommandRequest,
    common::{BasicHeaderSegment, HEADER_LEN},
    data::request::ScsiDataOut,
    data_fromat::{PduRequest, PduResponse, ZeroCopyType},
    identifiers::Itt,
    login::{request::LoginRequest, response::LoginResponse},
    logout::request::LogoutRequest,
};

/// An execution starts idle. The first request binds its response queue to
/// the originating connection until the exchange is dropped.
#[derive(Debug, Default)]
pub struct Exchange {
    active: Option<ActiveRequest>,
}

#[derive(Debug)]
struct ActiveRequest {
    conn: Arc<ClientConnection>,
    pending: PendingRequest,
}

impl Exchange {
    /// Each login step completes before the next step reuses its ITT.
    pub(crate) async fn login(
        &mut self,
        conn: &Arc<ClientConnection>,
        itt: Itt,
        pdu: PduRequest<LoginRequest>,
    ) -> Result<PduResponse<LoginResponse>> {
        self.start(conn, itt, pdu).await?;
        let response = self.recv().await;
        self.finish();
        response
    }

    pub(crate) fn finish(&mut self) {
        self.active = None;
    }

    pub(crate) async fn start(
        &mut self,
        conn: &Arc<ClientConnection>,
        itt: Itt,
        pdu: impl ToBytes<Header = [u8; HEADER_LEN], Body = Bytes> + Debug,
    ) -> Result<()> {
        self.begin(conn, conn.send_request(itt, pdu)).await
    }

    pub(crate) async fn start_scsi(
        &mut self,
        conn: &Arc<ClientConnection>,
        pdu: PduRequest<ScsiCommandRequest>,
    ) -> Result<()> {
        let h = pdu.header_view()?;
        let itt = h.get_initiator_task_tag();
        let lun = h.lun.get().into();
        let cmd_sn = h.cmd_sn.get().into();
        ensure!(!h.opcode.i(), "expected a numbered SCSI command");
        self.start(conn, itt, pdu).await?;
        self.request()?.pending.mark_sent(lun, cmd_sn);
        Ok(())
    }

    pub(crate) async fn logout(
        &mut self,
        conn: &Arc<ClientConnection>,
        itt: Itt,
        pdu: PduRequest<LogoutRequest>,
    ) -> Result<()> {
        self.begin(conn, conn.send_logout(itt, pdu)).await
    }

    async fn begin(
        &mut self,
        conn: &Arc<ClientConnection>,
        send: impl Future<Output = Result<PendingRequest>>,
    ) -> Result<()> {
        ensure!(self.active.is_none(), "exchange already active");
        let pending = send.await?;
        self.active = Some(ActiveRequest {
            conn: conn.clone(),
            pending,
        });
        Ok(())
    }

    fn request(&mut self) -> Result<&mut ActiveRequest> {
        self.active.as_mut().context("no active exchange")
    }

    pub(crate) async fn send_data(
        &mut self,
        pdu: ScsiDataOut,
        chunk: &[u8],
    ) -> Result<()> {
        self.request()?.conn.send_data_out(pdu, chunk).await
    }

    pub(crate) async fn recv_raw<T: BasicHeaderSegment + Debug>(
        &mut self,
    ) -> Result<(PduResponse<T>, Bytes)> {
        let request = self.request()?;
        request.conn.read_response_raw(&mut request.pending).await
    }

    pub(crate) async fn recv<T: BasicHeaderSegment + FromBytes + Debug + ZeroCopyType>(
        &mut self,
    ) -> Result<PduResponse<T>> {
        let request = self.request()?;
        request.conn.read_response(&mut request.pending).await
    }
}
