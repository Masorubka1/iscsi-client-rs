// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{
    fmt::Debug,
    sync::atomic::{AtomicU32, Ordering},
};

use anyhow::Result;
use bytes::Bytes;
use tokio::net::tcp::OwnedWriteHalf;
use tracing::debug;

use super::{ClientConnection, submission::Submission};
use crate::{
    client::{
        exchange::PendingRequest, pdu_connection::ToBytes, transport::is_timeout_error,
    },
    models::{
        command::request::ScsiCommandRequest,
        common::{BasicHeaderSegment, HEADER_LEN},
        data::request::ScsiDataOut,
        data_fromat::PduRequest,
        identifiers::Itt,
        logout::request::LogoutRequest,
    },
};

impl ClientConnection {
    /// Optionally half-close the write side (send FIN). This is irreversible.
    /// Useful for full shutdown after draining. The reader will still consume
    /// any remaining inbound PDUs until EOF.
    pub(crate) async fn half_close_writes(&self) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        self.transport.half_close_writes().await
    }

    /// Send a PDU without registering a new exchange (e.g. Data-Out).
    pub(crate) async fn send(
        &self,
        request: impl ToBytes<Header = [u8; HEADER_LEN], Body = Bytes> + Debug,
    ) -> Result<()> {
        self.write_request(&mut *self.transport.writer().await, request)
            .await
    }

    async fn write_request(
        &self,
        writer: &mut OwnedWriteHalf,
        mut request: impl ToBytes<Header = [u8; HEADER_LEN], Body = Bytes> + Debug,
    ) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        self.ensure_active()?;

        let (header, data) = request
            .to_bytes(self.cfg.login.flow.max_recv_data_segment_length as usize)?;
        debug!("Size_header: {} Size_data: {}", header.len(), data.len());

        self.transport
            .write_pdu(writer, header, &data, self.live_exp_stat_sn())
            .await
            .inspect_err(|error| self.write_error(error))
    }

    pub(in crate::client) async fn send_data_out(
        &self,
        mut pdu: ScsiDataOut,
        chunk: &[u8],
    ) -> Result<()> {
        anyhow::ensure!(!chunk.is_empty(), "empty Data-Out");
        self.send_scsi(&mut pdu, &mut [0; HEADER_LEN], chunk).await
    }

    /// Allocate CmdSN under the same writer that sends the command. Keep
    /// admission through mark_sent so a reset sees every completed submission.
    pub(in crate::client) async fn send_command(
        &self,
        next: &AtomicU32,
        mut command: ScsiCommandRequest,
        header: &mut [u8; HEADER_LEN],
        data: &[u8],
    ) -> Result<(PendingRequest, u32)> {
        let _admission = self.begin_submission().await?;
        let writer = self.transport.writer().await;
        self.ensure_writable()?;
        let mut submission = Submission::new(writer, next);
        command.cmd_sn.set(submission.cmd_sn);
        let pending = self.pending.register_scsi(
            command.get_initiator_task_tag(),
            command.lun.get().into(),
            submission.cmd_sn.into(),
        )?;
        self.ensure_writable()?;
        self.write_scsi(submission.writer(), &mut command, header, data)
            .await?;
        pending.mark_sent();
        Ok((pending, submission.cmd_sn))
    }

    pub(crate) async fn send_scsi(
        &self,
        pdu: &mut (impl BasicHeaderSegment + Send),
        header: &mut [u8; HEADER_LEN],
        data: &[u8],
    ) -> Result<()> {
        self.write_scsi(&mut *self.transport.writer().await, pdu, header, data)
            .await
    }

    async fn write_scsi(
        &self,
        writer: &mut OwnedWriteHalf,
        pdu: &mut (impl BasicHeaderSegment + Send),
        header: &mut [u8; HEADER_LEN],
        data: &[u8],
    ) -> Result<()> {
        self.ensure_active()?;
        let max_segment = self.cfg.login.flow.max_recv_data_segment_length as usize;
        anyhow::ensure!(
            pdu.get_ahs_length_bytes() == 0 && data.len() <= max_segment,
            "invalid SCSI segment length"
        );
        pdu.set_data_length_bytes(data.len() as u32);
        anyhow::ensure!(
            pdu.get_data_length_bytes() == data.len(),
            "SCSI data length overflow"
        );
        pdu.to_bhs_bytes(header)?;
        self.transport
            .write_scsi(writer, *header, data, self.live_exp_stat_sn())
            .await
            .inspect_err(|error| self.write_error(error))
    }

    /// Under ERL1 ExpStatSN can advance while a PDU waits for the socket, so
    /// the transport refreshes it from this counter just before writing.
    fn live_exp_stat_sn(&self) -> Option<&AtomicU32> {
        self.recovery.get().map(|window| window.ack.as_ref())
    }

    /// Under ERL1 any failed write leaves StatSN tracking uncertain, so the
    /// connection is poisoned. Otherwise only a timeout is fatal.
    fn write_error(&self, error: &anyhow::Error) {
        if self.erl1() {
            self.poison(format!("failed to send PDU: {error}"));
        } else if is_timeout_error(error) {
            self.poison(format!("write PDU timeout: {error}"));
        }
    }

    pub(crate) async fn send_request(
        &self,
        itt: Itt,
        request: impl ToBytes<Header = [u8; HEADER_LEN], Body = Bytes> + Debug,
    ) -> Result<PendingRequest> {
        let pending = self.pending.register(itt)?;
        // Register before checking the gate so shutdown cannot miss a new command.
        self.ensure_writable()?;
        self.send(request).await?;
        Ok(pending)
    }

    /// Logout is the final exchange after admission of new commands has
    /// stopped.
    pub(crate) async fn send_logout(
        &self,
        itt: Itt,
        mut request: PduRequest<LogoutRequest>,
        next: Option<&AtomicU32>,
    ) -> Result<PendingRequest> {
        let _admission = self.begin_submission().await?;
        let mut writer = self.transport.writer().await;
        if let Some(next) = next {
            request
                .header_view_mut()?
                .cmd_sn
                .set(next.load(Ordering::SeqCst));
        }
        let pending = self.pending.register(itt)?;
        self.write_request(&mut writer, request).await?;
        Ok(pending)
    }
}
