// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::fmt::Debug;

use anyhow::Result;
use bytes::Bytes;
use tracing::debug;

use super::ClientConnection;
use crate::{
    client::{
        exchange::PendingRequest, pdu_connection::ToBytes, transport::is_timeout_error,
    },
    models::{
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
        mut request: impl ToBytes<Header = [u8; HEADER_LEN], Body = Bytes> + Debug,
    ) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        self.ensure_active()?;

        let (header, data) = request
            .to_bytes(self.cfg.login.flow.max_recv_data_segment_length as usize)?;
        debug!("Size_header: {} Size_data: {}", header.len(), data.len());

        self.transport
            .write_pdu(header, &data, self.recovery.get().map(|w| w.ack.as_ref()))
            .await
            .inspect_err(|error| self.write_error(error))
    }

    pub(in crate::client) async fn send_data_out(
        &self,
        mut pdu: ScsiDataOut,
        chunk: &[u8],
    ) -> Result<()> {
        self.ensure_active()?;
        anyhow::ensure!(
            !chunk.is_empty()
                && chunk.len() <= 0xff_ffff
                && chunk.len()
                    <= self.cfg.login.flow.max_recv_data_segment_length as usize,
            "invalid Data-Out length"
        );
        pdu.set_data_length_bytes(chunk.len() as u32);
        let mut header = [0; HEADER_LEN];
        pdu.to_bhs_bytes(&mut header)?;
        self.transport
            .write_data_out(header, chunk, self.recovery.get().map(|w| w.ack.as_ref()))
            .await
            .inspect_err(|error| self.write_error(error))
    }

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
        request: PduRequest<LogoutRequest>,
    ) -> Result<PendingRequest> {
        let pending = self.pending.register(itt)?;
        self.send(request).await?;
        Ok(pending)
    }
}
