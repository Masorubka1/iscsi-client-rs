// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Per-connection StatSN tracking for ERL1 (RFC 7143 §§7.8–7.9).
//! Receipt and acknowledgement differ when a READ is still missing data.

use std::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering},
};

use anyhow::{Context, Result, bail, ensure};

use super::ClientConnection;
use crate::{
    cfg::enums::Digest,
    client::transport::IncomingPdu,
    models::{
        async_message::AsyncEvent,
        common::HEADER_LEN,
        data_fromat::PduRequest,
        identifiers::Itt,
        logout::common::LogoutReason,
        nop::request::{NopOutRequest, NopOutRequestBuilder},
        opcode::Opcode,
        parse::Pdu,
        reject::{reject_description::RejectReason, response::RejectPdu},
        snack::{SnackRejected, SnackRequest, SnackRequestBuilder},
    },
};

mod status;
pub(super) use status::{ReceiptLog, StatusWindow};

impl ClientConnection {
    /// Abandoning a transfer without its final status leaves the connection
    /// unable to advance ExpStatSN. A concluded task can fail independently.
    pub(crate) fn transfer_error(&self, error: &anyhow::Error) {
        if !error.is::<crate::client::TaskAborted>() && !error.is::<SnackRejected>() {
            self.poison(format!("ERL1 recovery failed: {error}"));
        }
    }

    pub(crate) fn erl1(&self) -> bool {
        self.cfg.login.recovery.error_recovery_level == 1
    }

    pub(crate) fn track_status(&self, ack: &Arc<AtomicU32>) {
        if self.erl1() {
            self.recovery
                .get_or_init(|| Box::new(StatusWindow::new(ack.clone())));
        }
    }

    pub(crate) fn complete_status(&self, ack: &AtomicU32, sn: u32) {
        if let Some(window) = self.recovery.get() {
            window.complete(sn);
        } else {
            ack.store(sn.wrapping_add(1), Ordering::SeqCst);
        }
    }

    pub(crate) async fn send_snack(&self, snack: SnackRequestBuilder) -> Result<()> {
        let mut header = [0; HEADER_LEN];
        snack.header.to_bhs_bytes(&mut header)?;
        self.send(PduRequest::<SnackRequest>::new_request(header, &self.cfg))
            .await
    }

    /// One solicited NOP-In exposes a lost final status even on an idle
    /// connection. All stalled exchanges share the same probe.
    pub(super) async fn probe_status(&self) -> Result<()> {
        let Ok((_, session)) = self.bound_session() else {
            return Ok(());
        };
        let window = self.recovery.get().expect("ERL1 initialized");
        let Some(itt) = window.start_probe(|| session.itt_gen.fetch_inc()) else {
            return Ok(());
        };
        let mut header = [0; HEADER_LEN];
        NopOutRequestBuilder::new()
            .immediate()
            .cmd_sn(session.cmd_sn.load(Ordering::SeqCst))
            .exp_stat_sn(window.ack.load(Ordering::SeqCst))
            .initiator_task_tag(itt)
            .target_task_tag(NopOutRequest::DEFAULT_TAG)
            .header
            .to_bhs_bytes(&mut header)?;
        self.send(PduRequest::<NopOutRequest>::new_request(header, &self.cfg))
            .await
    }

    /// React to an Async Message from the target (RFC 7143 §11.9.1).
    fn handle_event(&self, event: AsyncEvent) -> Result<()> {
        let binding = || self.bound_session().context("Async Message");
        match event {
            AsyncEvent::Scsi | AsyncEvent::Vendor => {
                tracing::warn!(?event, "asynchronous target notification")
            },
            AsyncEvent::RequestLogout => {
                let (local, session) = binding()?;
                self.quiesce_writes();
                // The socket reader must remain available for Logout Response.
                tokio::spawn(async move {
                    if let Err(error) = session
                        .logout(LogoutReason::CloseConnection, Some(local))
                        .await
                        && let Some(connection) = session.conns.get(&local)
                    {
                        connection
                            .value()
                            .conn
                            .poison(format!("target requested logout failed: {error}"));
                    }
                });
            },
            AsyncEvent::DropConnection(cid) => {
                let (_, session) = binding()?;
                if let Some(connection) = session.conns.get(&cid) {
                    connection.value().conn.poison("target dropped connection");
                }
            },
            AsyncEvent::DropSession => {
                let (_, session) = binding()?;
                for connection in session.conns.iter() {
                    connection.value().conn.poison("target dropped session");
                }
            },
            AsyncEvent::Unsupported(code) => {
                bail!("unsupported asynchronous event {code}")
            },
        }
        Ok(())
    }

    /// ERL1 filter applied by the read loop to every incoming PDU.
    ///
    /// Tracks StatSN, requests retransmission of missing or corrupt statuses
    /// and consumes PDUs that the connection handles itself (probe replies,
    /// Async Messages, Data-Out digest Rejects). Returns whether the PDU should
    /// still be delivered to its exchange; a Reject is re-addressed to the
    /// ITT of the PDU it rejects.
    pub(super) async fn recover_incoming(
        &self,
        receipts: &mut ReceiptLog,
        incoming: &mut IncomingPdu,
    ) -> Result<bool> {
        let window = self.recovery.get().expect("ERL1 initialized");
        let header = Pdu::from_bhs_bytes(&mut incoming.pdu.header)?;
        let Some(sn) = header.status_sn()? else {
            // The READ state machine verifies each Data-In by DataSN.
            return Ok(true);
        };
        // R2T and unsolicited NOP-In carry StatSN without consuming it.
        let numbered =
            !matches!(header, Pdu::ReadyToTransfer(_)) && !incoming.unsolicited_nop;
        let replacement = matches!(header, Pdu::ScsiDataIn(_))
            || matches!(&header, Pdu::ScsiCommandResponse(h) if h.snack_tag.get() != 0);
        let (data, corrupt) = if matches!(header, Pdu::ScsiDataIn(_)) {
            // Even a Data-In with S set uses DataSN for digest recovery.
            (&[][..], false)
        } else {
            header.recovery_data(
                &incoming.pdu.payload,
                self.cfg.login.integrity.header_digest == Digest::CRC32C,
                self.cfg.login.integrity.data_digest == Digest::CRC32C,
            )?
        };
        if corrupt && !numbered {
            return Ok(false);
        }
        let status::Verdict { deliver, snack } = receipts.observe(
            window,
            sn,
            incoming.itt,
            status::StatusKind {
                numbered,
                corrupt,
                replacement,
            },
            self.cfg
                .runtime
                .response_queue_capacity
                .saturating_add(self.pending.inflight_count()),
        )?;
        if let Some(snack) = snack {
            self.send_snack(snack).await?;
        }
        if !deliver || corrupt {
            return Ok(false);
        }
        match header {
            Pdu::NopInResponse(_) if numbered && window.finish_probe(incoming.itt) => {
                window.complete(sn);
                return Ok(false);
            },
            Pdu::AsyncMessage(message) => {
                window.complete(sn);
                self.handle_event(message.notification())?;
                return Ok(false);
            },
            Pdu::RejectPdu(reject) => {
                let original = RejectPdu::original(data)?;
                let reason = reject.reason.raw();
                let digest_error =
                    RejectReason::from_u8(reason) == RejectReason::DataDigestError;
                window.complete(sn);
                if original.opcode == Opcode::ScsiDataOut && digest_error {
                    // Only a new Recovery R2T authorizes another Data-Out.
                    return Ok(false);
                }
                ensure!(
                    original.itt.get() != Itt::RESERVED,
                    "connection-level SNACK rejected, reason {reason:#x}"
                );
                incoming.itt = original.itt;
                if original.opcode == Opcode::ScsiCommandReq && !digest_error {
                    bail!("command rejected, CmdSN gap (reason {reason:#x})");
                }
            },
            _ => {},
        }
        Ok(true)
    }
}
