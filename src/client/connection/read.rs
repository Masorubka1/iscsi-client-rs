// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{fmt::Debug, sync::Arc};

use anyhow::{Result, bail};
use bytes::Bytes;
use tracing::{debug, warn};

use super::{ClientConnection, recovery::ReceiptLog};
use crate::{
    client::{
        exchange::PendingRequest,
        pdu_connection::FromBytes,
        transport::{IncomingPdu, PduReader, RawPdu},
    },
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
        data_fromat::{PduResponse, ZeroCopyType},
        nop::response::NopInResponse,
        opcode::Opcode,
        reject::response::RejectPdu,
    },
};

impl ClientConnection {
    pub(crate) fn recycle_read_buffer(&self, data: Vec<u8>) {
        self.transport.read_buffers.put(data);
    }

    pub(crate) fn recycle_read_segments(&self, segments: &mut Vec<Bytes>) {
        for segment in segments.drain(..) {
            self.transport.read_buffers.put_segment(segment);
        }
    }

    pub(crate) async fn read_response_raw<T: BasicHeaderSegment + Debug>(
        &self,
        pending: &mut PendingRequest,
    ) -> Result<(PduResponse<T>, Bytes)> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        // No race against cancellation is needed: a cancelled connection
        // shuts its socket down, the read loop fails and poisons the
        // connection, which closes every response queue.
        let RawPdu {
            header,
            payload,
            header_verified,
        } = match self.receive(pending).await {
            // Report why the connection died rather than the symptom.
            Err(error)
                if self.is_poisoned() && !error.is::<crate::client::TaskAborted>() =>
            {
                bail!("{}", self.failure_reason())
            },
            response => response?,
        };

        let mut pdu = PduResponse::<T>::from_header_slice(header, &self.cfg);
        if header_verified {
            pdu.header_digest_consumed();
        }
        Ok((pdu, payload))
    }

    /// Wait for the next reply. On a bound ERL1 connection a long silence
    /// triggers a NOP-Out status probe, which exposes a lost final status;
    /// if nothing arrives after the probe either, the connection is poisoned.
    async fn receive(&self, pending: &mut PendingRequest) -> Result<RawPdu> {
        let probing = self.recovery.get().is_some()
            && self.is_bound()
            && !self.quiesced.load(std::sync::atomic::Ordering::Acquire);
        if !probing {
            return pending.recv().await;
        }

        let timeout = self.cfg.runtime.timeout_connection;
        if let Ok(result) = tokio::time::timeout(timeout / 2, pending.recv()).await {
            return result;
        }
        if let Err(error) = self.probe_status().await {
            self.poison(format!("status probe failed: {error}"));
            return Err(error);
        }
        match tokio::time::timeout(timeout, pending.recv()).await {
            Ok(result) => result,
            Err(_) => {
                self.poison("ERL1 response timeout after status probe");
                bail!("ERL1 response timeout after status probe")
            },
        }
    }

    fn failure_reason(&self) -> &str {
        self.failure
            .get()
            .map_or("connection cancelled", String::as_str)
    }

    pub(crate) async fn read_response<
        T: BasicHeaderSegment + FromBytes + Debug + ZeroCopyType,
    >(
        &self,
        pending: &mut PendingRequest,
    ) -> Result<PduResponse<T>> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let (mut pdu, data) = self.read_response_raw(pending).await?;
        if pdu.opcode()? == Opcode::Reject {
            bail!(
                "target rejected PDU, reason {:#04x}",
                pdu.rebind_pdu::<RejectPdu>()?.header_view()?.reason.raw()
            );
        }
        if let Err(error) = pdu.parse_owned(data) {
            self.poison(format!("invalid response PDU: {error}"));
            return Err(error);
        }
        Ok(pdu)
    }

    pub(super) async fn read_loop(self: &Arc<Self>, mut reader: PduReader) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();

        let mut receipts = ReceiptLog::default();
        loop {
            #[cfg(feature = "profiling-puffin")]
            profiling::finish_frame!();
            self.ensure_active()?;
            let mut incoming = reader.read_pdu().await?;
            if self.recovery.get().is_some()
                && !self.recover_incoming(&mut receipts, &mut incoming).await?
            {
                continue;
            }
            let IncomingPdu {
                itt,
                unsolicited_nop,
                pdu,
            } = incoming;
            if unsolicited_nop
                && self.try_handle_unsolicited_nop_in(pdu.header, &pdu.payload)
            {
                continue;
            }

            let result = tokio::select! {
                biased;
                result = self.pending.deliver(itt, pdu) => result,
                _ = self.cancel.cancelled() => bail!("cancelled"),
            };
            if result.is_ok() {
                continue;
            }

            // When not bound to a session (e.g. during SendTargets discovery),
            // silently discard unsolicited PDUs that we cannot route.
            if !self.is_bound() {
                debug!("discarding unsolicited PDU itt={} (no pool binding)", itt);
                continue;
            }

            return result;
        }
    }

    fn try_handle_unsolicited_nop_in(
        self: &Arc<Self>,
        header: [u8; HEADER_LEN],
        payload: &Bytes,
    ) -> bool {
        #[cfg(feature = "profiling-puffin")]
        profiling::scope!("try_handle_unsolicited_nop_in");
        let mut pdu = PduResponse::<NopInResponse>::from_header_slice(header, &self.cfg);

        let target_task_tag = {
            let header = match pdu.header_view() {
                Ok(header) => header,
                Err(error) => {
                    warn!("NOP-In header_view failed: {error}");
                    return false;
                },
            };
            header.target_task_tag.get()
        };

        if let Err(error) = pdu.parse_with_buff(payload) {
            debug!("NOP-In parse failed (probably other opcode): {error}");
            return false;
        }

        if target_task_tag == u32::MAX {
            debug!("NOP-In (TTT=0xffffffff): reply not required");
            return true;
        }

        let (cid, session) = match self.bound_session() {
            Ok(binding) => binding,
            Err(error) => {
                warn!("NOP-In: {error}; cannot auto-reply");
                return false;
            },
        };

        tokio::spawn(async move {
            match session.execute_nop_reply(cid, pdu).await {
                Ok(_) => debug!("NOP-In auto-replied (TSIH={}, CID={cid})", session.tsih),
                Err(error) => warn!("NOP-In auto-reply failed: {error}"),
            }
        });

        true
    }
}
