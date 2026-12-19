// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{fmt::Debug, sync::Arc};

use anyhow::{Result, bail};
use bytes::{Bytes, BytesMut};
use tracing::{debug, warn};

use super::ClientConnection;
use crate::{
    client::{
        exchange::PendingRequest,
        pdu_connection::FromBytes,
        transport::{IncomingPdu, RawPdu},
    },
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
        data_fromat::{PduResponse, ZeroCopyType},
        nop::response::NopInResponse,
    },
};

impl ClientConnection {
    pub(crate) async fn read_response_raw<T: BasicHeaderSegment + Debug>(
        &self,
        pending: &mut PendingRequest,
    ) -> Result<(PduResponse<T>, Bytes)> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        self.ensure_active()?;

        let RawPdu { header, payload } = tokio::select! {
            biased;
            response = pending.recv() => response?,
            _ = self.cancel.cancelled() => bail!("cancelled"),
        };

        Ok((
            PduResponse::<T>::from_header_slice(header, &self.cfg),
            payload,
        ))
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
        if let Err(error) = pdu.parse_with_buff(&data) {
            self.poison(format!("invalid response PDU: {error}"));
            return Err(error);
        }
        Ok(pdu)
    }

    pub(super) async fn read_loop(self: Arc<Self>) -> Result<()> {
        #[cfg(feature = "profiling-puffin")]
        profiling::function_scope!();
        let mut scratch =
            BytesMut::with_capacity(self.cfg.login.flow.first_burst_length as usize);

        loop {
            #[cfg(feature = "profiling-puffin")]
            profiling::finish_frame!();
            self.ensure_active()?;
            let IncomingPdu {
                itt,
                unsolicited_nop,
                pdu,
            } = self.transport.read_pdu(&mut scratch).await?;
            if unsolicited_nop
                && self.try_handle_unsolicited_nop_in(pdu.header, &pdu.payload)
            {
                continue;
            }

            let result = tokio::select! {
                _ = self.cancel.cancelled() => bail!("cancelled"),
                result = self.pending.deliver(itt, pdu) => result,
            };
            if result.is_ok() {
                continue;
            }

            // When not bound to a session (e.g. during SendTargets discovery),
            // silently discard unsolicited PDUs that we cannot route.
            if self.session_ref.get().is_none() {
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

        let Some(session_ref) = self.session_ref.get().cloned() else {
            warn!("NOP-In: missing session binding; cannot auto-reply");
            return false;
        };
        let Some(session) = session_ref.session.upgrade() else {
            warn!("NOP-In: session dropped; cannot auto-reply");
            return false;
        };

        tokio::spawn(async move {
            let result = session.execute_nop_reply(session_ref.cid, pdu).await;
            if let Err(error) = result {
                warn!("NOP-In auto-reply failed: {error}");
            } else {
                debug!(
                    "NOP-In auto-replied (TSIH={}, CID={})",
                    session.tsih, session_ref.cid
                );
            }
        });

        true
    }
}
