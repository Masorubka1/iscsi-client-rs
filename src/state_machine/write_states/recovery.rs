// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Keep accepting recovery R2Ts until the target sends command status.

use std::{collections::BTreeMap, sync::atomic::Ordering};

use anyhow::{Result, bail, ensure};
use bytes::Bytes;

use super::{
    Exchange, PduResponse, ReadyToTransfer, ScsiCommandResponse, Start, Ttt, WriteCtx,
    send_window,
};
use crate::models::{
    opcode::Opcode,
    parse::Pdu,
    reject::{reject_description::RejectReason, response::RejectPdu},
    snack::{SnackRejected, SnackRequestBuilder},
};

#[derive(Default)]
struct Windows {
    next: u32,
    covered: u32,
    pending: BTreeMap<u32, PduResponse<ReadyToTransfer>>,
}

impl Windows {
    async fn accept(
        &mut self,
        ctx: &mut WriteCtx<'_, impl AsRef<[u8]> + Send + Sync>,
        io: &mut Exchange,
        mut request: PduResponse<ReadyToTransfer>,
    ) -> Result<()> {
        let sn = request.header_view()?.r2t_sn.get();
        if sn < self.next || self.pending.contains_key(&sn) {
            return Ok(());
        }
        ensure!(
            sn < u32::MAX
                && sn - self.next
                    < u32::from(ctx.link.conn.cfg.login.write_flow.max_outstanding_r2t),
            "R2TSN {sn} outside negotiated window"
        );
        if sn > self.covered {
            ctx.link
                .conn
                .send_snack(
                    SnackRequestBuilder::data(ctx.itt, self.covered, sn - self.covered)
                        .exp_stat_sn(ctx.link.exp_stat_sn.load(Ordering::SeqCst).into()),
                )
                .await?;
        }
        self.covered = self.covered.max(sn + 1);
        if sn != self.next {
            self.pending.insert(sn, request);
            return Ok(());
        }
        loop {
            let h = request.header_view()?;
            let offset = h.buffer_offset.get() as usize;
            let len = h.desired_data_transfer_length.get() as usize;
            let end = offset
                .checked_add(len)
                .ok_or_else(|| anyhow::anyhow!("R2T range overflow"))?;
            ensure!(
                len > 0 && len <= ctx.peer_max_burst() && end <= ctx.total_bytes,
                "invalid R2T range {offset}..{end}"
            );
            ensure!(
                offset == ctx.sent_bytes || end <= ctx.sent_bytes,
                "R2T leaves a gap or overlaps unsent data"
            );
            let tag = Ttt::new(h.target_transfer_tag.get())?;
            send_window(ctx, io, h.lun.get(), tag.get(), offset, len).await?;
            // A recovery R2T has a new R2TSN but covers previously sent bytes.
            ctx.sent_bytes = ctx.sent_bytes.max(end);
            self.next += 1;
            let Some(next) = self.pending.remove(&self.next) else {
                return Ok(());
            };
            request = next;
        }
    }
}

pub(super) async fn receive(
    ctx: &mut WriteCtx<'_, impl AsRef<[u8]> + Send + Sync>,
    io: &mut Exchange,
    first_burst: usize,
    cmd_sn: u32,
) -> Result<PduResponse<ScsiCommandResponse>> {
    let mut windows = Windows::default();
    let mut retries = 0;
    let mut rejected = false;
    loop {
        let (pdu, data): (PduResponse<Pdu>, Bytes) = io.recv_raw().await?;
        match pdu.opcode()? {
            Opcode::ReadyToTransfer => {
                let mut request = pdu.rebind_pdu::<ReadyToTransfer>()?;
                request.parse_owned(data)?;
                windows.accept(ctx, io, request).await?;
            },
            Opcode::ScsiCommandResp => {
                let mut response = pdu.rebind_pdu::<ScsiCommandResponse>()?;
                response.parse_owned(data)?;
                let h = response.header_view()?;
                ctx.link
                    .conn
                    .complete_status(&ctx.link.exp_stat_sn, h.stat_sn.get());
                if rejected {
                    return Err(SnackRejected("R2T").into());
                }
                if h.is_good() {
                    ensure!(
                        ctx.sent_bytes == ctx.total_bytes && windows.pending.is_empty(),
                        "WRITE status before complete data transfer"
                    );
                }
                return Ok(response);
            },
            Opcode::Reject => {
                let mut reject = pdu.rebind_pdu::<RejectPdu>()?;
                reject.parse_owned(data)?;
                let original = RejectPdu::original(reject.data()?)?;
                let reason = reject.header_view()?.reason.raw();
                match original.opcode {
                    Opcode::SnackReq => {
                        rejected = true;
                    },
                    Opcode::ScsiCommandReq
                        if RejectReason::from_u8(reason)
                            == RejectReason::DataDigestError
                            && windows.covered == 0
                            && first_burst > 0
                            && retries < 3
                            && original.cmd_sn == Some(cmd_sn) =>
                    {
                        retries += 1;
                        Start::transmit(ctx, io, first_burst, Some(cmd_sn)).await?;
                        Start::unsolicited(ctx, io, first_burst).await?;
                    },
                    _ => {
                        ctx.link.conn.poison("unrecoverable WRITE reject");
                        bail!("WRITE rejected, reason {reason:#x}");
                    },
                }
            },
            other => bail!("unexpected WRITE PDU {other:?}"),
        }
    }
}
