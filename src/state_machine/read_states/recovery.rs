// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Ordered READ recovery. Hold later PDUs until all earlier DataSNs are valid.

use std::{collections::BTreeMap, sync::atomic::Ordering};

use anyhow::{Result, ensure};
use bytes::Bytes;

use super::{Exchange, ReadBuffer, ReadCtx, ScsiCommandResponse, ScsiDataIn};
use crate::models::{
    common::BasicHeaderSegment,
    data_fromat::{DataDigestMismatch, PduResponse},
    identifiers::Ttt,
    opcode::Opcode,
    parse::Pdu,
    reject::response::RejectPdu,
    snack::{SnackRejected, SnackRequestBuilder},
};

#[derive(Default)]
struct Recovery {
    next: u32,
    // Every DataSN below this point has arrived or was already requested.
    covered: u32,
    buffered: BTreeMap<u32, PduResponse<ScsiDataIn>>,
    buffered_bytes: usize,
    retries: BTreeMap<u32, u8>,
    end: Option<u32>,
    acknowledged: (u32, usize),
    tag: u32,
    rejected: bool,
    status: Option<u32>,
}

impl Recovery {
    async fn request(
        &self,
        ctx: &ReadCtx<'_, impl ReadBuffer>,
        start: u32,
        count: u32,
    ) -> Result<()> {
        ctx.link
            .conn
            .send_snack(
                SnackRequestBuilder::data(ctx.itt, start, count)
                    .exp_stat_sn(ctx.link.exp_stat_sn.load(Ordering::SeqCst).into()),
            )
            .await
    }

    async fn cover_gap(
        &mut self,
        ctx: &ReadCtx<'_, impl ReadBuffer>,
        until: u32,
    ) -> Result<()> {
        if until > self.covered {
            ensure!(until <= ctx.read_len, "implausible DataSN gap");
            self.request(ctx, self.covered, until - self.covered)
                .await?;
            self.covered = until;
        }
        Ok(())
    }

    // Drop only the unacknowledged suffix when a run cannot be buffered.
    // The target may change segment boundaries and must return tagged status.
    async fn resegment(&mut self, ctx: &mut ReadCtx<'_, impl ReadBuffer>) -> Result<()> {
        ensure!(self.tag < 3, "R-Data recovery exhausted");
        self.tag += 1;
        self.status = None;
        self.next = self.acknowledged.0;
        self.covered = self.next;
        ctx.rt.acc.truncate(self.acknowledged.1)?;
        ctx.last_response = None;
        self.end = None;
        self.buffered.clear();
        self.buffered_bytes = 0;
        self.retries.clear();
        ctx.link
            .conn
            .send_snack(
                SnackRequestBuilder::r_data(ctx.itt, self.tag)?
                    .exp_stat_sn(ctx.link.exp_stat_sn.load(Ordering::SeqCst).into()),
            )
            .await
    }

    fn fail_rejected(&self, ctx: &ReadCtx<'_, impl ReadBuffer>) -> Result<()> {
        if self.rejected
            && let Some(sn) = self.status
        {
            ctx.link.conn.complete_status(&ctx.link.exp_stat_sn, sn);
            return Err(SnackRejected("READ").into());
        }
        Ok(())
    }

    async fn receive_data(
        &mut self,
        ctx: &mut ReadCtx<'_, impl ReadBuffer>,
        mut pdu: PduResponse<ScsiDataIn>,
        data: Bytes,
    ) -> Result<bool> {
        let valid = match pdu.parse_owned(data) {
            Ok(()) => true,
            Err(error) if error.is::<DataDigestMismatch>() => false,
            Err(error) => return Err(error),
        };
        let h = pdu.header_view()?;
        let sn = h.data_sn.get();
        if h.flags.s() && valid && self.tag == 0 {
            ensure!(h.scsi_status().is_some(), "invalid SCSI status in Data-In");
            self.status = Some(h.stat_sn_or_rsvd.get());
            self.fail_rejected(ctx)?;
        }
        if self.rejected {
            return Ok(false);
        }
        // R-Data requires a separate response carrying the new SNACK tag.
        if self.tag != 0 && (h.flags.s() || (self.end.is_none() && sn > self.next)) {
            return Ok(false);
        }
        if sn < self.next || self.buffered.contains_key(&sn) {
            return Ok(false);
        }
        ensure!(
            sn < u32::MAX && self.end.is_none_or(|end| sn < end),
            "unexpected DataSN {sn}"
        );
        ensure!(
            (h.buffer_offset.get() as u64 + h.get_data_length_bytes() as u64)
                <= u64::from(ctx.read_len),
            "Data-In exceeds requested transfer"
        );
        self.cover_gap(ctx, sn).await?;
        self.covered = self.covered.max(sn + 1);
        if !valid {
            ensure!(
                self.retries.len() < ctx.link.conn.cfg.runtime.response_queue_capacity
                    || self.retries.contains_key(&sn),
                "too many damaged Data-In PDUs"
            );
            let attempts = self.retries.entry(sn).or_default();
            ensure!(
                *attempts < 3,
                "DataSN {sn} failed digest verification after three retransmissions"
            );
            *attempts += 1;
            self.request(ctx, sn, 1).await?;
            return Ok(false);
        }
        self.retries.remove(&sn);
        if sn != self.next {
            self.buffered_bytes += h.get_data_length_bytes();
            if self.buffered.len() >= ctx.link.conn.cfg.runtime.response_queue_capacity {
                self.resegment(ctx).await?;
                return Ok(false);
            }
            ensure!(
                self.buffered_bytes + ctx.rt.acc.len() <= ctx.read_len as usize,
                "Data-In recovery buffer exceeds transfer"
            );
            self.buffered.insert(sn, pdu);
            return Ok(false);
        }

        loop {
            let header = pdu.header_view()?;
            let exp_stat_sn = ctx.link.exp_stat_sn.load(Ordering::SeqCst);
            let stat_sn = header.stat_sn_or_rsvd.get();
            let ack = header
                .flags
                .ack()
                .then(|| (header.lun.get(), header.target_transfer_tag.get()));
            let done = ctx.append_owned(pdu)?;
            self.next += 1;
            if let Some((lun, tag)) = ack {
                let ttt = Ttt::new(tag)?;
                ctx.link
                    .conn
                    .send_snack(
                        SnackRequestBuilder::data_ack(lun.into(), ttt, self.next)
                            .exp_stat_sn(exp_stat_sn.into()),
                    )
                    .await?;
                self.acknowledged = (self.next, ctx.rt.acc.len());
            }
            if done && self.tag == 0 {
                ensure!(
                    self.next == self.covered && self.end.is_none(),
                    "premature Data-In status"
                );
                ctx.link
                    .conn
                    .complete_status(&ctx.link.exp_stat_sn, stat_sn);
                return Ok(true);
            }
            let Some(next) = self.buffered.remove(&self.next) else {
                break;
            };
            self.buffered_bytes -= next.header_view()?.get_data_length_bytes();
            pdu = next;
        }
        Ok(self.end == Some(self.next))
    }
}

pub(super) async fn receive(
    ctx: &mut ReadCtx<'_, impl ReadBuffer>,
    io: &mut Exchange,
) -> Result<()> {
    let mut recovery = Recovery::default();
    let mut retried_at = None;
    loop {
        let stalled = recovery.next > 0
            && ctx.rt.acc.len() < ctx.read_len as usize
            && retried_at != Some(recovery.next)
            && !recovery.rejected;
        let (pdu, data): (PduResponse<Pdu>, Bytes) = if stalled {
            // A sequence can stall before the target sends any further StatSN.
            // Request only the missing prefix, or all remaining data for an open run.
            let wait = ctx.link.conn.cfg.runtime.timeout_connection / 3;
            match tokio::time::timeout(wait, io.recv_raw()).await {
                Ok(result) => result?,
                Err(_) => {
                    let first = recovery.next;
                    let end = recovery.buffered.keys().next().copied().or(recovery.end);
                    recovery
                        .request(ctx, first, end.map_or(0, |sn| sn - first))
                        .await?;
                    retried_at = Some(first);
                    continue;
                },
            }
        } else {
            io.recv_raw().await?
        };
        match pdu.opcode()? {
            Opcode::ScsiDataIn => {
                if recovery.receive_data(ctx, pdu.rebind_pdu()?, data).await? {
                    return Ok(());
                }
            },
            Opcode::Reject => {
                let mut reject = pdu.rebind_pdu::<RejectPdu>()?;
                reject.parse_owned(data)?;
                ensure!(
                    RejectPdu::original(reject.data()?)?.opcode == Opcode::SnackReq,
                    "READ command rejected"
                );
                recovery.rejected = true;
                recovery.fail_rejected(ctx)?;
            },
            Opcode::ScsiCommandResp => {
                let mut response = pdu.rebind_pdu::<ScsiCommandResponse>()?;
                response.parse_owned(data)?;
                let h = response.header_view()?;
                if !recovery.rejected && h.snack_tag.get() != recovery.tag {
                    continue;
                }
                recovery.status = Some(h.stat_sn.get());
                recovery.fail_rejected(ctx)?;
                if !h.is_good() {
                    ctx.last_response = Some(response);
                    return Ok(());
                }
                let end = h.exp_data_sn.get();
                if recovery.end == Some(end) {
                    continue;
                }
                ensure!(
                    end >= recovery.covered && recovery.end.is_none(),
                    "inconsistent ExpDataSN {end}"
                );
                ctx.last_response = Some(response);
                if end == recovery.next {
                    return Ok(());
                }
                recovery.cover_gap(ctx, end).await?;
                recovery.end = Some(end);
            },
            op => anyhow::bail!("unexpected READ opcode {op:?}"),
        }
    }
}
