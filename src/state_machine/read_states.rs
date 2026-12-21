// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! This module defines the state machine for the iSCSI SCSI Read command.

mod buffer;
mod recovery;

use std::{
    marker::PhantomData,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Context, Result, anyhow};
pub use buffer::{ContiguousBuffer, ReadBuffer, SegmentedBuffer};
use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    client::{
        Exchange,
        pool_sessions::{Connection, ExecuteEnv},
    },
    models::{
        command::{
            common::{ResponseCode, ScsiStatus, TaskAttribute},
            request::ScsiCommandRequestBuilder,
            response::ScsiCommandResponse,
        },
        common::HEADER_LEN,
        data::{response::ScsiDataIn, sense_data::SenseData},
        data_fromat::PduResponse,
        identifiers::{Itt, IttGen, Lun},
        opcode::Opcode,
        parse::Pdu,
    },
    state_machine::common::{StateMachine, StateMachineCtx, Transition, run},
};

/// Represents the types of PDUs that can be received during a SCSI Read
/// operation.
#[derive(Debug)]
pub enum ReadPdu {
    DataIn(PduResponse<ScsiDataIn>),
    CmdResp(PduResponse<ScsiCommandResponse>),
}

/// Holds the runtime state for a SCSI Read operation.
#[derive(Debug)]
pub struct ReadRuntime<B = ContiguousBuffer> {
    pub acc: B,
    pub cur_cmd_sn: Option<u32>,
    pub status_in_datain: Option<ScsiStatus>,
    pub residual_in_datain: Option<u32>,
}

impl<B> ReadRuntime<B> {
    /// Swap the accumulator type, keeping the recorded status.
    fn map_buffer<C>(self, convert: impl FnOnce(B) -> C) -> ReadRuntime<C> {
        ReadRuntime {
            acc: convert(self.acc),
            cur_cmd_sn: self.cur_cmd_sn,
            status_in_datain: self.status_in_datain,
            residual_in_datain: self.residual_in_datain,
        }
    }
}

#[derive(Debug)]
pub struct ReadCtx<'a, B = ContiguousBuffer> {
    _lt: PhantomData<&'a ()>,

    /// The connection and session counters this READ runs on.
    pub link: Arc<Connection>,
    pub lun: Lun,
    pub itt: Itt,
    pub read_len: u32,
    pub cdb: [u8; 16],
    pub buf: [u8; HEADER_LEN],

    pub last_response: Option<PduResponse<ScsiCommandResponse>>,
    pub rt: ReadRuntime<B>,
    state: Option<ReadStates>,
}

impl<'a> ReadCtx<'a> {
    pub fn from_execute_env(
        env: ExecuteEnv,
        lun: Lun,
        read_len: u32,
        cdb: [u8; 16],
    ) -> Self {
        let itt = env.link.itt_gen.fetch_inc();
        Self::with_itt(env.link, lun, itt, read_len, cdb)
    }

    /// Offers a previous read result for reuse on this connection. Concurrent
    /// reads may exchange buffers. The returned data always belongs to this
    /// READ.
    pub fn with_buffer(mut self, mut data: Vec<u8>) -> Self {
        if self.read_len > self.link.conn.cfg.login.flow.max_recv_data_segment_length {
            data.clear();
            self.rt.acc = data;
        } else {
            self.link.conn.recycle_read_buffer(data);
        }
        self
    }

    pub fn new(
        link: Arc<Connection>,
        lun: Lun,
        itt_gen: &IttGen,
        read_len: u32,
        cdb: [u8; 16],
    ) -> Self {
        Self::with_itt(link, lun, itt_gen.fetch_inc(), read_len, cdb)
    }

    fn with_itt(
        link: Arc<Connection>,
        lun: Lun,
        itt: Itt,
        read_len: u32,
        cdb: [u8; 16],
    ) -> Self {
        Self {
            link,
            lun,
            itt,
            read_len,
            cdb,
            buf: [0u8; HEADER_LEN],
            last_response: None,
            rt: ReadRuntime {
                acc: Vec::new(),
                cur_cmd_sn: None,
                status_in_datain: None,
                residual_in_datain: None,
            },
            state: Some(ReadStates::Start(Start)),
            _lt: PhantomData,
        }
    }

    /// Return ordered Data-In views without coalescing their payloads.
    pub fn segmented(self) -> SegmentedReadCtx<'a> {
        ReadCtx {
            rt: self.rt.map_buffer(SegmentedBuffer::from),
            _lt: self._lt,
            link: self.link,
            lun: self.lun,
            itt: self.itt,
            read_len: self.read_len,
            cdb: self.cdb,
            buf: self.buf,
            last_response: self.last_response,
            state: self.state,
        }
    }

    /// Appends Data-In payload and returns whether it carries the final command
    /// status. F alone ends a data sequence, so further Data-In PDUs may
    /// follow.
    pub fn apply_datain_append(&mut self, pdu: &PduResponse<ScsiDataIn>) -> Result<bool> {
        let done = self.record_header(pdu)?;
        buffer::append_slice(&mut self.rt.acc, pdu.data()?, self.read_len as usize);
        if done {
            self.link.conn.complete_status(
                &self.link.exp_stat_sn,
                pdu.header_view()?.stat_sn_or_rsvd.get(),
            );
        }
        Ok(done)
    }
}

/// READ that transfers ownership of individual payloads to the caller.
pub type SegmentedReadCtx<'a> = ReadCtx<'a, SegmentedBuffer>;

impl<B: ReadBuffer> ReadCtx<'_, B> {
    fn append_owned(&mut self, pdu: PduResponse<ScsiDataIn>) -> Result<bool> {
        let done = self.record_header(&pdu)?;
        self.rt.acc.append(pdu, self.read_len as usize, done)?;
        Ok(done)
    }

    /// Check that `pdu` continues the data in order and record any status it
    /// carries. Returns whether it ends the command (final + status).
    fn record_header(&mut self, pdu: &PduResponse<ScsiDataIn>) -> Result<bool> {
        let h = pdu.header_view()?;
        let off = h.buffer_offset.get() as usize;
        let expected = self.rt.acc.len();
        anyhow::ensure!(
            off == expected,
            "unexpected buffer_offset: got {off}, expected {expected}"
        );
        if h.get_status_bit() {
            self.rt.status_in_datain = h.scsi_status();
            self.rt.residual_in_datain = Some(h.residual_effective());
        }
        Ok(h.get_real_final_bit() && h.get_status_bit())
    }
}

/// Represents the initial state of a read operation.
#[derive(Debug)]
pub struct Start;

/// Represents the state of waiting for data from the target.
#[derive(Debug)]
pub struct ReadWait;

impl ReadWait {
    /// Receives any PDU related to the read operation.
    async fn recv_any(io: &mut Exchange) -> anyhow::Result<ReadPdu> {
        let (p_any, data): (PduResponse<Pdu>, Bytes) = io.recv_raw().await?;
        let op = p_any.opcode()?;

        let pdu_local = match op {
            Opcode::ScsiDataIn => Ok(ReadPdu::DataIn({
                let mut pdu = p_any.rebind_pdu::<ScsiDataIn>()?;
                pdu.parse_owned(data)?;
                pdu
            })),
            Opcode::ScsiCommandResp => Ok(ReadPdu::CmdResp({
                let mut pdu = p_any.rebind_pdu::<ScsiCommandResponse>()?;
                pdu.parse_owned(data)?;
                pdu
            })),
            other => anyhow::bail!("unexpected PDU opcode for read path: {other:?}"),
        };
        debug!("READ {pdu_local:?}");
        pdu_local
    }
}

/// Represents the final state of a read operation.
#[derive(Debug)]
pub struct Finish;

impl Finish {
    /// Finalizes the status of the read operation after all data has been
    /// received.
    async fn finalize_status_after_datain<'a, B: ReadBuffer>(
        ctx: &'a mut ReadCtx<'_, B>,
        io: &mut Exchange,
    ) -> Result<(ScsiStatus, u32, Option<&'a [u8]>)> {
        if let Some(status) = ctx.rt.status_in_datain.clone() {
            return Ok((status, ctx.rt.residual_in_datain.unwrap_or_default(), None));
        }

        if ctx.last_response.is_none() {
            ctx.last_response = Some(io.recv().await?);
        }
        let lr = ctx
            .last_response
            .as_ref()
            .context("missing READ response")?;
        let h = lr.header_view()?;
        ctx.link
            .conn
            .complete_status(&ctx.link.exp_stat_sn, h.stat_sn.get());

        anyhow::ensure!(
            h.response.decode()? == ResponseCode::CommandCompleted,
            "READ failed: response={:?}",
            h.response
        );
        let status = h
            .status
            .decode()
            .map_err(|e| anyhow!("SCSI status decode: {e}"))?;

        let data = lr.data()?;

        let sense = if data.is_empty() { None } else { Some(data) };
        Ok((status, h.residual_effective(), sense))
    }
}

/// Defines the possible states for a SCSI Read operation state machine.
#[derive(Debug)]
pub enum ReadStates {
    /// The initial state.
    Start(Start),
    /// Waiting for data.
    Wait(ReadWait),
    /// The final state.
    Finish(Finish),
}

type ReadStepOut = Result<Transition<ReadStates>>;

impl<B: ReadBuffer> StateMachine<ReadCtx<'_, B>, ReadStepOut> for Start {
    async fn step(&self, ctx: &mut ReadCtx<'_, B>, io: &mut Exchange) -> ReadStepOut {
        let esn = ctx.link.exp_stat_sn.load(Ordering::SeqCst);

        let header = ScsiCommandRequestBuilder::new()
            .lun(ctx.lun.get())
            .initiator_task_tag(ctx.itt)
            .exp_stat_sn(esn)
            .expected_data_transfer_length(ctx.read_len)
            .scsi_descriptor_block(&ctx.cdb)
            .read()
            .task_attribute(TaskAttribute::Simple);

        let sn = io
            .start_scsi(
                &ctx.link.conn,
                &ctx.link.cmd_sn,
                header.header,
                &mut ctx.buf,
                &[],
            )
            .await?;

        ctx.rt.cur_cmd_sn = Some(sn);
        Ok(Transition::Next(ReadStates::Wait(ReadWait)))
    }
}

impl<B: ReadBuffer> StateMachine<ReadCtx<'_, B>, ReadStepOut> for ReadWait {
    async fn step(&self, ctx: &mut ReadCtx<'_, B>, io: &mut Exchange) -> ReadStepOut {
        if ctx.link.conn.erl1() {
            recovery::receive(ctx, io)
                .await
                .inspect_err(|error| ctx.link.conn.transfer_error(error))?;
            return Ok(Transition::Next(ReadStates::Finish(Finish)));
        }
        match Self::recv_any(io)
            .await
            .context("unexpected PDU while read")?
        {
            ReadPdu::DataIn(pdu) => {
                let sn = pdu.header_view()?.stat_sn_or_rsvd.get();
                if !ctx.append_owned(pdu)? {
                    return Ok(Transition::Stay);
                }
                ctx.link.conn.complete_status(&ctx.link.exp_stat_sn, sn);
            },
            ReadPdu::CmdResp(rsp) => ctx.last_response = Some(rsp),
        }
        Ok(Transition::Next(ReadStates::Finish(Finish)))
    }
}

impl<B: ReadBuffer> StateMachine<ReadCtx<'_, B>, ReadStepOut> for Finish {
    async fn step(&self, ctx: &mut ReadCtx<'_, B>, io: &mut Exchange) -> ReadStepOut {
        let (status, residual, sense_opt) =
            Self::finalize_status_after_datain(ctx, io).await?;
        if status != ScsiStatus::Good {
            if let Some(sb) = sense_opt {
                if let Ok(sense) = SenseData::parse(sb) {
                    anyhow::bail!("SCSI CheckCondition: {:?}", sense);
                }
                anyhow::bail!(
                    "SCSI CheckCondition (sense {} bytes): {:02X?}",
                    sb.len(),
                    sb
                );
            }
            anyhow::bail!("SCSI status != GOOD ({:?}) and no sense provided", status);
        }

        let requested = ctx.read_len as usize;
        let expected_after_residual = requested.saturating_sub(residual as usize);
        let got = ctx.rt.acc.len();

        if got != expected_after_residual {
            anyhow::bail!(
                "read length mismatch: requested={}, residual={}, \
                 expected_after_residual={}, got={}",
                requested,
                residual,
                expected_after_residual,
                got
            );
        }

        Ok(Transition::Done)
    }
}

/// Represents the outcome of a completed SCSI Read operation.
#[derive(Debug)]
pub struct ReadOutcome<D = Vec<u8>> {
    /// The data received from the target.
    pub data: D,
    /// The final SCSI Command Response, if one was sent.
    pub last_response: Option<PduResponse<ScsiCommandResponse>>,
}

impl<B: ReadBuffer> StateMachine<ReadCtx<'_, B>, ReadStepOut> for ReadStates {
    async fn step(&self, ctx: &mut ReadCtx<'_, B>, io: &mut Exchange) -> ReadStepOut {
        match self {
            ReadStates::Start(s) => s.step(ctx, io).await,
            ReadStates::Wait(s) => s.step(ctx, io).await,
            ReadStates::Finish(s) => s.step(ctx, io).await,
        }
    }
}

impl<B: ReadBuffer> StateMachineCtx<Self, ReadOutcome<B::Output>> for ReadCtx<'_, B> {
    async fn execute(
        &mut self,
        _cancel: &CancellationToken,
    ) -> Result<ReadOutcome<B::Output>> {
        self.link.conn.track_status(&self.link.exp_stat_sn);
        let initial = self.state.take().context("state must be set ReadCtx")?;
        run(self, initial).await?;
        Ok(ReadOutcome {
            data: std::mem::take(&mut self.rt.acc).finish(),
            last_response: self.last_response.take(),
        })
    }
}
