// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! This module defines the state machine for the iSCSI SCSI Read command.

mod recovery;

use std::{
    marker::PhantomData,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    client::{Exchange, client::ClientConnection, pool_sessions::ExecuteEnv},
    models::{
        command::{
            common::{ScsiStatus, TaskAttribute},
            request::{ScsiCommandRequest, ScsiCommandRequestBuilder},
            response::ScsiCommandResponse,
        },
        common::HEADER_LEN,
        data::{response::ScsiDataIn, sense_data::SenseData},
        data_fromat::{PduRequest, PduResponse},
        identifiers::{Itt, IttGen, Lun},
        opcode::{BhsOpcode, Opcode},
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
pub struct ReadRuntime {
    pub acc: Vec<u8>,
    pub cur_cmd_sn: Option<u32>,
    pub status_in_datain: Option<ScsiStatus>,
    pub residual_in_datain: Option<u32>,
}

#[derive(Debug)]
pub struct ReadCtx<'a> {
    _lt: PhantomData<&'a ()>,

    pub conn: Arc<ClientConnection>,
    pub lun: Lun,
    pub itt: Itt,
    pub cmd_sn: Arc<AtomicU32>,
    pub exp_stat_sn: Arc<AtomicU32>,
    pub read_len: u32,
    pub cdb: [u8; 16],
    pub buf: [u8; HEADER_LEN],

    pub last_response: Option<PduResponse<ScsiCommandResponse>>,
    pub rt: ReadRuntime,
    state: Option<ReadStates>,
}

impl<'a> ReadCtx<'a> {
    pub fn from_execute_env(
        env: ExecuteEnv,
        lun: Lun,
        read_len: u32,
        cdb: [u8; 16],
    ) -> Self {
        Self::new(
            env.conn,
            lun,
            env.itt_gen.as_ref(),
            env.cmd_sn,
            env.exp_stat_sn,
            read_len,
            cdb,
        )
    }

    /// Offers a previous read result for reuse on this connection. Concurrent
    /// reads may exchange buffers. The returned data always belongs to this
    /// READ.
    pub fn with_buffer(mut self, mut data: Vec<u8>) -> Self {
        if self.read_len > self.conn.cfg.login.flow.max_recv_data_segment_length {
            data.clear();
            self.rt.acc = data;
        } else {
            self.conn.recycle_read_buffer(data);
        }
        self
    }

    pub fn new(
        conn: Arc<ClientConnection>,
        lun: Lun,
        itt_gen: &IttGen,
        cmd_sn: Arc<AtomicU32>,
        exp_stat_sn: Arc<AtomicU32>,
        read_len: u32,
        cdb: [u8; 16],
    ) -> Self {
        Self {
            conn,
            lun,
            itt: itt_gen.fetch_inc(),
            cmd_sn,
            exp_stat_sn,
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

    /// Appends Data-In payload and returns whether it carries the final command
    /// status. F alone ends a data sequence, so further Data-In PDUs may
    /// follow.
    pub fn apply_datain_append(&mut self, pdu: &PduResponse<ScsiDataIn>) -> Result<bool> {
        let done = self.append_data(pdu)?;
        if done {
            self.conn.complete_status(
                &self.exp_stat_sn,
                pdu.header_view()?.stat_sn_or_rsvd.get(),
            );
        }
        Ok(done)
    }

    fn append_owned(&mut self, pdu: PduResponse<ScsiDataIn>) -> Result<bool> {
        let h = pdu.header_view()?;
        if self.rt.acc.is_empty()
            && h.buffer_offset.get() == 0
            && h.get_status_bit()
            && h.get_real_final_bit()
        {
            self.rt.status_in_datain = h.scsi_status();
            self.rt.residual_in_datain = Some(h.residual_effective());
            self.rt.acc = pdu.into_data()?;
            return Ok(true);
        }
        self.append_data(&pdu)
    }

    fn append_data(&mut self, pdu: &PduResponse<ScsiDataIn>) -> Result<bool> {
        let h = pdu.header_view()?;

        let off = h.buffer_offset.get() as usize;
        if off != self.rt.acc.len() {
            return Err(anyhow!(
                "unexpected buffer_offset: got {}, expected {}",
                off,
                self.rt.acc.len()
            ));
        }

        let data = pdu.data()?;

        if !data.is_empty() {
            if self.rt.acc.is_empty() {
                self.rt.acc.reserve(self.read_len as usize);
            }
            self.rt.acc.extend_from_slice(data);
        }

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
        let op = BhsOpcode::try_from(p_any.header_buf[0])?.opcode;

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
    async fn finalize_status_after_datain(
        ctx: &mut ReadCtx<'_>,
        io: &mut Exchange,
    ) -> Result<(ScsiStatus, u32, Option<Vec<u8>>)> {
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
        ctx.conn.complete_status(&ctx.exp_stat_sn, h.stat_sn.get());

        anyhow::ensure!(
            h.response.raw() == 0,
            "READ failed: response={:?}",
            h.response
        );
        let status = h
            .status
            .decode()
            .map_err(|e| anyhow!("SCSI status decode: {e}"))?;

        let data = lr.data()?;

        let sense = if data.is_empty() {
            None
        } else {
            Some(data.to_vec())
        };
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

impl StateMachine<ReadCtx<'_>, ReadStepOut> for Start {
    async fn step(&self, ctx: &mut ReadCtx<'_>, io: &mut Exchange) -> ReadStepOut {
        let submission = ctx.conn.begin_command(&ctx.cmd_sn).await;
        let sn = submission.cmd_sn;
        let esn = ctx.exp_stat_sn.load(Ordering::SeqCst);

        let header = ScsiCommandRequestBuilder::new()
            .lun(ctx.lun.get())
            .initiator_task_tag(ctx.itt)
            .cmd_sn(sn)
            .exp_stat_sn(esn)
            .expected_data_transfer_length(ctx.read_len)
            .scsi_descriptor_block(&ctx.cdb)
            .read()
            .task_attribute(TaskAttribute::Simple);

        header.header.to_bhs_bytes(ctx.buf.as_mut_slice())?;
        let builder =
            PduRequest::<ScsiCommandRequest>::new_request(ctx.buf, &ctx.conn.cfg);
        io.start_scsi(&ctx.conn, builder).await?;

        ctx.rt.cur_cmd_sn = Some(sn);
        Ok(Transition::Next(ReadStates::Wait(ReadWait)))
    }
}

impl StateMachine<ReadCtx<'_>, ReadStepOut> for ReadWait {
    async fn step(&self, ctx: &mut ReadCtx<'_>, io: &mut Exchange) -> ReadStepOut {
        if ctx.conn.erl1() {
            recovery::receive(ctx, io)
                .await
                .inspect_err(|error| ctx.conn.transfer_error(error))?;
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
                ctx.conn.complete_status(&ctx.exp_stat_sn, sn);
            },
            ReadPdu::CmdResp(rsp) => ctx.last_response = Some(rsp),
        }
        Ok(Transition::Next(ReadStates::Finish(Finish)))
    }
}

impl StateMachine<ReadCtx<'_>, ReadStepOut> for Finish {
    async fn step(&self, ctx: &mut ReadCtx<'_>, io: &mut Exchange) -> ReadStepOut {
        let (status, residual, sense_opt) =
            Self::finalize_status_after_datain(ctx, io).await?;
        if status != ScsiStatus::Good {
            if let Some(sb) = sense_opt {
                if let Ok(sense) = SenseData::parse(&sb) {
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
pub struct ReadOutcome {
    /// The data received from the target.
    pub data: Vec<u8>,
    /// The final SCSI Command Response, if one was sent.
    pub last_response: Option<PduResponse<ScsiCommandResponse>>,
}

impl StateMachine<ReadCtx<'_>, ReadStepOut> for ReadStates {
    async fn step(&self, ctx: &mut ReadCtx<'_>, io: &mut Exchange) -> ReadStepOut {
        match self {
            ReadStates::Start(s) => s.step(ctx, io).await,
            ReadStates::Wait(s) => s.step(ctx, io).await,
            ReadStates::Finish(s) => s.step(ctx, io).await,
        }
    }
}

impl<'ctx> StateMachineCtx<ReadCtx<'ctx>, ReadOutcome> for ReadCtx<'ctx> {
    async fn execute(&mut self, _cancel: &CancellationToken) -> Result<ReadOutcome> {
        debug!("Loop Read");

        self.conn.track_status(&self.exp_stat_sn);
        let initial = self.state.take().context("state must be set ReadCtx")?;
        run(self, initial).await?;
        Ok(ReadOutcome {
            data: std::mem::take(&mut self.rt.acc),
            last_response: self.last_response.take(),
        })
    }
}
