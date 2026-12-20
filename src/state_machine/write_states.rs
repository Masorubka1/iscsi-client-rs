// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! This module defines the state machine for the iSCSI SCSI Write command.

mod recovery;

use std::{
    marker::PhantomData,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use anyhow::{Context, Result, anyhow, bail};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    cfg::enums::YesNo,
    client::{Exchange, client::ClientConnection, pool_sessions::ExecuteEnv},
    models::{
        command::{
            common::{ResponseCode, ScsiStatus, TaskAttribute},
            request::{ScsiCommandRequest, ScsiCommandRequestBuilder},
            response::ScsiCommandResponse,
        },
        common::{Builder, HEADER_LEN, SendingData},
        data::{request::ScsiDataOutBuilder, sense_data::SenseData},
        data_fromat::{PduRequest, PduResponse},
        identifiers::{Itt, IttGen, Lun, Ttt},
        ready_2_transfer::response::ReadyToTransfer,
    },
    state_machine::common::{StateMachine, StateMachineCtx, Transition, run},
};

/// This structure represents the context for a SCSI Write operation.
#[derive(Debug)]
pub struct WriteCtx<'a, B = Vec<u8>> {
    _lt: PhantomData<&'a ()>,

    pub conn: Arc<ClientConnection>,
    pub lun: Lun,
    pub itt: Itt,
    pub cmd_sn: Arc<AtomicU32>,
    pub exp_stat_sn: Arc<AtomicU32>,

    pub cdb: [u8; 16],
    pub payload: B,
    pub buf: [u8; HEADER_LEN],

    pub sent_bytes: usize,
    pub total_bytes: usize,

    pub last_response: Option<PduResponse<ScsiCommandResponse>>,
    state: Option<WriteStates>,
}

#[allow(clippy::too_many_arguments)]
impl<'a> WriteCtx<'a> {
    /// Reuse a caller-owned buffer across submission and any recovery R2Ts.
    pub fn from_slice(
        env: ExecuteEnv,
        lun: Lun,
        cdb: [u8; 16],
        payload: &'a [u8],
    ) -> WriteCtx<'a, &'a [u8]> {
        WriteCtx::with_payload(env, lun, cdb, payload)
    }

    pub fn from_execute_env(
        env: ExecuteEnv,
        lun: Lun,
        cdb: [u8; 16],
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self::with_payload(env, lun, cdb, payload.into())
    }

    pub fn new(
        conn: Arc<ClientConnection>,
        lun: Lun,
        itt_gen: &IttGen,
        cmd_sn: Arc<AtomicU32>,
        exp_stat_sn: Arc<AtomicU32>,
        cdb: [u8; 16],
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self::build(
            conn,
            lun,
            itt_gen.fetch_inc(),
            cmd_sn,
            exp_stat_sn,
            cdb,
            payload.into(),
        )
    }
}

impl<B> WriteCtx<'_, B> {
    fn with_payload(env: ExecuteEnv, lun: Lun, cdb: [u8; 16], payload: B) -> Self {
        Self::build(
            env.conn,
            lun,
            env.itt_gen.fetch_inc(),
            env.cmd_sn,
            env.exp_stat_sn,
            cdb,
            payload,
        )
    }

    fn build(
        conn: Arc<ClientConnection>,
        lun: Lun,
        itt: Itt,
        cmd_sn: Arc<AtomicU32>,
        exp_stat_sn: Arc<AtomicU32>,
        cdb: [u8; 16],
        payload: B,
    ) -> Self {
        Self {
            conn,
            lun,
            itt,
            cmd_sn,
            exp_stat_sn,
            cdb,
            payload,
            buf: [0u8; HEADER_LEN],
            sent_bytes: 0,
            total_bytes: 0,
            last_response: None,
            state: Some(WriteStates::Start(Start)),
            _lt: PhantomData,
        }
    }

    /// Returns whether the peer expects an initial R2T.
    #[inline]
    fn peer_initial_r2t(&self) -> bool {
        self.conn.cfg.login.write_flow.initial_r2t == YesNo::Yes
    }

    /// Returns whether the peer accepts immediate data.
    #[inline]
    fn peer_immediate_data(&self) -> bool {
        self.conn.cfg.login.write_flow.immediate_data == YesNo::Yes
    }

    /// Returns the peer's first burst length.
    #[inline]
    fn peer_first_burst(&self) -> usize {
        self.conn.cfg.login.flow.first_burst_length as usize
    }

    /// Returns the peer's maximum burst length.
    #[inline]
    fn peer_max_burst(&self) -> usize {
        self.conn.cfg.login.flow.max_burst_length as usize
    }

    /// Returns the peer's maximum receive data segment length.
    #[inline]
    fn peer_mrdsl(&self) -> usize {
        self.conn.cfg.login.flow.max_recv_data_segment_length as usize
    }
}

/// Represents the initial state of a write operation.
#[derive(Debug)]
pub struct Start;

impl Start {
    /// Sends a WRITE command with an optional immediate payload.
    async fn send_write_command(
        ctx: &mut WriteCtx<'_, impl AsRef<[u8]> + Send + Sync>,
        io: &mut Exchange,
        first_burst: usize,
    ) -> Result<u32> {
        let submission = ctx.conn.begin_command(&ctx.cmd_sn).await;
        let cmd_sn = submission.cmd_sn;
        Self::transmit(ctx, io, first_burst, cmd_sn, false).await?;
        Ok(cmd_sn)
    }

    async fn transmit(
        ctx: &mut WriteCtx<'_, impl AsRef<[u8]> + Send + Sync>,
        io: &mut Exchange,
        first_burst: usize,
        cmd_sn: u32,
        retry: bool,
    ) -> Result<()> {
        let imm_len = first_burst.min(ctx.peer_mrdsl());
        let esn = ctx.exp_stat_sn.load(Ordering::SeqCst);
        ctx.total_bytes = ctx.payload.as_ref().len();

        let header = ScsiCommandRequestBuilder::new()
            .lun(ctx.lun.get())
            .initiator_task_tag(ctx.itt)
            .cmd_sn(cmd_sn)
            .exp_stat_sn(esn)
            .expected_data_transfer_length(ctx.total_bytes as u32)
            .scsi_descriptor_block(&ctx.cdb)
            .write()
            .task_attribute(TaskAttribute::Simple);

        header.header.to_bhs_bytes(&mut ctx.buf)?;
        let mut pdu =
            PduRequest::<ScsiCommandRequest>::new_request(ctx.buf, &ctx.conn.cfg);

        if imm_len < first_burst {
            pdu.header_view_mut()?.set_continue_bit();
        }
        if imm_len > 0 {
            pdu.append_data(&ctx.payload.as_ref()[0..imm_len])?;
        }

        if retry {
            ctx.conn.send(pdu).await?;
        } else {
            io.start_scsi(&ctx.conn, pdu).await?;
        }
        ctx.sent_bytes = imm_len;
        Ok(())
    }

    async fn unsolicited(
        ctx: &mut WriteCtx<'_, impl AsRef<[u8]> + Send + Sync>,
        io: &mut Exchange,
        first_burst: usize,
    ) -> Result<()> {
        let immediate = ctx.sent_bytes;
        if first_burst > immediate {
            ctx.sent_bytes += send_window(
                ctx,
                io,
                ctx.lun.get(),
                Ttt::NONE,
                immediate,
                first_burst - immediate,
            )
            .await?;
        }
        Ok(())
    }
}

/// Represents the state of waiting for a Ready To Transfer (R2T) PDU.
#[derive(Debug)]
pub struct WaitR2T;

/// Sends a window of data to the target.
async fn send_window(
    ctx: &mut WriteCtx<'_, impl AsRef<[u8]> + Send + Sync>,
    io: &mut Exchange,
    lun: u64,
    ttt: u32,
    offset: usize,
    len: usize,
) -> Result<usize> {
    if len == 0 {
        bail!("Refuse to send Data-Out with zero length");
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| anyhow!("offset+len overflow"))?;
    if end > ctx.payload.as_ref().len() {
        bail!(
            "Data window [{offset}..{end}) exceeds payload {}",
            ctx.payload.as_ref().len()
        );
    }

    let mrdsl = ctx.peer_mrdsl();
    if mrdsl == 0 {
        bail!("MRDSL is zero");
    }

    for (data_sn, chunk) in ctx.payload.as_ref()[offset..end].chunks(mrdsl).enumerate() {
        let off = offset + data_sn * mrdsl;
        let mut header = ScsiDataOutBuilder::new()
            .lun(lun)
            .initiator_task_tag(ctx.itt.get())
            .target_transfer_tag(ttt)
            .exp_stat_sn(ctx.exp_stat_sn.load(Ordering::SeqCst))
            .buffer_offset(off as u32)
            .data_sn(data_sn as u32);

        header.header.flags.set_fin(off + chunk.len() == end);
        io.send_data(header.header, chunk).await?;
    }
    Ok(len)
}

/// Represents the final state of a write operation.
#[derive(Debug)]
pub struct Finish;

/// Defines the possible states for a SCSI Write operation state machine.
#[derive(Debug)]
pub enum WriteStates {
    /// The initial state.
    Start(Start),
    /// Waiting for an R2T PDU.
    WaitR2T(WaitR2T),
    /// The final state.
    Finish(Finish),
}

pub type WriteStep = Result<Transition<WriteStates>>;

/// Send the command and any permitted first burst before waiting for R2T or
/// status.
impl<B: AsRef<[u8]> + Send + Sync> StateMachine<WriteCtx<'_, B>, WriteStep> for Start {
    async fn step(&self, ctx: &mut WriteCtx<'_, B>, io: &mut Exchange) -> WriteStep {
        let first_burst = if !ctx.peer_initial_r2t() && ctx.peer_immediate_data() {
            ctx.peer_first_burst()
                .min(ctx.peer_max_burst())
                .min(ctx.payload.as_ref().len())
        } else {
            0
        };
        let cmd_sn = Self::send_write_command(ctx, io, first_burst).await?;
        Self::unsolicited(ctx, io, first_burst).await?;
        if ctx.conn.erl1() {
            ctx.last_response = Some(
                recovery::receive(ctx, io, first_burst, cmd_sn)
                    .await
                    .inspect_err(|error| ctx.conn.transfer_error(error))?,
            );
            return Ok(Transition::Next(WriteStates::Finish(Finish)));
        }
        if ctx.sent_bytes >= ctx.total_bytes {
            Ok(Transition::Next(WriteStates::Finish(Finish)))
        } else {
            Ok(Transition::Next(WriteStates::WaitR2T(WaitR2T)))
        }
    }
}

/// Each R2T starts a new Data-Out sequence.
impl<B: AsRef<[u8]> + Send + Sync> StateMachine<WriteCtx<'_, B>, WriteStep> for WaitR2T {
    async fn step(&self, ctx: &mut WriteCtx<'_, B>, io: &mut Exchange) -> WriteStep {
        let r2t = io.recv::<ReadyToTransfer>().await?;
        let h = r2t.header_view().context("failed read ReadyToTransfer")?;
        // R2T carries the next StatSN without consuming it (RFC 7143 §11.8.3).
        let ttt =
            Ttt::new(h.target_transfer_tag.get()).context("invalid R2T transfer tag")?;
        let offset = h.buffer_offset.get() as usize;
        let want = h.desired_data_transfer_length.get() as usize;

        if offset >= ctx.payload.as_ref().len() {
            bail!(
                "R2T buffer_offset {} beyond payload {}",
                offset,
                ctx.payload.as_ref().len()
            );
        }
        let remaining = ctx.payload.as_ref().len() - offset;
        let len = want.min(remaining);
        if len == 0 {
            bail!(
                "R2T window has zero DesiredDataTransferLength (offset={offset}, \
                 want={want})"
            );
        }

        let sent = send_window(ctx, io, h.lun.get(), ttt.get(), offset, len).await?;
        ctx.sent_bytes = ctx.sent_bytes.saturating_add(sent);

        if ctx.sent_bytes >= ctx.total_bytes {
            Ok(Transition::Next(WriteStates::Finish(Finish)))
        } else {
            Ok(Transition::Stay)
        }
    }
}

/// Final step: wait for SCSI Command Response and validate GOOD status.
impl<B: AsRef<[u8]> + Send + Sync> StateMachine<WriteCtx<'_, B>, WriteStep> for Finish {
    async fn step(&self, ctx: &mut WriteCtx<'_, B>, io: &mut Exchange) -> WriteStep {
        let rsp = match ctx.last_response.take() {
            Some(response) => response,
            None => {
                let response = io.recv::<ScsiCommandResponse>().await?;
                ctx.conn.complete_status(
                    &ctx.exp_stat_sn,
                    response.header_view()?.stat_sn.get(),
                );
                response
            },
        };
        let header = rsp.header_view()?;

        if header.response.decode()? != ResponseCode::CommandCompleted {
            bail!("WRITE failed: response={:?}", header.response);
        }
        if header.status.decode()? != ScsiStatus::Good {
            let sense = SenseData::parse(rsp.data()?)?;
            bail!("WRITE failed: {:?}", sense);
        }

        ctx.last_response = Some(rsp);
        Ok(Transition::Done)
    }
}

/// Represents the outcome of a completed SCSI Write operation.
#[derive(Debug)]
pub struct WriteOutcome {
    /// The final SCSI Command Response.
    pub last_response: PduResponse<ScsiCommandResponse>,
    /// The number of bytes that were sent.
    pub sent_bytes: usize,
    /// The total number of bytes that were intended to be sent.
    pub total_bytes: usize,
}

impl<B: AsRef<[u8]> + Send + Sync> StateMachine<WriteCtx<'_, B>, WriteStep>
    for WriteStates
{
    async fn step(&self, ctx: &mut WriteCtx<'_, B>, io: &mut Exchange) -> WriteStep {
        match self {
            WriteStates::Start(s) => s.step(ctx, io).await,
            WriteStates::WaitR2T(s) => s.step(ctx, io).await,
            WriteStates::Finish(s) => s.step(ctx, io).await,
        }
    }
}

impl<'ctx, B: AsRef<[u8]> + Send + Sync> StateMachineCtx<WriteCtx<'ctx, B>, WriteOutcome>
    for WriteCtx<'ctx, B>
{
    async fn execute(&mut self, _cancel: &CancellationToken) -> Result<WriteOutcome> {
        debug!("Loop WRITE");

        self.conn.track_status(&self.exp_stat_sn);
        let initial = self.state.take().context("state must be set WriteCtx")?;
        run(self, initial).await?;
        Ok(WriteOutcome {
            last_response: self
                .last_response
                .take()
                .context("no last response in ctx")?,
            sent_bytes: self.sent_bytes,
            total_bytes: self.total_bytes,
        })
    }
}
