// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! This module defines the state machine for the iSCSI NOP-Out/NOP-In exchange.

use std::{
    marker::PhantomData,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    client::{
        Exchange,
        pool_sessions::{Connection, ExecuteEnv},
    },
    models::{
        common::HEADER_LEN,
        data_fromat::{PduRequest, PduResponse},
        identifiers::{Itt, IttGen, Lun},
        nop::{
            request::{NopOutRequest, NopOutRequestBuilder},
            response::NopInResponse,
        },
    },
    state_machine::common::{StateMachine, StateMachineCtx, Transition, run},
};

#[derive(Debug)]
pub struct NopCtx<'a> {
    _lt: PhantomData<&'a ()>,

    /// The connection and session counters this NOP runs on.
    pub link: Arc<Connection>,
    pub lun: Lun,
    pub itt: Itt,
    /// CmdSN snapshot; NOP-Out is immediate and does not advance it.
    pub cmd_sn: u32,
    pub ttt: u32,
    pub buf: [u8; HEADER_LEN],

    last_response: Option<PduResponse<NopInResponse>>,
    state: Option<NopStates>,
}

impl<'a> NopCtx<'a> {
    pub fn from_execute_env(env: ExecuteEnv, lun: Lun, ttt: u32) -> Self {
        let itt_gen = env.link.itt_gen.clone();
        Self::new(env.link, lun, &itt_gen, ttt)
    }

    /// Creates a new `NopCtx` for initiating a NOP-Out exchange.
    pub fn new(link: Arc<Connection>, lun: Lun, itt_gen: &IttGen, ttt: u32) -> Self {
        Self {
            cmd_sn: link.cmd_sn.load(Ordering::SeqCst),
            link,
            lun,
            itt: itt_gen.fetch_inc(),
            ttt,
            buf: [0u8; HEADER_LEN],
            state: Some(NopStates::Start(Start)),
            last_response: None,
            _lt: PhantomData,
        }
    }

    /// Resets the state of the context to the initial state.
    pub fn set_default_state(&mut self) {
        self.state = Some(NopStates::Start(Start));
    }

    /// Validates the header of the last received NOP-In response.
    pub fn validate_last_response_header(&mut self) -> Result<&NopInResponse> {
        let header = self
            .last_response
            .as_ref()
            .context("missing NOP-In")?
            .header_view()?;
        if !self.link.conn.erl1() || header.initiator_task_tag.get() != Itt::RESERVED {
            self.link
                .conn
                .complete_status(&self.link.exp_stat_sn, header.stat_sn.get());
        }
        Ok(header)
    }

    /// Creates a new `NopCtx` for replying to a NOP-In.
    pub fn for_reply(
        link: Arc<Connection>,
        response: PduResponse<NopInResponse>,
    ) -> Result<Self> {
        let header = response.header_view()?;
        Ok(Self {
            cmd_sn: link.cmd_sn.load(Ordering::SeqCst),
            link,
            lun: header.lun.get().into(),
            itt: Itt::new(0)?,
            ttt: header.target_task_tag.get(),
            buf: [0u8; HEADER_LEN],
            last_response: Some(response),
            state: Some(NopStates::Reply(Reply)),
            _lt: PhantomData,
        })
    }
}

/// Represents the initial state of a NOP-Out operation.
#[derive(Debug)]
pub struct Start;

/// Represents the state of waiting for a NOP-In response.
#[derive(Debug)]
pub struct Wait;

/// Represents the state of sending a NOP-Out in reply to a NOP-In.
#[derive(Debug)]
pub struct Reply;

/// Defines the possible states for a NOP-Out/NOP-In operation state machine.
#[derive(Debug)]
pub enum NopStates {
    Start(Start),
    Wait(Wait),
    Reply(Reply),
}

type NopStepOut = Result<Transition<NopStates>>;

impl StateMachine<NopCtx<'_>, NopStepOut> for Start {
    async fn step(&self, ctx: &mut NopCtx<'_>, io: &mut Exchange) -> NopStepOut {
        let exp_stat_sn = ctx.link.exp_stat_sn.load(Ordering::SeqCst);

        let header = NopOutRequestBuilder::new()
            .cmd_sn(ctx.cmd_sn)
            .lun(ctx.lun)
            .initiator_task_tag(ctx.itt)
            .target_task_tag(ctx.ttt)
            .exp_stat_sn(exp_stat_sn)
            .immediate();

        header.header.to_bhs_bytes(ctx.buf.as_mut_slice())?;

        let builder =
            PduRequest::<NopOutRequest>::new_request(ctx.buf, &ctx.link.conn.cfg);
        io.start(&ctx.link.conn, ctx.itt, builder).await?;
        Ok(Transition::Next(NopStates::Wait(Wait)))
    }
}

impl StateMachine<NopCtx<'_>, NopStepOut> for Wait {
    async fn step(&self, ctx: &mut NopCtx<'_>, io: &mut Exchange) -> NopStepOut {
        ctx.last_response = Some(
            io.recv::<NopInResponse>()
                .await
                .context("expected NOP-In")?,
        );
        ctx.validate_last_response_header()?;
        Ok(Transition::Done)
    }
}

impl StateMachine<NopCtx<'_>, NopStepOut> for Reply {
    async fn step(&self, ctx: &mut NopCtx<'_>, _io: &mut Exchange) -> NopStepOut {
        ctx.validate_last_response_header()?;

        // ITT for response NOP-In = 0xFFFF_FFFF (RESERVED)
        let hdr = NopOutRequestBuilder::new()
            .immediate()
            .lun(ctx.lun)
            .initiator_task_tag(Itt::RESERVED)
            .target_task_tag(ctx.ttt)
            .cmd_sn(ctx.cmd_sn)
            .exp_stat_sn(ctx.link.exp_stat_sn.load(Ordering::SeqCst))
            .header;

        hdr.to_bhs_bytes(ctx.buf.as_mut_slice())?;
        let pdu = PduRequest::<NopOutRequest>::new_request(ctx.buf, &ctx.link.conn.cfg);

        // Response — fire-and-forget (ITT = RESERVED)
        ctx.link.conn.send(pdu).await?;

        Ok(Transition::Done)
    }
}

impl StateMachine<NopCtx<'_>, NopStepOut> for NopStates {
    async fn step(&self, ctx: &mut NopCtx<'_>, io: &mut Exchange) -> NopStepOut {
        match self {
            NopStates::Start(s) => s.step(ctx, io).await,
            NopStates::Wait(s) => s.step(ctx, io).await,
            NopStates::Reply(s) => s.step(ctx, io).await,
        }
    }
}

impl<'s> StateMachineCtx<NopCtx<'s>, PduResponse<NopInResponse>> for NopCtx<'s> {
    async fn execute(
        &mut self,
        _cancel: &CancellationToken,
    ) -> Result<PduResponse<NopInResponse>> {
        debug!("Loop Nop");
        self.link.conn.track_status(&self.link.exp_stat_sn);
        let initial = self.state.take().context("state must be set NopCtx")?;
        run(self, initial).await?;
        self.last_response.take().context("no last response in ctx")
    }
}
