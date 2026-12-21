// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! This module defines the state machine for the iSCSI Test Unit Ready (TUR)
//! command.

use std::{
    marker::PhantomData,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    client::{
        Exchange,
        pool_sessions::{Connection, ExecuteEnv},
    },
    models::{
        command::{
            common::{ScsiStatus, TaskAttribute},
            request::ScsiCommandRequestBuilder,
            response::ScsiCommandResponse,
        },
        common::HEADER_LEN,
        data_fromat::PduResponse,
        identifiers::{Itt, IttGen, Lun},
    },
    state_machine::common::{StateMachine, StateMachineCtx, Transition, run},
};

/// This structure represents the context for a SCSI Test Unit Ready (TUR)
/// command.
#[derive(Debug)]
pub struct TurCtx<'a> {
    _lt: PhantomData<&'a ()>,

    /// The connection and session counters this TUR runs on.
    pub link: Arc<Connection>,
    pub itt: Itt,
    pub lun: Lun,
    pub buf: [u8; HEADER_LEN],
    /// The SCSI Command Descriptor Block.
    pub cbd: [u8; 16],

    /// The last received command response.
    pub last_response: Option<PduResponse<ScsiCommandResponse>>,
    state: Option<TurStates>,
}

impl<'a> TurCtx<'a> {
    pub fn from_execute_env(env: ExecuteEnv, lun: Lun) -> Self {
        let itt_gen = env.link.itt_gen.clone();
        Self::new(env.link, &itt_gen, lun)
    }

    /// Creates a new `TurCtx` for a TUR operation.
    pub fn new(link: Arc<Connection>, itt_gen: &IttGen, lun: Lun) -> Self {
        Self {
            link,
            itt: itt_gen.fetch_inc(),
            lun,
            buf: [0u8; HEADER_LEN],
            cbd: [0u8; 16],
            last_response: None,
            state: Some(TurStates::Idle(Idle)),
            _lt: PhantomData,
        }
    }
}

/// Represents the initial state of a TUR operation.
#[derive(Debug)]
pub struct Idle;

/// Represents the state of waiting for a response to a TUR command.
#[derive(Debug)]
pub struct Wait;

/// Defines the possible states for a SCSI Test Unit Ready (TUR) operation state
/// machine.
#[derive(Debug)]
pub enum TurStates {
    Idle(Idle),
    Wait(Wait),
}

type TurStepOut = Result<Transition<TurStates>>;

impl StateMachine<TurCtx<'_>, TurStepOut> for Idle {
    async fn step(&self, ctx: &mut TurCtx<'_>, io: &mut Exchange) -> TurStepOut {
        ctx.cbd = crate::scsi_cdb::TestUnitReady::new().build();

        let esn = ctx.link.exp_stat_sn.load(Ordering::SeqCst);

        let header = ScsiCommandRequestBuilder::new()
            .initiator_task_tag(ctx.itt)
            .lun(ctx.lun.get())
            .exp_stat_sn(esn)
            .task_attribute(TaskAttribute::Simple)
            .expected_data_transfer_length(0)
            .scsi_descriptor_block(&ctx.cbd);

        io.start_scsi(
            &ctx.link.conn,
            &ctx.link.cmd_sn,
            header.header,
            &mut ctx.buf,
            &[],
        )
        .await?;
        Ok(Transition::Next(TurStates::Wait(Wait)))
    }
}

impl StateMachine<TurCtx<'_>, TurStepOut> for Wait {
    async fn step(&self, ctx: &mut TurCtx<'_>, io: &mut Exchange) -> TurStepOut {
        let rsp = io.recv::<ScsiCommandResponse>().await?;
        let hv = rsp.header_view()?;

        ctx.link
            .conn
            .complete_status(&ctx.link.exp_stat_sn, hv.stat_sn.get());

        let scsi_status = hv.status.decode()?;
        if scsi_status != ScsiStatus::Good {
            let data = rsp.data()?;
            if !data.is_empty() {
                bail!(
                    "TEST UNIT READY failed: status={:?}, sense ({} bytes)={:02X?}",
                    scsi_status,
                    data.len(),
                    data
                );
            }
            bail!("TEST UNIT READY failed: status={:?}", scsi_status);
        }
        ctx.last_response = Some(rsp);
        Ok(Transition::Done)
    }
}

impl StateMachine<TurCtx<'_>, TurStepOut> for TurStates {
    async fn step(&self, ctx: &mut TurCtx<'_>, io: &mut Exchange) -> TurStepOut {
        match self {
            TurStates::Idle(s) => s.step(ctx, io).await,
            TurStates::Wait(s) => s.step(ctx, io).await,
        }
    }
}

impl<'ctx> StateMachineCtx<TurCtx<'ctx>, PduResponse<ScsiCommandResponse>>
    for TurCtx<'ctx>
{
    async fn execute(
        &mut self,
        _cancel: &CancellationToken,
    ) -> Result<PduResponse<ScsiCommandResponse>> {
        debug!("Loop TUR");

        self.link.conn.track_status(&self.link.exp_stat_sn);
        let initial = self.state.take().context("state must be set TurCtx")?;
        run(self, initial).await?;
        self.last_response.take().context("no last response in ctx")
    }
}
