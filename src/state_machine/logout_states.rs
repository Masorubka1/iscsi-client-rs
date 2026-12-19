// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! This module defines the state machine for the iSCSI Logout process.

use std::{
    marker::PhantomData,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    client::{Exchange, client::ClientConnection, pool_sessions::ExecuteEnv},
    models::{
        common::HEADER_LEN,
        data_fromat::{PduRequest, PduResponse},
        identifiers::{Cid, Itt, IttGen},
        logout::{
            common::{LogoutReason, LogoutResponseCode},
            request::{LogoutRequest, LogoutRequestBuilder},
            response::LogoutResponse,
        },
    },
    state_machine::common::{StateMachine, StateMachineCtx, Transition, run},
};

#[derive(Debug)]
pub struct LogoutCtx<'a> {
    _lt: PhantomData<&'a ()>,

    pub conn: Arc<ClientConnection>,
    pub itt: Itt,
    pub cmd_sn: Arc<AtomicU32>,
    pub exp_stat_sn: Arc<AtomicU32>,
    /// Connection to close when logout targets one connection.
    pub cid: Cid,
    pub reason: LogoutReason,
    pub buf: [u8; HEADER_LEN],

    pub last_response: Option<PduResponse<LogoutResponse>>,
    state: Option<LogoutStates>,
}

impl<'a> LogoutCtx<'a> {
    pub fn from_execute_env(env: ExecuteEnv, cid: Cid, reason: LogoutReason) -> Self {
        Self::new(
            env.conn,
            env.itt_gen.as_ref(),
            env.cmd_sn,
            env.exp_stat_sn,
            cid,
            reason,
        )
    }

    /// Creates a new `LogoutCtx` with the given connection and parameters.
    pub fn new(
        conn: Arc<ClientConnection>,
        itt_gen: &IttGen,
        cmd_sn: Arc<AtomicU32>,
        exp_stat_sn: Arc<AtomicU32>,
        cid: Cid,
        reason: LogoutReason,
    ) -> Self {
        Self {
            conn,
            itt: itt_gen.fetch_inc(),
            cmd_sn,
            exp_stat_sn,
            cid,
            reason,
            buf: [0u8; HEADER_LEN],
            state: Some(LogoutStates::Idle(Idle)),
            last_response: None,
            _lt: PhantomData,
        }
    }
}

/// Represents the initial state of a Logout operation.
#[derive(Debug)]
pub struct Idle;

/// Represents the state of waiting for a response to a Logout command.
#[derive(Debug)]
pub struct Wait;

/// Defines the possible states for a Logout operation state machine.
#[derive(Debug)]
pub enum LogoutStates {
    Idle(Idle),
    Wait(Wait),
}

type LogoutStepOut = Result<Transition<LogoutStates>>;

impl StateMachine<LogoutCtx<'_>, LogoutStepOut> for Idle {
    async fn step(&self, ctx: &mut LogoutCtx<'_>, io: &mut Exchange) -> LogoutStepOut {
        let _submission = ctx.conn.begin_submission().await;
        // LogoutRequestBuilder sets the immediate bit.
        let cmd_sn = ctx.cmd_sn.load(Ordering::SeqCst);
        let exp_stat_sn = ctx.exp_stat_sn.load(Ordering::SeqCst);
        let header = LogoutRequestBuilder::new(ctx.reason.clone(), ctx.itt, ctx.cid)
            .cmd_sn(cmd_sn)
            .exp_stat_sn(exp_stat_sn);

        header.header.to_bhs_bytes(ctx.buf.as_mut_slice())?;

        let builder = PduRequest::<LogoutRequest>::new_request(ctx.buf, &ctx.conn.cfg);
        io.logout(&ctx.conn, ctx.itt, builder).await?;
        Ok(Transition::Next(LogoutStates::Wait(Wait)))
    }
}

impl StateMachine<LogoutCtx<'_>, LogoutStepOut> for Wait {
    async fn step(&self, ctx: &mut LogoutCtx<'_>, io: &mut Exchange) -> LogoutStepOut {
        let rsp = io.recv::<LogoutResponse>().await?;
        let hv = rsp.header_view()?;

        ctx.conn.complete_status(&ctx.exp_stat_sn, hv.stat_sn.get());

        if hv.response.decode()? != LogoutResponseCode::Success {
            bail!("LogoutResp: target returned {:?}", hv.response);
        }

        ctx.last_response = Some(rsp);
        Ok(Transition::Done)
    }
}

impl StateMachine<LogoutCtx<'_>, LogoutStepOut> for LogoutStates {
    async fn step(&self, ctx: &mut LogoutCtx<'_>, io: &mut Exchange) -> LogoutStepOut {
        match self {
            LogoutStates::Idle(s) => s.step(ctx, io).await,
            LogoutStates::Wait(s) => s.step(ctx, io).await,
        }
    }
}

impl<'ctx> StateMachineCtx<LogoutCtx<'ctx>, PduResponse<LogoutResponse>>
    for LogoutCtx<'ctx>
{
    async fn execute(
        &mut self,
        _cancel: &CancellationToken,
    ) -> Result<PduResponse<LogoutResponse>> {
        debug!("Loop logout");
        self.conn.track_status(&self.exp_stat_sn);
        let initial = self.state.take().context("state must be set LogoutCtx")?;
        run(self, initial).await?;
        self.last_response.take().context("no last response in ctx")
    }
}
