//! This module defines common traits and enums for the state machine.
//! It provides the core building blocks for defining and executing state
//! machines.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::future::Future;

use anyhow::Result;
use tokio_util::sync::CancellationToken;

use crate::client::Exchange;

/// Represents the outcome of a state transition.
pub enum Transition<S> {
    /// Move to the next state.
    Next(S),
    /// Repeat this step with the same exchange.
    Stay,
    /// The command has completed.
    Done,
}

/// One protocol step. Errors stop execution immediately.
pub trait StateMachine<Ctx, Resp> {
    fn step(&self, ctx: &mut Ctx, io: &mut Exchange)
    -> impl Future<Output = Resp> + Send;
}

/// Keep the exchange alive across transitions and release it on every exit,
/// including cancellation of the execution future.
pub(crate) async fn run<Ctx, S>(ctx: &mut Ctx, mut state: S) -> Result<()>
where S: StateMachine<Ctx, Result<Transition<S>>> {
    let mut io = Exchange::default();
    loop {
        match state.step(ctx, &mut io).await? {
            Transition::Next(next) => state = next,
            Transition::Stay => continue,
            Transition::Done => return Ok(()),
        }
    }
}

/// A trait for executing a state machine.
pub trait StateMachineCtx<Ctx, Out = ()>: Sized {
    /// Executes the state machine to completion.
    fn execute(
        &mut self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Out>>;
}
