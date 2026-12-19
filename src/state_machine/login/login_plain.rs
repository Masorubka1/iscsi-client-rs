//! This module defines the state machine for the iSCSI plain login process.
//! It includes the state and transitions for handling an unauthenticated login.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use crate::{
    cfg::config::{login_keys_security, operational_keys},
    client::Exchange,
    models::{
        identifiers::Itt,
        login::{common::Stage, request::LoginRequestBuilder},
    },
    state_machine::{
        common::{StateMachine, Transition},
        login::common::{
            LoginCtx, LoginStates, LoginStepOut, enter_full_feature, login_request,
            verify_operational_negotiation,
        },
    },
};

/// Represents the initial state for a plain (unauthenticated) login.
#[derive(Debug)]
pub struct PlainStart;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for PlainStart {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        let header = LoginRequestBuilder::new(ctx.isid, ctx.tsih)
            .transit()
            .csg(Stage::Operational)
            .nsg(Stage::FullFeature)
            .versions(0, 0)
            .initiator_task_tag(Itt::default())
            .connection_id(ctx.cid);
        let mut keys = login_keys_security(&ctx.conn.cfg);
        keys.extend_from_slice(&operational_keys(&ctx.conn.cfg, ctx.tsih.is_none()));
        let rsp = login_request(ctx, io, header, &keys).await?;
        let transition = match rsp.header_view()?.flags.nsg() {
            Some(Stage::FullFeature) => {
                verify_operational_negotiation(&ctx.conn.cfg, ctx.tsih.is_none(), &rsp)?;
                Transition::Done
            },
            Some(Stage::Operational) => {
                Transition::Next(LoginStates::PlainOpToFull(PlainOpToFull))
            },
            other => anyhow::bail!("plain login unexpected NSG={other:?}"),
        };
        ctx.last_response = Some(rsp);
        Ok(transition)
    }
}

/// Represents the follow-up operational step for targets that don't accept a
/// one-shot plain transition to Full Feature.
#[derive(Debug)]
pub struct PlainOpToFull;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for PlainOpToFull {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        enter_full_feature(ctx, io).await
    }
}
