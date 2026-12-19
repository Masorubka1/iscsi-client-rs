//! This module defines the state machine for the iSCSI CHAP authentication
//! process. It includes the states and transitions for handling the CHAP
//! exchange.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::ensure;

use super::chap::{answer, field};
use crate::{
    cfg::config::{AuthConfig, login_keys_security},
    client::Exchange,
    models::{
        identifiers::Itt,
        login::{common::Stage, request::LoginRequestBuilder},
    },
    state_machine::{
        common::{StateMachine, Transition},
        login::common::{
            LoginCtx, LoginStates, LoginStepOut, enter_full_feature, follow_up_header,
            login_request,
        },
    },
};

/// Represents the initial state for a CHAP (Challenge-Handshake Authentication
/// Protocol) login.
#[derive(Debug)]
pub struct ChapSecurity;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for ChapSecurity {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        ctx.conn.cfg.login.auth.validate()?;
        let header = LoginRequestBuilder::new(ctx.isid, ctx.tsih)
            .csg(Stage::Security)
            .nsg(Stage::Security)
            .initiator_task_tag(Itt::default())
            .connection_id(ctx.cid)
            .cmd_sn(0)
            .exp_stat_sn(0);
        let keys = login_keys_security(&ctx.conn.cfg);
        ctx.last_response = Some(login_request(ctx, io, header, &keys).await?);
        if matches!(ctx.conn.cfg.login.auth, AuthConfig::MutualChap { .. }) {
            ensure!(
                field(ctx.validate_last_response_pdu()?.data()?, "AuthMethod")? == "CHAP",
                "target did not select CHAP"
            );
        }
        Ok(Transition::Next(LoginStates::ChapA(ChapA)))
    }
}

/// Represents the state where the initiator sends the CHAP algorithm (CHAP_A)
/// to the target.
#[derive(Debug)]
pub struct ChapA;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for ChapA {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        let header = follow_up_header(ctx)?
            .csg(Stage::Security)
            .nsg(Stage::Security);
        ctx.last_response = Some(login_request(ctx, io, header, b"CHAP_A=5\0").await?);
        Ok(Transition::Next(LoginStates::ChapAnswer(ChapAnswer)))
    }
}

/// Represents the state where the initiator sends the CHAP response (CHAP_R) to
/// the target.
#[derive(Debug)]
pub struct ChapAnswer;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for ChapAnswer {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        let data = ctx.validate_last_response_pdu()?.data()?;
        let (keys, proof) = answer(&ctx.conn.cfg.login.auth, data)?;
        let header = follow_up_header(ctx)?
            .transit()
            .csg(Stage::Security)
            .nsg(Stage::Operational);
        ctx.last_response = Some(login_request(ctx, io, header, &keys).await?);
        if let Some(proof) = proof {
            let response = ctx.validate_last_response_pdu()?;
            let flags = response.header_view()?.flags;
            ensure!(
                flags.transit()
                    && flags.csg() == Some(Stage::Security)
                    && flags.nsg() == Some(Stage::Operational),
                "invalid mutual CHAP transition"
            );
            proof.verify(response.data()?)?;
        }
        Ok(Transition::Next(LoginStates::ChapOpToFull(ChapOpToFull)))
    }
}

/// Represents the state of transitioning from the operational phase to the full
/// feature phase after a successful CHAP authentication.
#[derive(Debug)]
pub struct ChapOpToFull;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for ChapOpToFull {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        enter_full_feature(ctx, io).await
    }
}
