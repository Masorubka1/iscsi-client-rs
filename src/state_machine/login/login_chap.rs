//! This module defines the state machine for the iSCSI CHAP authentication
//! process. It includes the states and transitions for handling the CHAP
//! exchange.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use anyhow::{Context, Result};
use md5::{Digest, Md5};

use crate::{
    cfg::config::{AuthConfig, login_keys_chap_response, login_keys_security},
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

/* -------------------- helpers (CHAP) -------------------- */

/// CHAP_R = MD5( one-octet CHAP_ID || secret || challenge ), HEX uppercase with
/// prefix 0x
fn calc_chap_r_hex(id: u8, secret: &[u8], challenge: &[u8]) -> String {
    let mut h = Md5::new();
    h.update([id]);
    h.update(secret);
    h.update(challenge);
    let d = h.finalize();

    let mut s = String::with_capacity(2 + d.len() * 2);
    s.push_str("0x");
    for b in d {
        use core::fmt::Write;
        write!(&mut s, "{b:02X}").expect("WTF");
    }
    s
}

/// split CHAP_I/CHAP_C
fn parse_chap_challenge(txt_bytes: &[u8]) -> Result<(u8, Vec<u8>)> {
    let txt = String::from_utf8(txt_bytes.to_vec())?;
    let mut chap_i: Option<u8> = None;
    let mut chap_c_hex: Option<String> = None;

    for kv in txt.split_terminator('\x00') {
        let mut parts = kv.splitn(2, '=');
        match (parts.next(), parts.next()) {
            (Some("CHAP_I"), Some(v)) => chap_i = Some(v.trim().parse()?),
            (Some("CHAP_C"), Some(s)) => {
                let s = s.trim();
                let s = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .unwrap_or(s);
                chap_c_hex = Some(s.to_string());
            },
            _ => {},
        }
    }

    let id = chap_i.context("missing CHAP_I")?;
    let hex = chap_c_hex.context("missing CHAP_C")?;
    if hex.len() % 2 != 0 {
        anyhow::bail!("CHAP_C hex length must be even, got {}", hex.len());
    }
    let chal =
        hex::decode(&hex).with_context(|| format!("failed to decode CHAP_C: {hex}"))?;
    Ok((id, chal))
}

/// Represents the initial state for a CHAP (Challenge-Handshake Authentication
/// Protocol) login.
#[derive(Debug)]
pub struct ChapSecurity;

impl StateMachine<LoginCtx<'_>, LoginStepOut> for ChapSecurity {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        let header = LoginRequestBuilder::new(ctx.isid, ctx.tsih)
            .csg(Stage::Security)
            .nsg(Stage::Security)
            .initiator_task_tag(Itt::default())
            .connection_id(ctx.cid)
            .cmd_sn(0)
            .exp_stat_sn(0);
        let keys = login_keys_security(&ctx.conn.cfg);
        ctx.last_response = Some(login_request(ctx, io, header, &keys).await?);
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
        let (id, challenge) = parse_chap_challenge(data)?;
        let AuthConfig::Chap(auth) = &ctx.conn.cfg.login.auth else {
            anyhow::bail!("Target requires CHAP but config has no credentials");
        };
        let answer = calc_chap_r_hex(id, auth.secret.as_bytes(), &challenge);
        let keys = login_keys_chap_response(&auth.username, &answer);
        let header = follow_up_header(ctx)?
            .transit()
            .csg(Stage::Security)
            .nsg(Stage::Operational);
        ctx.last_response = Some(login_request(ctx, io, header, &keys).await?);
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
