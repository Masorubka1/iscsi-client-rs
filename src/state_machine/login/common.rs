//! This module defines common structures and enums for the iSCSI Login state
//! machine. It provides the context and state definitions for handling the
//! login process.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{collections::HashMap, marker::PhantomData, sync::Arc};

use anyhow::{Context, Result, anyhow, bail};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    cfg::config::{AuthConfig, Config, operational_keys},
    client::{Exchange, client::ClientConnection},
    models::{
        common::{BasicHeaderSegment, Builder, HEADER_LEN},
        data_fromat::{PduRequest, PduResponse},
        identifiers::{Cid, Isid, Tsih},
        login::{
            common::Stage,
            request::{LoginRequest, LoginRequestBuilder},
            response::LoginResponse,
        },
    },
    state_machine::{
        common::{StateMachine, StateMachineCtx, Transition, run},
        login::{
            login_chap::{ChapA, ChapAnswer, ChapOpToFull, ChapSecurity},
            login_plain::{PlainOpToFull, PlainStart},
        },
    },
};

/// This structure represents the context for a Login command.
#[derive(Debug)]
pub struct LoginCtx<'a> {
    _lt: PhantomData<&'a ()>,

    /// The client connection.
    pub conn: Arc<ClientConnection>,
    /// The Initiator Session ID.
    pub isid: Isid,
    /// The Connection ID.
    pub cid: Cid,
    /// The Target Session Identifying Handle.
    pub tsih: Tsih,
    /// A buffer for the BHS.
    pub buf: [u8; HEADER_LEN],

    /// The last received login response.
    pub last_response: Option<PduResponse<LoginResponse>>,

    state: Option<LoginStates>,
}

impl<'a> LoginCtx<'a> {
    /// Creates a new `LoginCtx` for a login operation.
    pub fn new(conn: Arc<ClientConnection>, isid: Isid, cid: Cid, tsih: Tsih) -> Self {
        Self {
            conn,
            isid,
            cid,
            tsih,
            buf: [0u8; HEADER_LEN],
            last_response: None,
            state: None,
            _lt: PhantomData,
        }
    }

    /// Run the login sequence selected by the connection configuration.
    pub(crate) async fn login(
        conn: &Arc<ClientConnection>,
        isid: Isid,
        cid: Cid,
        tsih: Tsih,
        cancel: &CancellationToken,
    ) -> Result<PduResponse<LoginResponse>> {
        let mut ctx = Self::new(conn.clone(), isid, cid, tsih);
        match &conn.cfg.login.auth {
            AuthConfig::Chap(_) | AuthConfig::MutualChap { .. } => ctx.set_chap_login(),
            AuthConfig::None => ctx.set_plain_login(),
        }
        let result = ctx.execute(cancel).await;
        if result.is_err() && matches!(conn.cfg.login.auth, AuthConfig::MutualChap { .. })
        {
            conn.poison("mutual CHAP login failed");
            let _ = conn.half_close_writes().await;
        }
        result
    }

    /// Sets the login state to use plain authentication.
    pub fn set_plain_login(&mut self) {
        self.state = Some(LoginStates::PlainStart(PlainStart));
    }

    /// Sets the login state to use CHAP authentication.
    pub fn set_chap_login(&mut self) {
        self.state = Some(LoginStates::ChapSecurity(ChapSecurity));
    }

    /// Validates and returns the header of the last login response.
    pub fn validate_last_response_header(&self) -> Result<&LoginResponse> {
        self.validate_last_response_pdu()?.header_view()
    }

    /// The previous response supplies the sequence numbers for the next step.
    pub fn validate_last_response_pdu(&self) -> Result<&PduResponse<LoginResponse>> {
        self.last_response
            .as_ref()
            .context("no last response in ctx")
    }
}

pub(super) fn follow_up_header(ctx: &LoginCtx<'_>) -> Result<LoginRequestBuilder> {
    let last = ctx.validate_last_response_header()?;
    Ok(LoginRequestBuilder::new(ctx.isid, last.tsih.get().into())
        .initiator_task_tag(last.get_initiator_task_tag())
        .connection_id(ctx.cid)
        .cmd_sn(last.exp_cmd_sn.get())
        .exp_stat_sn(last.stat_sn.get().wrapping_add(1)))
}

pub(super) async fn login_request(
    ctx: &mut LoginCtx<'_>,
    io: &mut Exchange,
    builder: LoginRequestBuilder,
    keys: &[u8],
) -> Result<PduResponse<LoginResponse>> {
    let header = builder.header;
    header.to_bhs_bytes(&mut ctx.buf)?;
    let mut pdu = PduRequest::<LoginRequest>::new_request(ctx.buf, &ctx.conn.cfg);
    pdu.append_data(keys)?;
    let response = io
        .login(&ctx.conn, header.get_initiator_task_tag(), pdu)
        .await?;
    let header = response.header_view()?;
    if header.status_class.raw() != 0 || header.status_detail.raw() != 0 {
        bail!(
            "login rejected with status {:?}/{:?}",
            header.status_class,
            header.status_detail
        );
    }
    Ok(response)
}

pub(super) async fn enter_full_feature(
    ctx: &mut LoginCtx<'_>,
    io: &mut Exchange,
) -> LoginStepOut {
    let last = ctx.validate_last_response_header()?;
    let header = follow_up_header(ctx)?
        .transit()
        .csg(Stage::Operational)
        .nsg(Stage::FullFeature)
        .versions(last.version_max, last.version_active);
    let keys = operational_keys(&ctx.conn.cfg, ctx.tsih.is_none());
    let rsp = login_request(ctx, io, header, &keys).await?;
    verify_operational_negotiation(&ctx.conn.cfg, ctx.tsih.is_none(), &rsp)?;
    ctx.last_response = Some(rsp);
    Ok(Transition::Done)
}

/// A type alias for the output of a login state machine step.
pub type LoginStepOut = Result<Transition<LoginStates>>;

/// Defines the possible states for a Login operation state machine.
#[derive(Debug)]
pub enum LoginStates {
    /// The initial state for plain authentication.
    PlainStart(PlainStart),
    /// The follow-up state for targets that require a second Operational step
    /// before entering Full Feature phase.
    PlainOpToFull(PlainOpToFull),
    /// The initial state for CHAP authentication.
    ChapSecurity(ChapSecurity),
    /// The state for sending the CHAP algorithm.
    ChapA(ChapA),
    /// The state for sending the CHAP answer.
    ChapAnswer(ChapAnswer),
    /// The state for transitioning from operational to full feature phase.
    ChapOpToFull(ChapOpToFull),
}

impl StateMachine<LoginCtx<'_>, LoginStepOut> for LoginStates {
    async fn step(&self, ctx: &mut LoginCtx<'_>, io: &mut Exchange) -> LoginStepOut {
        match self {
            LoginStates::PlainStart(s) => s.step(ctx, io).await,
            LoginStates::PlainOpToFull(s) => s.step(ctx, io).await,
            LoginStates::ChapSecurity(s) => s.step(ctx, io).await,
            LoginStates::ChapA(s) => s.step(ctx, io).await,
            LoginStates::ChapAnswer(s) => s.step(ctx, io).await,
            LoginStates::ChapOpToFull(s) => s.step(ctx, io).await,
        }
    }
}

impl<'ctx> StateMachineCtx<LoginCtx<'ctx>, PduResponse<LoginResponse>>
    for LoginCtx<'ctx>
{
    async fn execute(
        &mut self,
        _cancel: &CancellationToken,
    ) -> Result<PduResponse<LoginResponse>> {
        debug!("Loop login");
        let initial = self.state.take().context("state must be set LoginCtx")?;
        run(self, initial).await?;
        self.last_response.take().context("no last response in ctx")
    }
}

fn parse_login_text_map(data: &[u8]) -> Result<HashMap<String, Vec<String>>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for entry in data.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let entry_str = std::str::from_utf8(entry)
            .context("login response contains invalid UTF-8 text")?;
        let (key, value) = entry_str.split_once('=').ok_or_else(|| {
            anyhow!("login response entry '{entry_str}' is missing '=' separator")
        })?;
        let value = value.trim().to_string();
        if value == "NotUnderstood" {
            warn!("{}={}", key.to_string(), value);
            continue;
        }

        map.entry(key.to_string())
            .or_default()
            .push(value.trim().to_string());
    }
    Ok(map)
}

/// Ensures that the target accepted every operational key/value requested in
/// the configuration.
pub(crate) fn verify_operational_negotiation(
    cfg: &Config,
    leading: bool,
    rsp: &PduResponse<LoginResponse>,
) -> Result<()> {
    let header = rsp.header_view()?;
    match header.flags.nsg() {
        Some(Stage::FullFeature) => {},
        other => bail!(
            "login response NSG={other:?} (expected {:?}), status={:?}/{:?}",
            Stage::FullFeature,
            header.status_class,
            header.status_detail,
        ),
    }

    let data = rsp
        .data()
        .context("login response missing negotiation payload")?;
    if data.is_empty() {
        bail!("login response negotiation payload is empty");
    }

    let server = parse_login_text_map(data)?;
    if leading
        && cfg.login.recovery.error_recovery_level == 1
        && !matches!(server.get("ErrorRecoveryLevel").map(Vec::as_slice), Some([level]) if level == "1")
    {
        bail!("target did not confirm ErrorRecoveryLevel=1");
    }
    let expected_bytes = operational_keys(cfg, leading);
    let expected = parse_login_text_map(expected_bytes.as_slice())?;

    let mut mismatches = Vec::new();
    for (key, exp_values) in expected {
        for expected_value in exp_values {
            match server.get(&key) {
                Some(values) if values.iter().any(|v| v == &expected_value) => {},
                Some(values) => mismatches.push(format!(
                    "{key}: expected '{expected_value}' but target replied '{}'",
                    values.join(", ")
                )),
                None => {},
            }
        }
    }

    if mismatches.is_empty() {
        Ok(())
    } else {
        bail!("login negotiation mismatch: {}", mismatches.join("; "))
    }
}
