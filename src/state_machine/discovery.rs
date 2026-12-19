//! This module defines the state machine for iSCSI SendTargets discovery.

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::{marker::PhantomData, sync::Arc};

use anyhow::{Context, Result};
use rand::RngExt;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{
    cfg::config::Config,
    client::{Exchange, client::ClientConnection},
    models::{
        common::{Builder, HEADER_LEN},
        data_fromat::PduRequest,
        identifiers::{Cid, Isid, Itt, Tsih},
        logout::{
            common::LogoutReason,
            request::{LogoutRequest, LogoutRequestBuilder},
            response::LogoutResponse,
        },
        text::{
            request::{TextRequest, TextRequestBuilder},
            response::TextResponse,
        },
    },
    state_machine::{
        common::{StateMachine, StateMachineCtx, Transition, run},
        login::common::LoginCtx,
    },
};

// ── Public types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTarget {
    pub target_name: String,
    pub target_addresses: Vec<String>,
}

// ── Context ──────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct DiscoveryCtx<'a> {
    _lt: PhantomData<&'a ()>,

    pub conn: Option<Arc<ClientConnection>>,
    pub cfg: Config,
    pub cancel: CancellationToken,
    pub results: Vec<DiscoveredTarget>,
    pub itt: Itt,
    pub cmd_sn: u32,
    pub exp_stat_sn: u32,
    pub buf: [u8; HEADER_LEN],
    /// Initiator-selected identifier for the discovery session.
    pub isid: Isid,

    state: Option<DiscoveryStates>,
}

impl<'a> DiscoveryCtx<'a> {
    pub fn new(cfg: Config, cancel: CancellationToken) -> Self {
        let isid = {
            let mut rng = rand::rng();
            let mut buf = [0u8; 6];
            rng.fill(&mut buf);
            buf[0] = (buf[0] & 0x3F) | 0x40;
            buf
        };

        Self {
            conn: None,
            cfg,
            cancel,
            results: Vec::new(),
            itt: 0.into(),
            cmd_sn: 0,
            exp_stat_sn: 0,
            buf: [0u8; HEADER_LEN],
            isid: Isid::new(isid),
            state: Some(DiscoveryStates::Connect(Connect)),
            _lt: PhantomData,
        }
    }

    pub async fn discover(
        cfg: Config,
        cancel: CancellationToken,
    ) -> Result<Vec<DiscoveredTarget>> {
        let mut ctx = DiscoveryCtx::new(cfg, cancel);
        ctx.execute(&CancellationToken::new()).await
    }

    pub fn parse_send_targets_response(data: &[u8]) -> Vec<DiscoveredTarget> {
        let mut map: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();

        for entry in data.split(|b| *b == 0) {
            if entry.is_empty() {
                continue;
            }
            let entry_str = match std::str::from_utf8(entry) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let (key, value) = match entry_str.split_once('=') {
                Some(pair) => pair,
                None => continue,
            };
            map.entry(key.to_string())
                .or_default()
                .push(value.to_string());
        }

        let mut targets: Vec<DiscoveredTarget> = Vec::new();
        if let Some(names) = map.remove("TargetName") {
            for name in names {
                targets.push(DiscoveredTarget {
                    target_name: name,
                    target_addresses: Vec::new(),
                });
            }
        }

        if let Some(addrs) = map.remove("TargetAddress") {
            for (i, addr_str) in addrs.iter().enumerate() {
                let idx = i.min(targets.len().saturating_sub(1));
                if let Some(t) = targets.get_mut(idx) {
                    for sub in addr_str.split('\0').filter(|s| !s.is_empty()) {
                        t.target_addresses.push(sub.to_string());
                    }
                }
            }
        }

        targets
    }
}

// ── States ───────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct Connect;

#[derive(Debug)]
pub struct Login;

#[derive(Debug)]
pub struct SendTargets;

#[derive(Debug)]
pub struct Collect;

#[derive(Debug)]
pub struct Logout;

#[derive(Debug)]
pub enum DiscoveryStates {
    Connect(Connect),
    Login(Login),
    SendTargets(SendTargets),
    Collect(Collect),
    Logout(Logout),
}

type DiscoveryStep = Result<Transition<DiscoveryStates>>;

// ═══ Connect ═══════════════════════════════════════════════════════════════

impl StateMachine<DiscoveryCtx<'_>, DiscoveryStep> for Connect {
    async fn step(
        &self,
        ctx: &mut DiscoveryCtx<'_>,
        _io: &mut Exchange,
    ) -> DiscoveryStep {
        debug!(
            "Discovery: connecting to {}",
            ctx.cfg.login.transport.target_address
        );
        let conn = ClientConnection::connect(ctx.cfg.clone(), ctx.cancel.clone())
            .await
            .context("discovery connect failed")?;
        ctx.conn = Some(conn);
        Ok(Transition::Next(DiscoveryStates::Login(Login)))
    }
}

// ═══ Login (discovery session) ═════════════════════

impl StateMachine<DiscoveryCtx<'_>, DiscoveryStep> for Login {
    async fn step(
        &self,
        ctx: &mut DiscoveryCtx<'_>,
        _io: &mut Exchange,
    ) -> DiscoveryStep {
        let conn = ctx.conn.as_ref().context("no connection")?;

        let login_pdu =
            LoginCtx::login(conn, ctx.isid, Cid::ZERO, Tsih::NONE, &ctx.cancel)
                .await
                .context("discovery login failed")?;
        let hdr = login_pdu.header_view()?;
        debug!("Discovery login complete — TSIH={}", hdr.tsih.get());

        // RFC 7143 § 6.4: Discovery sessions keep CmdSN=0 / ExpStatSN=0
        ctx.cmd_sn = 0;
        ctx.exp_stat_sn = 0;

        Ok(Transition::Next(DiscoveryStates::SendTargets(SendTargets)))
    }
}

// ═══ SendTargets ═══════════════════════════════════════════════════════════

impl StateMachine<DiscoveryCtx<'_>, DiscoveryStep> for SendTargets {
    async fn step(&self, ctx: &mut DiscoveryCtx<'_>, io: &mut Exchange) -> DiscoveryStep {
        let conn = ctx.conn.as_ref().context("no connection")?;

        let header = TextRequestBuilder::new()
            .immediate()
            .lun(0)
            .initiator_task_tag(ctx.itt)
            .target_task_tag(TextRequest::DEFAULT_TAG)
            .cmd_sn(ctx.cmd_sn)
            .exp_stat_sn(ctx.exp_stat_sn);

        header.header.to_bhs_bytes(ctx.buf.as_mut_slice())?;

        let mut builder = PduRequest::<TextRequest>::new_request(ctx.buf, &conn.cfg);
        builder.append_data(b"SendTargets=All\0".as_slice())?;

        let itt = ctx.itt;
        io.start(conn, itt, builder).await?;

        debug!("Discovery: sent SendTargets=All (ITT={itt})");

        Ok(Transition::Next(DiscoveryStates::Collect(Collect)))
    }
}

// ═══ Collect ═══════════════════════════════════════════════════════════════

impl StateMachine<DiscoveryCtx<'_>, DiscoveryStep> for Collect {
    async fn step(&self, ctx: &mut DiscoveryCtx<'_>, io: &mut Exchange) -> DiscoveryStep {
        let mut all_data: Vec<u8> = Vec::new();

        loop {
            let (mut pdu, data) = io
                .recv_raw::<TextResponse>()
                .await
                .context("discovery text response read")?;
            let is_final = pdu
                .header_view()
                .map(|h| h.flags.get_final_bit())
                .unwrap_or(false);

            let _ = pdu.parse_with_buff(&data);

            all_data.extend_from_slice(data.as_ref());

            if is_final {
                break;
            }
        }

        debug!(
            "Discovery: received {} bytes of SendTargets response",
            all_data.len()
        );

        io.finish();
        ctx.results = DiscoveryCtx::parse_send_targets_response(&all_data);

        debug!("Discovery: parsed {} target(s)", ctx.results.len());

        let next = ctx.itt.get().wrapping_add(1);
        ctx.itt = Itt::new(next)?;
        Ok(Transition::Next(DiscoveryStates::Logout(Logout)))
    }
}

// ═══ Logout ════════════════════════════════════════════════════════════════

impl StateMachine<DiscoveryCtx<'_>, DiscoveryStep> for Logout {
    async fn step(&self, ctx: &mut DiscoveryCtx<'_>, io: &mut Exchange) -> DiscoveryStep {
        let conn = ctx.conn.as_ref().context("no connection")?;

        let header =
            LogoutRequestBuilder::new(LogoutReason::CloseSession, ctx.itt, Cid::ZERO)
                .cmd_sn(ctx.cmd_sn)
                .exp_stat_sn(ctx.exp_stat_sn);

        header.header.to_bhs_bytes(ctx.buf.as_mut_slice())?;

        let builder = PduRequest::<LogoutRequest>::new_request(ctx.buf, &conn.cfg);

        io.logout(conn, ctx.itt, builder).await?;

        match io.recv::<LogoutResponse>().await {
            Ok(_) => debug!("Discovery logout complete"),
            Err(e) => debug!("Discovery logout response: {e} (ignored)"),
        }

        conn.kill_now();

        Ok(Transition::Done)
    }
}

// ═══ StateMachineCtx ═══════════════════════════════════════════════════════

impl StateMachine<DiscoveryCtx<'_>, DiscoveryStep> for DiscoveryStates {
    async fn step(&self, ctx: &mut DiscoveryCtx<'_>, io: &mut Exchange) -> DiscoveryStep {
        match self {
            DiscoveryStates::Connect(s) => s.step(ctx, io).await,
            DiscoveryStates::Login(s) => s.step(ctx, io).await,
            DiscoveryStates::SendTargets(s) => s.step(ctx, io).await,
            DiscoveryStates::Collect(s) => s.step(ctx, io).await,
            DiscoveryStates::Logout(s) => s.step(ctx, io).await,
        }
    }
}

impl<'ctx> StateMachineCtx<DiscoveryCtx<'ctx>, Vec<DiscoveredTarget>>
    for DiscoveryCtx<'ctx>
{
    async fn execute(
        &mut self,
        _cancel: &CancellationToken,
    ) -> Result<Vec<DiscoveredTarget>> {
        debug!("Discovery loop start");
        let initial = self
            .state
            .take()
            .context("state must be set DiscoveryCtx")?;
        run(self, initial).await?;
        Ok(std::mem::take(&mut self.results))
    }
}
