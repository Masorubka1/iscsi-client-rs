// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Per-connection StatSN tracking for ERL1 (RFC 7143 §§7.8–7.9).
//! Receipt and acknowledgement differ when a READ is still missing data.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

use anyhow::{Result, bail, ensure};

use super::ClientConnection;
use crate::{
    cfg::enums::Digest,
    client::transport::IncomingPdu,
    models::{
        common::{BasicHeaderSegment, HEADER_LEN},
        data_fromat::PduRequest,
        identifiers::{Cid, Itt},
        logout::common::LogoutReason,
        nop::request::{NopOutRequest, NopOutRequestBuilder},
        opcode::{BhsOpcode, Opcode},
        snack::SnackRequest,
    },
};

#[derive(Debug, thiserror::Error)]
#[error("{0} SNACK rejected: Protocol Service CRC error")]
pub(crate) struct SnackRejected(pub(crate) &'static str);

#[derive(Debug)]
pub(super) struct StatusWindow {
    pub(super) ack: Arc<AtomicU32>,
    state: Mutex<Window>,
}

#[derive(Debug)]
struct Window {
    probe: Option<Itt>,
    covered: u32,
    received: HashMap<u32, (Itt, bool)>,
    retries: HashMap<u32, u8>,
}

impl StatusWindow {
    fn observe(
        &self,
        sn: u32,
        itt: Itt,
        numbered: bool,
        corrupt: bool,
        replacement: bool,
        limit: usize,
    ) -> Result<(bool, Option<SnackRequest>)> {
        let mut state = self.state.lock().expect("status window");
        let base = self.ack.load(Ordering::SeqCst);
        let distance = sn.wrapping_sub(base);
        if distance >= 1 << 31 {
            return Ok((!numbered, None));
        }
        ensure!(
            distance as usize <= limit,
            "StatSN gap exceeds recovery window"
        );
        if let Some(&(owner, complete)) = state.received.get(&sn) {
            // An R-Data response can replace a pending status with the same StatSN.
            if numbered && !complete {
                ensure!(owner == itt, "StatSN {sn} changed ITT");
            }
            if !numbered || complete || !replacement {
                return Ok((!numbered, None));
            }
            if !corrupt {
                state.retries.remove(&sn);
                return Ok((true, None));
            }
        }
        let first = state.covered;
        let gap = sn.wrapping_sub(first);
        let mut request = None;
        if gap < 1 << 31 {
            let count = gap + u32::from(corrupt);
            if count > 0 {
                request = Some(SnackRequest::status(first, count, base));
            }
            state.covered = sn.wrapping_add(u32::from(numbered));
        }
        if corrupt {
            let retries = state.retries.entry(sn).or_default();
            ensure!(*retries < 3, "repeated status digest error at StatSN {sn}");
            *retries += 1;
            return Ok((
                false,
                request.or_else(|| Some(SnackRequest::status(sn, 1, base))),
            ));
        }
        if numbered {
            state.retries.remove(&sn);
            state.received.insert(sn, (itt, false));
        }
        Ok((true, request))
    }

    fn complete(&self, sn: u32) {
        let mut state = self.state.lock().expect("status window");
        if let Some(entry) = state.received.get_mut(&sn) {
            entry.1 = true;
        }
        let mut next = self.ack.load(Ordering::SeqCst);
        while state.received.get(&next).is_some_and(|entry| entry.1) {
            state.received.remove(&next);
            next = next.wrapping_add(1);
        }
        self.ack.store(next, Ordering::SeqCst);
    }
}

impl ClientConnection {
    /// Abandoning a transfer without its final status leaves the connection
    /// unable to advance ExpStatSN. A concluded task can fail independently.
    pub(crate) fn transfer_error(&self, error: &anyhow::Error) {
        if !error.is::<crate::client::TaskAborted>() && !error.is::<SnackRejected>() {
            self.poison(format!("ERL1 recovery failed: {error}"));
        }
    }

    pub(crate) fn erl1(&self) -> bool {
        self.cfg.login.recovery.error_recovery_level == 1
    }

    pub(crate) fn track_status(&self, ack: &Arc<AtomicU32>) {
        if self.erl1() {
            self.recovery.get_or_init(|| StatusWindow {
                ack: ack.clone(),
                state: Mutex::new(Window {
                    probe: None,
                    covered: ack.load(Ordering::SeqCst),
                    received: HashMap::new(),
                    retries: HashMap::new(),
                }),
            });
        }
    }

    pub(crate) fn complete_status(&self, ack: &AtomicU32, sn: u32) {
        if let Some(window) = self.recovery.get() {
            window.complete(sn);
        } else {
            ack.store(sn.wrapping_add(1), Ordering::SeqCst);
        }
    }

    pub(crate) async fn send_snack(&self, snack: SnackRequest) -> Result<()> {
        let mut header = [0; HEADER_LEN];
        snack.to_bhs_bytes(&mut header)?;
        self.send(PduRequest::<SnackRequest>::new_request(header, &self.cfg))
            .await
    }

    /// One solicited NOP-In exposes a lost final status even on an idle
    /// connection. All stalled exchanges share the same probe.
    pub(super) async fn probe_status(&self) -> Result<()> {
        let Some(session) = self.session_ref.get().and_then(|sr| sr.session.upgrade())
        else {
            return Ok(());
        };
        let window = self.recovery.get().expect("ERL1 initialized");
        let itt = {
            let mut state = window.state.lock().expect("status window");
            if state.probe.is_some() {
                return Ok(());
            }
            let itt = session.itt_gen.fetch_inc();
            state.probe = Some(itt);
            itt
        };
        let mut header = [0; HEADER_LEN];
        NopOutRequestBuilder::new()
            .immediate()
            .cmd_sn(session.cmd_sn.load(Ordering::SeqCst))
            .exp_stat_sn(window.ack.load(Ordering::SeqCst))
            .initiator_task_tag(itt)
            .target_task_tag(NopOutRequest::DEFAULT_TAG)
            .header
            .to_bhs_bytes(&mut header)?;
        self.send(PduRequest::<NopOutRequest>::new_request(header, &self.cfg))
            .await
    }

    fn handle_event(&self, event: u8, cid: Cid) -> Result<()> {
        if matches!(event, 0 | 255) {
            tracing::warn!(event, "asynchronous target notification");
            return Ok(());
        }
        let sr = self
            .session_ref
            .get()
            .ok_or_else(|| anyhow::anyhow!("unbound Async Message"))?;
        let session = sr
            .session
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("session dropped"))?;
        match event {
            1 => {
                self.quiesce_writes();
                let local = sr.cid;
                // The socket reader must remain available for Logout Response.
                tokio::spawn(async move {
                    if let Err(error) = session
                        .logout(LogoutReason::CloseConnection, Some(local))
                        .await
                        && let Some(connection) = session.conns.get(&local)
                    {
                        connection
                            .conn
                            .poison(format!("target requested logout failed: {error}"));
                    }
                });
            },
            2 => {
                if let Some(connection) = session.conns.get(&cid) {
                    connection.conn.poison("target dropped connection");
                }
            },
            3 => {
                for connection in session.conns.iter() {
                    connection.conn.poison("target dropped session");
                }
            },
            _ => bail!("unsupported asynchronous event {event}"),
        }
        Ok(())
    }

    pub(super) async fn recover_incoming(
        &self,
        incoming: &mut IncomingPdu,
    ) -> Result<bool> {
        let window = self.recovery.get().expect("ERL1 initialized");
        let h = &incoming.pdu.header;
        let op = BhsOpcode::try_from(h[0])?.opcode;
        ensure!(
            op != Opcode::LoginResp && h[0] & 0x20 != 0,
            "unexpected full-feature opcode {op:?}"
        );
        let start = usize::from(h[4]) * 4
            + 4 * usize::from(self.cfg.login.integrity.header_digest == Digest::CRC32C);
        let len = u32::from_be_bytes([0, h[5], h[6], h[7]]) as usize;
        ensure!(op != Opcode::ReadyToTransfer || len == 0, "R2T has data");
        let data = incoming
            .pdu
            .payload
            .get(start..)
            .ok_or_else(|| anyhow::anyhow!("truncated PDU"))?;
        // The READ exchange handles damaged Data-In, including S=1, by DataSN.
        let corrupt = op != Opcode::ScsiDataIn
            && len > 0
            && self.cfg.login.integrity.data_digest == Digest::CRC32C
            && {
                let (body, digest) = data
                    .split_at_checked(len.next_multiple_of(4))
                    .ok_or_else(|| anyhow::anyhow!("truncated data segment"))?;
                crc32c::crc32c(body).to_le_bytes() != digest
            };
        let sn = u32::from_be_bytes(h[24..28].try_into()?);
        let numbered = match op {
            Opcode::ScsiDataIn if h[1] & 1 == 0 => return Ok(true),
            Opcode::ReadyToTransfer => false,
            Opcode::NopIn if incoming.unsolicited_nop => false,
            _ => true,
        };
        if corrupt && !numbered {
            return Ok(false);
        }
        let (deliver, snack) = window.observe(
            sn,
            incoming.itt,
            numbered,
            corrupt,
            op == Opcode::ScsiDataIn
                || (op == Opcode::ScsiCommandResp && h[20..24] != [0; 4]),
            self.cfg
                .runtime
                .response_queue_capacity
                .saturating_add(self.pending.inflight_count()),
        )?;
        if let Some(snack) = snack {
            self.send_snack(snack).await?;
        }
        if !deliver || corrupt {
            return Ok(false);
        }
        if op == Opcode::NopIn && numbered {
            let probe = window
                .state
                .lock()
                .expect("status window")
                .probe
                .take_if(|itt| *itt == incoming.itt);
            if probe.is_some() {
                window.complete(sn);
                return Ok(false);
            }
        }
        if op == Opcode::AsyncMessage {
            window.complete(sn);
            self.handle_event(h[36], Cid::new(u16::from_be_bytes([h[38], h[39]])))?;
            return Ok(false);
        }
        if op == Opcode::Reject {
            ensure!(len >= HEADER_LEN, "truncated Reject");
            let original = BhsOpcode::try_from(data[0])?.opcode;
            let itt = Itt::from(u32::from_be_bytes(data[16..20].try_into()?));
            window.complete(sn);
            if original == Opcode::ScsiDataOut && h[2] == 2 {
                // Only a new Recovery R2T authorizes another Data-Out.
                return Ok(false);
            }
            ensure!(
                itt.get() != Itt::RESERVED,
                "connection-level SNACK rejected, reason {:#x}",
                h[2]
            );
            incoming.itt = itt;
            if original == Opcode::ScsiCommandReq && h[2] != 2 {
                bail!("command rejected, CmdSN gap (reason {:#x})", h[2]);
            }
        }
        Ok(true)
    }
}
