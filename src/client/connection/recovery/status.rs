// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Track received and completed StatSNs separately across parallel tasks.

use std::collections::HashMap;

use anyhow::{Result, ensure};

use super::{Arc, AtomicU32, Itt, Mutex, Ordering, SnackRequest};

#[derive(Debug)]
pub(crate) struct StatusWindow {
    pub(crate) ack: Arc<AtomicU32>,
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
    pub(super) fn new(ack: Arc<AtomicU32>) -> Self {
        let covered = ack.load(Ordering::SeqCst);
        Self {
            ack,
            state: Mutex::new(Window {
                probe: None,
                covered,
                received: HashMap::new(),
                retries: HashMap::new(),
            }),
        }
    }

    pub(super) fn start_probe(&self, allocate: impl FnOnce() -> Itt) -> Option<Itt> {
        let mut state = self.state.lock().expect("status window");
        if state.probe.is_some() {
            return None;
        }
        let itt = allocate();
        state.probe = Some(itt);
        Some(itt)
    }

    pub(super) fn finish_probe(&self, itt: Itt) -> bool {
        self.state
            .lock()
            .expect("status window")
            .probe
            .take_if(|tag| *tag == itt)
            .is_some()
    }

    pub(super) fn observe(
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

    pub(super) fn complete(&self, sn: u32) {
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
