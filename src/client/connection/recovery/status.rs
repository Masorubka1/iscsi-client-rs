// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Track received and completed StatSNs separately across parallel tasks.
//!
//! Two parties share the window:
//!
//! * the single TCP reader observes every incoming status, installs it in the
//!   window and later retires it (see [`ReceiptLog`]);
//! * command workers mark the status they consumed as complete and advance
//!   ExpStatSN (`ack`) over the contiguous completed prefix
//!   ([`StatusWindow::complete`]).

use std::collections::HashMap;

use anyhow::{Result, ensure};
use once_cell::race::OnceBox;

// Imported from the parent so Loom tests can substitute instrumented types.
use super::{Arc, AtomicU32, AtomicU64, Itt, Ordering, SnackRequestBuilder};

// Each slot packs one entry into an `AtomicU64`:
//
//   bits 0..32  the full StatSN (zero and u32::MAX included)
//   bit 32      RECEIVED: the reader installed this StatSN
//   bit 33      COMPLETE: a worker consumed it
//
// An all-zero word is an empty slot. Only the reader installs and clears
// entries; workers can only set COMPLETE on an entry with a matching StatSN.
const EMPTY: u64 = 0;
const RECEIVED: u64 = 1 << 32;
const COMPLETE: u64 = 1 << 33;

const fn received(sn: u32) -> u64 {
    RECEIVED | sn as u64
}

const fn completed(sn: u32) -> u64 {
    received(sn) | COMPLETE
}

/// Number of hash buckets; StatSNs beyond this distance chain into overflow.
#[cfg(not(iscsi_loom))]
const BUCKETS: usize = 256;
#[cfg(iscsi_loom)]
const BUCKETS: usize = 2;

/// Give up after this many consecutive digest errors on the same StatSN.
const MAX_DIGEST_RETRIES: u8 = 3;

/// Serial-number arithmetic (RFC 1982): `a - b` at or above this is negative.
const SERIAL_HALF: u32 = 1 << 31;

/// One bucket: an entry plus a lazily allocated chain for collisions.
#[derive(Debug, Default)]
struct Slot {
    state: AtomicU64,
    overflow: OnceBox<Slot>,
}

impl Slot {
    /// The entry holding `sn` in this chain, if installed.
    fn find(&self, sn: u32) -> Option<&AtomicU64> {
        let mut slot = self;
        loop {
            let state = slot.state.load(Ordering::SeqCst);
            if state != EMPTY && state as u32 == sn {
                return Some(&slot.state);
            }
            slot = slot.overflow.get()?;
        }
    }

    /// Store `sn` in the first empty entry of this chain. Reader only.
    fn install(&self, sn: u32) {
        let mut slot = self;
        while slot.state.load(Ordering::SeqCst) != EMPTY {
            slot = slot.overflow.get_or_init(Box::default);
        }
        slot.state.store(received(sn), Ordering::SeqCst);
    }

    fn is_complete(&self, sn: u32) -> bool {
        self.find(sn)
            .is_some_and(|entry| entry.load(Ordering::SeqCst) & COMPLETE != 0)
    }
}

#[derive(Debug)]
pub(crate) struct StatusWindow {
    /// ExpStatSN: every StatSN before it has been consumed.
    pub(crate) ack: Arc<AtomicU32>,
    /// ITT of the outstanding NOP-Out status probe, or `Itt::RESERVED`.
    probe: AtomicU32,
    slots: Box<[Slot]>,
}

impl StatusWindow {
    pub(super) fn new(ack: Arc<AtomicU32>) -> Self {
        Self {
            ack,
            probe: AtomicU32::new(Itt::RESERVED),
            slots: (0..BUCKETS).map(|_| Slot::default()).collect(),
        }
    }

    fn slot(&self, sn: u32) -> &Slot {
        &self.slots[sn as usize % BUCKETS]
    }

    /// Claim the single probe slot. Returns `None` if a probe is already out.
    pub(super) fn start_probe(&self, allocate: impl FnOnce() -> Itt) -> Option<Itt> {
        if self.probe.load(Ordering::Acquire) != Itt::RESERVED {
            return None;
        }
        let itt = allocate();
        self.probe
            .compare_exchange(
                Itt::RESERVED,
                itt.get(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| itt)
    }

    /// Release the probe slot if `itt` answers the current probe.
    pub(super) fn finish_probe(&self, itt: Itt) -> bool {
        itt.get() != Itt::RESERVED
            && self
                .probe
                .compare_exchange(
                    itt.get(),
                    Itt::RESERVED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    /// Mark `sn` consumed and advance `ack` over the completed prefix.
    pub(super) fn complete(&self, sn: u32) {
        if self.mark_complete(sn) {
            self.advance_ack();
        }
    }

    /// Returns false for a StatSN that is unknown or already complete.
    fn mark_complete(&self, sn: u32) -> bool {
        self.slot(sn).find(sn).is_some_and(|entry| {
            entry
                .compare_exchange(
                    received(sn),
                    completed(sn),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
        })
    }

    /// Every completing worker helps drain the contiguous completed prefix.
    fn advance_ack(&self) {
        // A read-modify-write (rather than a load) synchronizes with every
        // preceding completion even when the frontier has not moved, so the
        // last worker sees all their published slots.
        let mut next = self.ack.fetch_add(0, Ordering::AcqRel);
        while let Some(entry) = self.slot(next).find(next) {
            if entry.load(Ordering::SeqCst) != completed(next) {
                break;
            }
            let following = next.wrapping_add(1);
            // A failed CAS means another worker already moved the frontier;
            // continue from wherever it is now.
            next = self
                .ack
                .compare_exchange(next, following, Ordering::SeqCst, Ordering::SeqCst)
                .err()
                .unwrap_or(following);
        }
    }
}

/// How the reader classified an incoming status-bearing PDU.
#[derive(Default)]
pub(super) struct StatusKind {
    /// Consumes a StatSN (everything but R2T and unsolicited NOP-In).
    pub(super) numbered: bool,
    /// Failed its header or data digest.
    pub(super) corrupt: bool,
    /// May legitimately replace a pending status with the same StatSN
    /// (Data-In with status, or an R-Data SNACK response).
    pub(super) replacement: bool,
}

/// What the reader should do with an observed status.
#[derive(Debug)]
pub(super) struct Verdict {
    /// Hand the PDU to its exchange.
    pub(super) deliver: bool,
    /// Ask the target to retransmit missing or corrupt statuses.
    pub(super) snack: Option<SnackRequestBuilder>,
}

impl Verdict {
    const fn deliver(deliver: bool) -> Self {
        Self {
            deliver,
            snack: None,
        }
    }
}

fn status_snack(first: u32, count: u32, exp_stat_sn: u32) -> SnackRequestBuilder {
    SnackRequestBuilder::status(first, count).exp_stat_sn(exp_stat_sn.into())
}

/// Private to the single TCP reader. No worker accesses these maps.
#[derive(Debug, Default)]
pub(crate) struct ReceiptLog {
    /// First StatSN not yet received or requested by SNACK.
    covered: Option<u32>,
    /// First StatSN whose window entry has not been cleared yet.
    retired: Option<u32>,
    /// Owner ITT of every received but unretired StatSN.
    received: HashMap<u32, Itt>,
    /// Digest-error count per StatSN.
    retries: HashMap<u32, u8>,
}

impl ReceiptLog {
    /// Classify a status-bearing PDU with StatSN `sn` addressed to `itt`.
    /// `limit` bounds how far ahead of ExpStatSN a status may be.
    pub(super) fn observe(
        &mut self,
        window: &StatusWindow,
        sn: u32,
        itt: Itt,
        kind: StatusKind,
        limit: usize,
    ) -> Result<Verdict> {
        let StatusKind {
            numbered,
            corrupt,
            replacement,
        } = kind;
        let base = window.ack.load(Ordering::SeqCst);
        self.retire_acknowledged(window, base);

        let distance = sn.wrapping_sub(base);
        if distance >= SERIAL_HALF {
            // Already acknowledged: a duplicate. Unnumbered PDUs still pass.
            return Ok(Verdict::deliver(!numbered));
        }
        ensure!(
            distance as usize <= limit,
            "StatSN gap exceeds recovery window"
        );

        if let Some(&owner) = self.received.get(&sn) {
            let complete = window.slot(sn).is_complete(sn);
            if numbered && !complete {
                ensure!(owner == itt, "StatSN {sn} changed ITT");
            }
            if !numbered || complete || !replacement {
                return Ok(Verdict::deliver(!numbered));
            }
            // An R-Data response replaces the pending status with the same StatSN.
            if !corrupt {
                self.retries.remove(&sn);
                return Ok(Verdict::deliver(true));
            }
        }

        let snack = self.request_gap(sn, base, numbered, corrupt);
        if corrupt {
            let retries = self.retries.entry(sn).or_default();
            ensure!(
                *retries < MAX_DIGEST_RETRIES,
                "repeated status digest error at StatSN {sn}"
            );
            *retries += 1;
            return Ok(Verdict {
                deliver: false,
                snack: snack.or_else(|| Some(status_snack(sn, 1, base))),
            });
        }
        if numbered {
            self.retries.remove(&sn);
            self.received.insert(sn, itt);
            window.slot(sn).install(sn);
        }
        Ok(Verdict {
            deliver: true,
            snack,
        })
    }

    /// Clear every entry that `ack` has moved past since the last call.
    fn retire_acknowledged(&mut self, window: &StatusWindow, base: u32) {
        let retired = self.retired.get_or_insert(base);
        while *retired != base {
            if let Some(slot) = window.slot(*retired).find(*retired) {
                slot.store(EMPTY, Ordering::SeqCst);
            }
            self.received.remove(retired);
            self.retries.remove(retired);
            *retired = retired.wrapping_add(1);
        }
    }

    /// Build a status SNACK for StatSNs skipped before `sn` (and for `sn`
    /// itself if it is corrupt), then advance the covered frontier.
    fn request_gap(
        &mut self,
        sn: u32,
        base: u32,
        numbered: bool,
        corrupt: bool,
    ) -> Option<SnackRequestBuilder> {
        let first = *self.covered.get_or_insert(base);
        let gap = sn.wrapping_sub(first);
        if gap >= SERIAL_HALF {
            return None;
        }
        self.covered = Some(sn.wrapping_add(u32::from(numbered)));
        let count = gap + u32::from(corrupt);
        (count > 0).then(|| status_snack(first, count, base))
    }
}
